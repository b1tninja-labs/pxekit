//! The DHCP and `ProxyDHCP` responders: one UDP socket per configured address and port, each
//! driven by its own `pxekit_dhcp::v4::Server`.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, UdpSocket};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Instant;

use pxekit_dhcp::pxe::{VendorClass, parse_arch_list};
use pxekit_dhcp::v4::{
    BootTable, Datagram, MAX_CLIENT_ID, Message, MessageType, Op, PROXY_PORT, Received,
    Server as DhcpCore, code,
};

use super::common::{MAX_DATAGRAM, POLL, Shared, decide, transient};
use crate::limits::RateLimiter;
use crate::logging::{Decision, Direction, HexCapture, Protocol, Record, format_mac};
use crate::udp::recv_within;

/// The server port of DHCP (RFC 2131). The core is told this logical port for the main socket
/// and [`PROXY_PORT`] for the boot-server socket whatever port was actually bound.
pub(super) const DHCP_SERVER_PORT: u16 = 67;
/// The client port the core addresses its broadcasts to.
const CORE_CLIENT_PORT: u16 = 68;
/// Largest request taken. A DHCP message is at most the link MTU; anything bigger is junk.
pub(super) const MAX_REQUEST: usize = 1500;
/// A reply may be at most this multiple of the request that caused it.
pub const AMPLIFY_FACTOR: usize = 4;

/// Whether a reply of `reply_len` bytes may answer a request of `request_len` bytes.
pub(super) fn reply_allowed(request_len: usize, reply_len: usize) -> bool {
    reply_len <= request_len.saturating_mul(AMPLIFY_FACTOR)
}

/// Where a datagram from the core really goes: the configured client port instead of 68, and a
/// broadcast instead of a unicast to an address the client does not own yet (std has no way to
/// install the ARP entry that a unicast to `yiaddr` needs).
pub(super) fn real_destination(dg: &Datagram, client_port: u16) -> SocketAddrV4 {
    let port = if dg.dst.port() == CORE_CLIENT_PORT {
        client_port
    } else {
        dg.dst.port()
    };
    let ip = if dg.dst_hw.is_some() {
        Ipv4Addr::BROADCAST
    } else {
        *dg.dst.ip()
    };
    SocketAddrV4::new(ip, port)
}

/// Whether a request cannot be answered because of where it claims to come from. Unlike the
/// other protocols, a DHCP client that has no address yet legitimately sends from 0.0.0.0 (RFC 2131
/// 4.1: it broadcasts), so an unspecified source address is fine here and the reply is addressed
/// from the message instead. The limited broadcast, a group address and port 0 are forgeries.
pub(super) fn unanswerable_source(src: SocketAddrV4) -> bool {
    src.port() == 0 || src.ip().is_broadcast() || src.ip().is_multicast()
}

/// The rate-limit key of a datagram. A client without an address sends from 0.0.0.0, so those
/// are told apart by hardware address instead of sharing one bucket.
pub(super) fn peer_key(src: Ipv4Addr, data: &[u8]) -> IpAddr {
    if src.is_unspecified() && data.len() >= 34 {
        let m = &data[28..34];
        return IpAddr::V6(Ipv6Addr::new(
            0xfd70,
            0x7865,
            0x6b69,
            0x7400,
            0,
            u16::from_be_bytes([m[0], m[1]]),
            u16::from_be_bytes([m[2], m[3]]),
            u16::from_be_bytes([m[4], m[5]]),
        ));
    }
    IpAddr::V4(src)
}

/// Which shared bucket a request spends from, if any. A DISCOVER is by definition from a client
/// with no address, whatever its source (a relay's, or one the sender made up), and takes an
/// address from the pool; so does a BOOTP request with no `ciaddr` when `bootp_allocates`. The
/// other messages of such a client come from 0.0.0.0.
fn unaddressed_key(src: Ipv4Addr, msg: &Message, bootp_allocates: bool) -> Option<IpAddr> {
    let bootp =
        bootp_allocates && !msg.options.contains(code::MESSAGE_TYPE) && msg.ciaddr.is_unspecified();
    if bootp || msg.message_type() == Some(MessageType::Discover) {
        Some(IpAddr::V4(Ipv4Addr::BROADCAST))
    } else {
        src.is_unspecified()
            .then_some(IpAddr::V4(Ipv4Addr::UNSPECIFIED))
    }
}

/// One socket and everything its loop needs.
pub(super) struct Responder {
    pub(super) shared: Arc<Shared>,
    /// The bound socket: replies always leave by it.
    pub(super) socket: UdpSocket,
    /// When set, requests are read from this limited-broadcast socket instead of [`Self::socket`].
    pub(super) broadcast_rx: Option<UdpSocket>,
    pub(super) core: Arc<Mutex<DhcpCore>>,
    /// The logical port handed to the core: 67 or 4011.
    pub(super) logical_port: u16,
    pub(super) client_port: u16,
    pub(super) limiter: Arc<RateLimiter>,
    /// The only source addresses whose relayed requests are answered.
    pub(super) relays: Vec<IpAddr>,
    /// Plain BOOTP clients are answered.
    pub(super) bootp: bool,
    /// A BOOTP request can take an address from the pool.
    pub(super) bootp_allocates: bool,
    /// The bucket all clients without an address share, keyed by [`unaddressed_key`].
    pub(super) unaddressed: Arc<RateLimiter>,
}

/// Turn the configured boot files and URLs into the core's table. TFTP names go on the wire with
/// `/` separators (the TFTP sandbox refuses a backslash).
pub(super) fn boot_table(config: &crate::config::Config) -> BootTable {
    use pxekit_dhcp::pxe::Arch;
    use pxekit_dhcp::v4::{ArchRule, IpxeScript};
    let mut archs: Vec<u16> = config
        .boot_files
        .keys()
        .chain(config.http_boot_urls.keys())
        .copied()
        .collect();
    archs.sort_unstable();
    archs.dedup();
    let ipxe =
        (config.ipxe_script.is_some() || config.ipxe_script_url.is_some()).then(|| IpxeScript {
            tftp_file: config
                .ipxe_script
                .as_ref()
                .map(|f| f.name.replace('\\', "/")),
            http_url: config.ipxe_script_url.clone(),
        });
    BootTable {
        ipxe,
        rules: archs
            .into_iter()
            .map(|a| ArchRule {
                archs: vec![Arch(a)],
                tftp_file: config.boot_files.get(&a).map(|f| f.name.replace('\\', "/")),
                http_url: config.http_boot_urls.get(&a).cloned(),
                boot_server: config.boot_servers.get(&a).copied(),
            })
            .collect(),
    }
}

impl Responder {
    fn protocol(&self) -> Protocol {
        if self.logical_port == PROXY_PORT {
            Protocol::ProxyDhcp
        } else {
            Protocol::Dhcp
        }
    }

    pub(super) fn run(mut self) {
        let started = Instant::now();
        let mut buf = vec![0u8; MAX_DATAGRAM];
        while !self.shared.stopping() {
            match recv_within(self.receiver(), &mut buf, POLL) {
                Ok((n, SocketAddr::V4(src))) => {
                    self.datagram(&buf[..n], src, started.elapsed().as_secs());
                }
                Ok((n, src)) => decide(
                    &self.shared.log,
                    self.protocol(),
                    src,
                    Decision::Dropped,
                    "not an IPv4 source",
                    Direction::In,
                    &buf[..n],
                ),
                Err(e) if transient(&e) => {}
                Err(_) => std::thread::sleep(POLL),
            }
        }
    }

    fn receiver(&self) -> &UdpSocket {
        self.broadcast_rx.as_ref().unwrap_or(&self.socket)
    }

    fn core(&self) -> MutexGuard<'_, DhcpCore> {
        self.core.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn drop_in(&self, src: SocketAddrV4, reason: &str, raw: &[u8]) {
        decide(
            &self.shared.log,
            self.protocol(),
            SocketAddr::V4(src),
            Decision::Dropped,
            reason,
            Direction::In,
            raw,
        );
    }

    fn datagram(&mut self, data: &[u8], src: SocketAddrV4, now: u64) {
        let peer = SocketAddr::V4(src);
        if unanswerable_source(src) {
            self.drop_in(src, "source address cannot be answered", data);
            return;
        }
        if !self.limiter.allow(peer_key(*src.ip(), data)) {
            self.drop_in(src, "rate limited", data);
            return;
        }
        if data.len() > MAX_REQUEST {
            self.drop_in(
                src,
                &format!("oversize datagram ({} bytes)", data.len()),
                data,
            );
            return;
        }
        let msg = match Message::decode(data) {
            Ok(m) => m,
            Err(e) => {
                self.drop_in(src, &format!("malformed: {e}"), data);
                return;
            }
        };
        // The broadcast socket hears every interface. With both of these zero the core addresses
        // every reply to the limited broadcast, which leaves by the bound address's interface; a
        // `ciaddr` or `giaddr` would be a unicast that the routing table could send anywhere.
        if self.broadcast_rx.is_some()
            && !(msg.ciaddr.is_unspecified() && msg.giaddr.is_unspecified())
        {
            self.drop_in(src, "broadcast with ciaddr or giaddr set", data);
            return;
        }
        if !msg.giaddr.is_unspecified() && !self.relays.contains(&IpAddr::V4(*src.ip())) {
            self.drop_in(
                src,
                "giaddr set and the source is not a configured relay",
                data,
            );
            return;
        }
        // The shared bucket protects the address pool, so it applies only to a server that has one.
        if unaddressed_key(*src.ip(), &msg, self.bootp_allocates)
            .is_some_and(|k| self.core().assigns_addresses() && !self.unaddressed.allow(k))
        {
            self.drop_in(src, "rate limited: all clients without an address", data);
            return;
        }
        let identify = |rec: Record| describe(rec, &msg);
        // `--log-packets`: every request that gets this far, whatever happens to it next.
        if self.shared.log.hex_capture() == HexCapture::On {
            self.shared.log.capture(
                self.protocol(),
                &peer.to_string(),
                Direction::In,
                data,
                &request_summary(&msg),
            );
        }
        // The boot table has nothing for this client: a refusal, logged as one (`pxe.arch-table`).
        let no_target = self.core().has_no_boot_target(&msg);
        let replies = self.core().handle(&Received {
            data,
            src,
            local_port: self.logical_port,
            now,
        });
        if replies.is_empty() {
            let assigns = self.core().assigns_addresses();
            // A proxy that was asked for a boot file (a DISCOVER, or anything on the boot server
            // port) and has none says so; in full mode no answer is about the address.
            let asked = self.logical_port == PROXY_PORT
                || msg.message_type() == Some(MessageType::Discover);
            let (decision, reason) = if self.bootp && !msg.options.contains(code::MESSAGE_TYPE) {
                (Decision::Dropped, BOOTP_NOT_ANSWERED)
            } else if no_target && asked && !assigns {
                (Decision::Dropped, NO_BOOT_FILE)
            } else {
                no_answer(&msg, assigns)
            };
            let rec = identify(Record::new(
                self.protocol(),
                peer.to_string(),
                decision,
                reason,
            ));
            // The request itself was captured above, when capture is on.
            self.shared.log.log(&rec);
            return;
        }
        for dg in replies {
            self.send_reply(&dg, data.len(), peer, no_target, &identify);
        }
    }

    fn send_reply(
        &self,
        dg: &Datagram,
        request_len: usize,
        peer: SocketAddr,
        no_target: bool,
        identify: &dyn Fn(Record) -> Record,
    ) {
        let log = &self.shared.log;
        let proto = self.protocol();
        let reply = Message::decode(&dg.payload).ok();
        let kind = reply.as_ref().and_then(Message::message_type);
        if !reply_allowed(request_len, dg.payload.len()) {
            let rec = identify(Record::new(
                proto,
                peer.to_string(),
                Decision::Refused,
                format!(
                    "reply of {} bytes exceeds {AMPLIFY_FACTOR} times the {request_len} byte request",
                    dg.payload.len()
                ),
            ));
            log.log(&rec);
            return;
        }
        let dst = real_destination(dg, self.client_port);
        let (decision, what) = match kind {
            Some(MessageType::Nak) => (Decision::Refused, "NAK"),
            Some(MessageType::Offer) => (Decision::Offered, "OFFER"),
            Some(MessageType::Ack) => (Decision::Offered, "ACK"),
            None if reply
                .as_ref()
                .is_some_and(|r| !r.options.contains(code::MESSAGE_TYPE)) =>
            {
                (Decision::Offered, "BOOTREPLY")
            }
            _ => (Decision::Offered, "reply"),
        };
        // A DHCP reply names the boot file in option 67; a BOOTREPLY only in the `file` field.
        let file = reply
            .as_ref()
            .and_then(|r| {
                r.options.get(code::BOOTFILE_NAME).or_else(|| {
                    (!r.options.contains(code::MESSAGE_TYPE) && !r.file.is_empty())
                        .then_some(&r.file[..])
                })
            })
            .map(|v| String::from_utf8_lossy(v).into_owned());
        let reason = match file {
            Some(f) => format!("{what} to {dst} with boot file {f}"),
            None if no_target && kind != Some(MessageType::Nak) => {
                format!("{what} to {dst}; {NO_BOOT_FILE}")
            }
            None => format!("{what} to {dst}"),
        };
        match self.socket.send_to(&dg.payload, SocketAddr::V4(dst)) {
            Ok(_) => {
                let rec = identify(Record::new(proto, peer.to_string(), decision, reason));
                log.log(&rec);
                if log.hex_capture() == HexCapture::On {
                    let summary = reply_summary(dst, reply.as_ref(), &rec.reason);
                    log.capture(proto, &rec.peer, Direction::Out, &dg.payload, &summary);
                }
            }
            Err(e) => {
                let rec = identify(Record::new(
                    proto,
                    peer.to_string(),
                    Decision::Dropped,
                    format!("send to {dst} failed: {e}"),
                ));
                log.log(&rec);
            }
        }
    }
}

/// The option codes of `msg` in wire order of the table, comma separated: the decoded list that
/// goes with the hex of a captured packet.
fn option_codes(msg: &Message) -> String {
    let codes: Vec<String> = msg.options.iter().map(|(c, _)| c.to_string()).collect();
    codes.join(",")
}

/// The type of `msg` for the capture summary: its DHCP message type in capitals, or `BOOTP` when it
/// has none (RFC 1534 section 2).
fn type_name(msg: &Message) -> String {
    match msg.message_type() {
        Some(t) => format!("{t:?}").to_uppercase(),
        None if msg.options.contains(code::MESSAGE_TYPE) => "UNKNOWN".to_owned(),
        None => "BOOTP".to_owned(),
    }
}

/// The one-line decoded form of a received request, written beside its hex under `--log-packets`:
/// the op code, the message type, the whole `flags` field and whether its broadcast bit (RFC 2131
/// section 2, bit 0 of the field, 0x8000) is set, `giaddr`, `ciaddr` and the option codes present.
pub(crate) fn request_summary(msg: &Message) -> String {
    let op = match msg.op {
        Op::Request => 1,
        Op::Reply => 2,
    };
    format!(
        "request op={op} type={} flags=0x{:04x} broadcast={} giaddr={} ciaddr={} opts={}",
        type_name(msg),
        msg.flags,
        u8::from(msg.broadcast()),
        msg.giaddr,
        msg.ciaddr,
        option_codes(msg),
    )
}

/// The one-line decoded form of a sent reply: the type, where it really went, the addresses it
/// carries and the option codes present. `reply` is `None` only if the datagram did not decode,
/// which the core never produces; `fallback` stands in then.
pub(crate) fn reply_summary(dst: SocketAddrV4, reply: Option<&Message>, fallback: &str) -> String {
    match reply {
        Some(r) => format!(
            "reply op={} type={} dst={dst} flags=0x{:04x} yiaddr={} siaddr={} giaddr={} opts={}",
            match r.op {
                Op::Request => 1,
                Op::Reply => 2,
            },
            type_name(r),
            r.flags,
            r.yiaddr,
            r.siaddr,
            r.giaddr,
            option_codes(r),
        ),
        None => format!("reply dst={dst} {fallback}"),
    }
}

/// Add what the request says about itself to a record.
fn describe(mut rec: Record, msg: &Message) -> Record {
    rec = rec.with_xid(msg.xid);
    if msg.hlen > 0 {
        rec = rec.with_mac(format_mac(msg.hw_addr()));
    }
    if let Some(c) = msg.options.get(code::VENDOR_CLASS) {
        rec = rec.with_class(String::from_utf8_lossy(c).into_owned());
    }
    let arch = msg
        .options
        .get(code::CLIENT_ARCH)
        .and_then(|v| parse_arch_list(v).ok())
        .and_then(|l| l.first().copied())
        .or_else(|| {
            msg.options
                .get(code::VENDOR_CLASS)
                .and_then(VendorClass::parse)
                .and_then(|v| v.arch)
        });
    if let Some(a) = arch {
        rec = rec.with_arch(a.0.to_string());
    }
    rec
}

/// Why a BOOTP request got no reply from a server that answers BOOTP.
const BOOTP_NOT_ANSWERED: &str = "not answered: BOOTP request for another server or file, or \
     with no address and none to give";

/// The refusal of a boot client that the boot table has no entry for.
const NO_BOOT_FILE: &str = "not offered: no boot file for this architecture";

/// Why a request got no reply, and how to log that. In full mode the answer depends on the
/// message type: the PXE class identifier is optional there.
fn no_answer(msg: &Message, assigns: bool) -> (Decision, &'static str) {
    if !assigns {
        return (Decision::Dropped, no_answer_reason(msg));
    }
    if msg
        .options
        .get(code::CLIENT_ID)
        .is_some_and(|id| id.len() > MAX_CLIENT_ID)
    {
        return (
            Decision::Dropped,
            "not answered: client identifier too long",
        );
    }
    match msg.message_type() {
        Some(MessageType::Discover) if msg.options.contains(code::SERVER_ID) => {
            (Decision::Dropped, "not answered: names another server")
        }
        Some(MessageType::Discover) => (
            Decision::Refused,
            "not answered: no free address in the pool, or giaddr or ciaddr is a group address",
        ),
        Some(MessageType::Request) => (
            Decision::Dropped,
            "not answered: for another server, or no lease record (RFC 2131 4.3.2 silence)",
        ),
        Some(MessageType::Decline | MessageType::Release) => (
            Decision::Dropped,
            "processed: DECLINE and RELEASE have no reply",
        ),
        _ => (
            Decision::Dropped,
            "not answered: not a message for this server",
        ),
    }
}

fn no_answer_reason(msg: &Message) -> &'static str {
    if msg
        .options
        .get(code::VENDOR_CLASS)
        .and_then(VendorClass::parse)
        .is_none()
    {
        "not answered: no PXEClient or HTTPClient class identifier"
    } else if msg.message_type().is_none() {
        "not answered: no DHCP message type"
    } else {
        "not answered: not a message for this server"
    }
}

#[cfg(test)]
mod tests {
    use pxekit_dhcp::v4::{Mode, Op, PoolConfig, ServerConfig};

    use super::*;
    use crate::limits::{Limits, SystemClock};
    use crate::logging::{HexCapture, PacketLog};

    /// A core whose pool is far larger than any bucket in these tests.
    fn roomy_core() -> DhcpCore {
        core(Ipv4Addr::new(127, 0, 0, 249))
    }

    fn core(last: Ipv4Addr) -> DhcpCore {
        DhcpCore::new(ServerConfig {
            server_ip: Ipv4Addr::LOCALHOST,
            next_server: Ipv4Addr::LOCALHOST,
            mode: Mode::Full(PoolConfig {
                first: Ipv4Addr::new(127, 0, 0, 50),
                last,
                subnet_mask: Ipv4Addr::new(255, 255, 255, 0),
                routers: Vec::new(),
                dns: Vec::new(),
                lease_secs: 3600,
                offer_hold_secs: 60,
            }),
            boot: BootTable::default(),
            max_reply_len: 1472,
        })
        .unwrap()
    }

    fn responder(log: &Arc<PacketLog>, client_port: u16) -> Responder {
        let core = core(Ipv4Addr::new(127, 0, 0, 52));
        let limits = Limits::default();
        let clock: Arc<dyn crate::limits::Clock> = Arc::new(SystemClock);
        let unaddressed = Arc::new(RateLimiter::new(
            Arc::clone(&clock),
            limits.unaddressed_burst,
            limits.unaddressed_per_sec,
            2,
        ));
        Responder {
            shared: Shared::new(Arc::clone(log), limits.clone()),
            socket: UdpSocket::bind("127.0.0.1:0").unwrap(),
            broadcast_rx: None,
            core: Arc::new(Mutex::new(core)),
            logical_port: DHCP_SERVER_PORT,
            client_port,
            limiter: Arc::new(RateLimiter::from_limits(clock, &limits)),
            relays: Vec::new(),
            bootp: false,
            bootp_allocates: false,
            unaddressed,
        }
    }

    fn discover(n: u8) -> Vec<u8> {
        let mut m = Message::new(Op::Request);
        m.xid = u32::from(n);
        m.htype = 1;
        m.hlen = 6;
        m.chaddr[..6].copy_from_slice(&[2, 0, 0, 0, 0, n]);
        m.options
            .set(code::MESSAGE_TYPE, [MessageType::Discover.to_u8()]);
        m.encode(1500).unwrap()
    }

    #[test]
    fn a_client_with_no_address_sends_from_0_0_0_0_and_is_answered() {
        // RFC 2131 4.1: a client that has no address broadcasts from 0.0.0.0:68. Dropping that
        // source drops every real DISCOVER (the loopback tests cannot show it: their source is
        // 127.0.0.1).
        let log = Arc::new(PacketLog::new(Arc::new(SystemClock), HexCapture::Off).with_memory());
        let mut r = responder(&log, 6800);
        r.datagram(
            &discover(1),
            SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 68),
            0,
        );
        let lines = log.lines();
        assert!(
            lines
                .iter()
                .any(|l| l.contains("OFFER to 255.255.255.255:6800")
                    || l.contains("send to 255.255.255.255:6800 failed")),
            "the DISCOVER from 0.0.0.0 got no answer: {lines:?}"
        );
        assert!(!lines.iter().any(|l| l.contains("cannot be answered")));
    }

    #[test]
    fn a_broadcast_socket_takes_only_requests_whose_replies_are_broadcasts() {
        let log = Arc::new(PacketLog::new(Arc::new(SystemClock), HexCapture::Off).with_memory());
        let mut r = responder(&log, 6800);
        r.broadcast_rx = Some(UdpSocket::bind("127.0.0.1:0").unwrap());
        let src = SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 68);
        let elsewhere = Ipv4Addr::new(10, 9, 9, 9);
        for (n, ciaddr, giaddr) in [
            (1, elsewhere, Ipv4Addr::UNSPECIFIED),
            (2, Ipv4Addr::UNSPECIFIED, elsewhere),
        ] {
            let mut m = Message::decode(&discover(n)).unwrap();
            m.ciaddr = ciaddr;
            m.giaddr = giaddr;
            r.datagram(&m.encode(1500).unwrap(), src, 0);
        }
        // A repeated drop is summed; report it now.
        log.flush_all();
        let lines = log.lines();
        let refused = |l: &&String| l.contains("broadcast with ciaddr or giaddr set");
        assert_eq!(lines.iter().filter(refused).count(), 2, "{lines:?}");
        assert_eq!(lines.len(), 2, "nothing else was done: {lines:?}");
        r.datagram(&discover(3), src, 0);
        let lines = log.lines();
        assert!(
            lines.iter().any(|l| l.contains("255.255.255.255:6800")),
            "{lines:?}"
        );
    }

    #[test]
    fn forged_sources_are_still_refused() {
        let log = Arc::new(PacketLog::new(Arc::new(SystemClock), HexCapture::Off).with_memory());
        let mut r = responder(&log, 6800);
        for src in [
            SocketAddrV4::new(Ipv4Addr::BROADCAST, 68),
            SocketAddrV4::new(Ipv4Addr::new(224, 0, 0, 1), 68),
            SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0),
        ] {
            r.datagram(&discover(1), src, 0);
        }
        let lines = log.lines();
        assert_eq!(
            lines
                .iter()
                .filter(|l| l.contains("cannot be answered"))
                .count(),
            3,
            "{lines:?}"
        );
        assert!(!lines.iter().any(|l| l.contains("OFFER")));
    }

    #[test]
    fn rotating_the_hardware_address_is_bounded_by_the_shared_bucket() {
        let log = Arc::new(PacketLog::new(Arc::new(SystemClock), HexCapture::Off).with_memory());
        let mut r = responder(&log, 6800);
        r.core = Arc::new(Mutex::new(roomy_core()));
        r.socket.set_broadcast(true).unwrap();
        // A clock that stands still: nothing is refilled, so the count is exact.
        let burst = Limits::default().unaddressed_burst;
        r.unaddressed = Arc::new(RateLimiter::new(Arc::new(|| 0u64), burst, 1, 2));
        let src = SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 68);
        for n in 1..=60 {
            r.datagram(&discover(n), src, 0);
        }
        // The same from a source address of the sender's choosing.
        for n in 61..=90 {
            r.datagram(&discover(n), SocketAddrV4::new(Ipv4Addr::LOCALHOST, 68), 0);
        }
        let offers = |log: &PacketLog| {
            log.lines()
                .iter()
                .filter(|l| l.contains("decision=offered"))
                .count()
        };
        assert_eq!(offers(&log), burst as usize);
        // A client that was offered an address can still take it during the flood.
        let mut m = Message::decode(&discover(1)).unwrap();
        m.options
            .set(code::MESSAGE_TYPE, [MessageType::Request.to_u8()]);
        m.options.set_ipv4(code::SERVER_ID, Ipv4Addr::LOCALHOST);
        m.options
            .set_ipv4(code::REQUESTED_IP, Ipv4Addr::new(127, 0, 0, 50));
        r.datagram(&m.encode(1500).unwrap(), src, 0);
        assert!(
            log.lines().iter().any(|l| l.contains("reason=\"ACK to")),
            "{:?}",
            log.lines()
        );
    }

    #[test]
    fn a_bootp_request_that_can_take_an_address_spends_from_the_discover_bucket() {
        // Whatever the source says: a lease given to a BOOTP client never ends.
        let mut m = Message::new(Op::Request);
        let src = Ipv4Addr::LOCALHOST;
        let shared = Some(IpAddr::V4(Ipv4Addr::BROADCAST));
        assert_eq!(unaddressed_key(src, &m, true), shared);
        assert_eq!(unaddressed_key(Ipv4Addr::UNSPECIFIED, &m, true), shared);
        // Without automatic addresses nothing changes.
        assert_eq!(unaddressed_key(src, &m, false), None);
        m.ciaddr = src;
        assert_eq!(unaddressed_key(src, &m, true), None);
        m.ciaddr = Ipv4Addr::UNSPECIFIED;
        m.options
            .set(code::MESSAGE_TYPE, [MessageType::Request.to_u8()]);
        assert_eq!(unaddressed_key(src, &m, true), None);
    }

    #[test]
    fn clients_without_an_address_have_one_rate_bucket_each() {
        let key = |n: u8| {
            let mut d = discover(n);
            d.resize(60, 0);
            peer_key(Ipv4Addr::UNSPECIFIED, &d)
        };
        assert_ne!(key(1), key(2));
        assert_eq!(key(1), key(1));
        assert_eq!(
            peer_key(Ipv4Addr::LOCALHOST, &discover(1)),
            IpAddr::V4(Ipv4Addr::LOCALHOST)
        );
    }

    #[test]
    fn request_summary_decodes_flags_giaddr_ciaddr_and_type() {
        let mut m = Message::new(Op::Request);
        m.options
            .set(code::MESSAGE_TYPE, [MessageType::Discover.to_u8()]);
        m.options.set(code::VENDOR_CLASS, "PXEClient");
        m.flags = 0x8000;
        assert_eq!(
            request_summary(&m),
            "request op=1 type=DISCOVER flags=0x8000 broadcast=1 giaddr=0.0.0.0 ciaddr=0.0.0.0 \
             opts=53,60"
        );
        // The broadcast flag is bit 0 of the field only: other bits do not set it.
        m.flags = 0x0001;
        m.giaddr = Ipv4Addr::new(10, 0, 0, 1);
        m.ciaddr = Ipv4Addr::new(10, 0, 0, 2);
        let s = request_summary(&m);
        assert!(
            s.contains("flags=0x0001 broadcast=0 giaddr=10.0.0.1 ciaddr=10.0.0.2"),
            "{s}"
        );
        // No option 53: BOOTP.
        let bootp = Message::new(Op::Request);
        assert!(request_summary(&bootp).contains("type=BOOTP"));
    }

    #[test]
    fn reply_summary_names_the_destination_and_the_options() {
        let mut r = Message::new(Op::Reply);
        r.options
            .set(code::MESSAGE_TYPE, [MessageType::Offer.to_u8()]);
        r.options.set(code::VENDOR_SPECIFIC, [6, 1, 8, 255]);
        r.yiaddr = Ipv4Addr::new(192, 168, 77, 100);
        let dst = SocketAddrV4::new(Ipv4Addr::BROADCAST, 68);
        assert_eq!(
            reply_summary(dst, Some(&r), "x"),
            "reply op=2 type=OFFER dst=255.255.255.255:68 flags=0x0000 yiaddr=192.168.77.100 \
             siaddr=0.0.0.0 giaddr=0.0.0.0 opts=53,43"
        );
        assert_eq!(
            reply_summary(dst, None, "why"),
            "reply dst=255.255.255.255:68 why"
        );
    }

    #[test]
    fn a_summary_never_carries_a_control_character() {
        let mut m = Message::new(Op::Request);
        m.options.set(code::MESSAGE_TYPE, [200]);
        m.options.set(code::VENDOR_CLASS, "a\nb\x1b[31m");
        let s = request_summary(&m);
        assert!(s.contains("type=UNKNOWN"), "{s}");
        assert!(s.chars().all(|c| (' '..='~').contains(&c)), "{s:?}");
    }
}
