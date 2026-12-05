//! The DHCP and `ProxyDHCP` responders: one UDP socket per configured address and port, each
//! driven by its own `pxekit_dhcp::v4::Server`.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, UdpSocket};
use std::sync::Arc;
use std::time::Instant;

use pxekit_dhcp::pxe::{VendorClass, parse_arch_list};
use pxekit_dhcp::v4::{
    BootTable, Datagram, Message, MessageType, PROXY_PORT, Received, Server as DhcpCore, code,
};

use super::common::{MAX_DATAGRAM, POLL, Shared, bad_source, decide, transient};
use crate::limits::RateLimiter;
use crate::logging::{Decision, Direction, Protocol, Record, format_mac};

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

/// One socket and everything its loop needs.
pub(super) struct Responder {
    pub(super) shared: Arc<Shared>,
    pub(super) socket: UdpSocket,
    pub(super) core: DhcpCore,
    /// The logical port handed to the core: 67 or 4011.
    pub(super) logical_port: u16,
    pub(super) client_port: u16,
    pub(super) limiter: Arc<RateLimiter>,
}

/// Turn the configured boot files and URLs into the core's table. TFTP names go on the wire with
/// `/` separators (the TFTP sandbox refuses a backslash).
pub(super) fn boot_table(config: &crate::config::Config) -> BootTable {
    use pxekit_dhcp::pxe::Arch;
    use pxekit_dhcp::v4::ArchRule;
    let mut archs: Vec<u16> = config
        .boot_files
        .keys()
        .chain(config.http_boot_urls.keys())
        .copied()
        .collect();
    archs.sort_unstable();
    archs.dedup();
    BootTable {
        rules: archs
            .into_iter()
            .map(|a| ArchRule {
                archs: vec![Arch(a)],
                tftp_file: config.boot_files.get(&a).map(|f| f.name.replace('\\', "/")),
                http_url: config.http_boot_urls.get(&a).cloned(),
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
        let _ = self.socket.set_read_timeout(Some(POLL));
        while !self.shared.stopping() {
            match self.socket.recv_from(&mut buf) {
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
        if bad_source(IpAddr::V4(*src.ip())) || src.port() == 0 {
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
        let identify = |rec: Record| describe(rec, &msg);
        let replies = self.core.handle(&Received {
            data,
            src,
            local_port: self.logical_port,
            now,
        });
        if replies.is_empty() {
            let rec = identify(Record::new(
                self.protocol(),
                peer.to_string(),
                Decision::Dropped,
                no_answer_reason(&msg),
            ));
            self.shared
                .log
                .log_packet(&rec, Direction::In, data, &rec.reason);
            return;
        }
        for dg in replies {
            self.send_reply(&dg, data.len(), peer, &identify);
        }
    }

    fn send_reply(
        &self,
        dg: &Datagram,
        request_len: usize,
        peer: SocketAddr,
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
            _ => (Decision::Offered, "reply"),
        };
        let file = reply
            .as_ref()
            .and_then(|r| r.options.get(code::BOOTFILE_NAME))
            .map(|v| String::from_utf8_lossy(v).into_owned());
        let reason = match file {
            Some(f) => format!("{what} to {dst} with boot file {f}"),
            None => format!("{what} to {dst}"),
        };
        match self.socket.send_to(&dg.payload, SocketAddr::V4(dst)) {
            Ok(_) => {
                let rec = identify(Record::new(proto, peer.to_string(), decision, reason));
                log.log(&rec);
                log.capture(proto, &rec.peer, Direction::Out, &dg.payload, &rec.reason);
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
        "not answered: no boot file for this architecture, or not a message for this server"
    }
}
