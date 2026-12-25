//! The `DHCPv6` boot-options responder: one UDP socket per specific IPv6 bind address, driven by
//! `pxekit_dhcp::v6::Server` (stateless: Information-request and the Solicit and Request
//! replies that carry boot options only; no addresses are ever assigned, and there is no
//! proxy `DHCPv6`, owner decision D3).
//!
//! # Relays
//!
//! A Relay-forward is answered, in Relay-reply messages sent to the relay's port 547, only when its
//! source address is a configured relay ([`crate::config::Config::relays`]).
//!
//! # Multicast
//!
//! A real client sends its Solicit and Information-request to `All_DHCP_Relay_Agents_and_Servers`,
//! `ff02::1:2` (RFC 9915 sections 5 and 7.1). `std` can join a group only with an interface index
//! (`UdpSocket::join_multicast_v6`), so the responder joins it when the configuration names one
//! (`interface`, [`crate::config::Config::interface`]) and hears unicast datagrams only when it
//! does not. Guessing an index would join the wrong link, so nothing is guessed.
//!
//! Windows delivers the group's datagrams to the unicast socket that joined it. Linux does not, so
//! other than on Windows a second socket is bound to the group on the interface. It only receives:
//! the same checks and rate buckets apply, and replies leave by the unicast socket.

use std::io;
use std::net::{IpAddr, Ipv6Addr, SocketAddr, SocketAddrV6, UdpSocket};
use std::sync::Arc;

use pxekit_dhcp::DecodeError;
use pxekit_dhcp::pxe::Arch;
use pxekit_dhcp::v6::MessageArchExt;
use pxekit_dhcp::v6::relay::{RELAY_FORW, RELAY_REPL, decode_relay};
use pxekit_dhcp::v6::{
    Datagram, Message, MessageType, Server as Core, ServerConfig, V6BootTable, code,
};

use super::common::{MAX_DATAGRAM, POLL, Shared, bad_source, decide, transient};
use crate::config::Config;
use crate::limits::RateLimiter;
use crate::logging::{Decision, Direction, HexCapture, Protocol, Record};
use crate::udp::recv_within;

/// The port clients listen on (RFC 9915 section 7.2); replies go here unless told otherwise.
pub(super) const CLIENT_PORT: u16 = 546;
/// The port relay agents listen on (the same section); Relay-reply messages go here.
pub(super) const RELAY_PORT: u16 = 547;
/// Largest request taken. Client messages are small; anything bigger is junk.
pub(super) const MAX_REQUEST: usize = 1500;
/// A reply may be this multiple of its request, or [`REPLY_FLOOR`], whichever is larger: a
/// ten-octet Information-request must still be able to draw a reply with a URL in it.
pub(super) const AMPLIFY_FACTOR: usize = 4;
/// The smallest reply budget, in octets.
pub(super) const REPLY_FLOOR: usize = 512;
/// The enterprise number of the server DUID: 32473 is reserved for documentation (RFC 5612
/// section 2), which is the honest choice for a lab server that has no registered number.
const DUID_ENTERPRISE: u32 = 32473;

/// Startup note: what the unicast-only responder does not hear.
pub(super) const MULTICAST_NOTE: &str = "DHCPv6 on {ip} is unicast only: no multicast group is \
     joined (std needs an interface index and the configuration names none), so a client that \
     sends to ff02::1:2 is not heard";

/// `All_DHCP_Relay_Agents_and_Servers`, the link-scoped group clients send to (RFC 9915 section
/// 7.1); servers and relay agents are members.
pub(super) const ALL_RELAY_AGENTS_AND_SERVERS: Ipv6Addr =
    Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 1, 2);

/// Startup note: a link-local bind makes boot URLs the clients cannot use.
pub(super) const LINK_LOCAL_URL_NOTE: &str = "DHCPv6 on {ip}: a link-local address is the      host part of any generated tftp:// boot URL, and a client cannot use it without a zone;      configure [http_boot] URLs or bind a ULA or global address as well";

/// Join [`ALL_RELAY_AGENTS_AND_SERVERS`] on interface `index`.
pub(super) fn join_group(socket: &UdpSocket, index: u32) -> io::Result<()> {
    socket
        .join_multicast_v6(&ALL_RELAY_AGENTS_AND_SERVERS, index)
        .map_err(|e| {
            io::Error::new(
                e.kind(),
                format!(
                    "DHCPv6: cannot join {ALL_RELAY_AGENTS_AND_SERVERS} on interface index                      {index} (key `interface`): {e}; list indexes with `{}`",
                    if cfg!(windows) {
                        "Get-NetAdapter | Select Name,ifIndex"
                    } else {
                        "ip link"
                    }
                ),
            )
        })
}

/// A socket bound to [`ALL_RELAY_AGENTS_AND_SERVERS`] on interface `index`, for systems that do
/// not give a socket bound to a unicast address the group's datagrams.
pub(super) fn bind_group(port: u16, index: u32) -> io::Result<UdpSocket> {
    let group = SocketAddrV6::new(ALL_RELAY_AGENTS_AND_SERVERS, port, 0, index);
    UdpSocket::bind(group)
        .and_then(|s| join_group(&s, index).map(|()| s))
        .map_err(|e| {
            io::Error::new(
                e.kind(),
                format!(
                    "DHCPv6: cannot listen on {ALL_RELAY_AGENTS_AND_SERVERS} port {port} on \
                     interface index {index} (key `interface`): {e}"
                ),
            )
        })
}

/// Startup note: which bind address answers the group, where a group socket is used.
pub(super) fn answers_group_note(ip: Ipv6Addr, port: u16, index: u32) -> String {
    format!(
        "DHCPv6 requests to {ALL_RELAY_AGENTS_AND_SERVERS} port {port} on interface index \
         {index} are answered from {ip}"
    )
}

/// Startup note: the group was joined.
pub(super) fn joined_note(ip: Ipv6Addr, index: u32) -> String {
    format!(
        "DHCPv6 on {ip} joined {ALL_RELAY_AGENTS_AND_SERVERS} on interface index {index};          reception on a real Hyper-V switch is unverified"
    )
}

/// Whether a reply of `reply_len` octets may answer a request of `request_len` octets.
pub(super) fn reply_allowed(request_len: usize, reply_len: usize) -> bool {
    reply_len <= request_len.saturating_mul(AMPLIFY_FACTOR).max(REPLY_FLOOR)
}

/// The server DUID for a bind address: DUID-EN (type 2, RFC 9915 section 11.3), the
/// documentation enterprise number, then the address octets as the identifier, so it is stable
/// from one run to the next.
pub(super) fn server_duid(ip: Ipv6Addr) -> Vec<u8> {
    let mut d = vec![0, 2];
    d.extend_from_slice(&DUID_ENTERPRISE.to_be_bytes());
    d.extend_from_slice(&ip.octets());
    d
}

/// Percent-encode a path for a URL: everything but unreserved characters and `/`.
fn encode_path(path: &str) -> String {
    use std::fmt::Write as _;
    let mut out = String::new();
    for b in path.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~' | b'/') {
            out.push(char::from(b));
        } else {
            let _ = write!(out, "%{b:02X}");
        }
    }
    out
}

/// The boot URL table: the configured HTTP-boot URL of an architecture, else the configured
/// TFTP file as `tftp://[server]/file`. The core cannot tell an HTTP client from a PXE client,
/// so where both are configured for one architecture the HTTP URL wins. A file on another boot
/// server gets no `tftp://` URL: that server is named by an IPv4 address.
pub(super) fn boot_table(config: &Config, server: Ipv6Addr) -> V6BootTable {
    let mut archs: Vec<u16> = config
        .boot_files
        .keys()
        .chain(config.http_boot_urls.keys())
        .copied()
        .collect();
    archs.sort_unstable();
    archs.dedup();
    let rules = archs
        .into_iter()
        .filter_map(|a| {
            let url = config.http_boot_urls.get(&a).cloned().or_else(|| {
                let local = !config.boot_servers.contains_key(&a);
                config.boot_files.get(&a).filter(|_| local).map(|f| {
                    let name = f.name.replace('\\', "/");
                    format!("tftp://[{server}]/{}", encode_path(&name))
                })
            })?;
            Some((vec![Arch(a)], url))
        })
        .collect();
    V6BootTable {
        rules,
        default_url: None,
    }
}

/// One socket and everything its loop needs.
pub(super) struct Responder {
    shared: Arc<Shared>,
    socket: UdpSocket,
    /// Where requests are read, when not from `socket`.
    group: Option<UdpSocket>,
    core: Core,
    client_port: u16,
    relay_port: u16,
    relays: Vec<IpAddr>,
    limiter: Arc<RateLimiter>,
}

impl Responder {
    pub(super) fn new(
        shared: Arc<Shared>,
        socket: UdpSocket,
        ip: Ipv6Addr,
        config: &Config,
        (client_port, relay_port): (u16, u16),
        limiter: Arc<RateLimiter>,
    ) -> io::Result<Self> {
        let core = Core::new(ServerConfig {
            server_duid: server_duid(ip),
            boot: boot_table(config, ip),
            params: Vec::new(),
            preference: None,
        })
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
        Ok(Self {
            shared,
            socket,
            group: None,
            core,
            client_port,
            relay_port,
            relays: config.relays.clone(),
            limiter,
        })
    }

    /// Read requests from `group` instead; replies still leave by the bound socket.
    pub(super) fn receiving_on(mut self, group: UdpSocket) -> Self {
        self.group = Some(group);
        self
    }

    pub(super) fn run(self) {
        let mut buf = vec![0u8; MAX_DATAGRAM];
        let rx = self.group.as_ref().unwrap_or(&self.socket);
        while !self.shared.stopping() {
            match recv_within(rx, &mut buf, POLL) {
                Ok((n, SocketAddr::V6(src))) => self.datagram(&buf[..n], src),
                Ok((n, src)) => self.log(
                    src,
                    Decision::Dropped,
                    "not an IPv6 source",
                    Direction::In,
                    &buf[..n],
                ),
                Err(e) if transient(&e) => {}
                Err(_) => std::thread::sleep(POLL),
            }
        }
    }

    fn log(&self, peer: SocketAddr, d: Decision, reason: &str, dir: Direction, raw: &[u8]) {
        decide(&self.shared.log, Protocol::Dhcp6, peer, d, reason, dir, raw);
    }

    fn drop_in(&self, src: SocketAddrV6, reason: &str, raw: &[u8]) {
        self.log(
            SocketAddr::V6(src),
            Decision::Dropped,
            reason,
            Direction::In,
            raw,
        );
    }

    fn datagram(&self, data: &[u8], src: SocketAddrV6) {
        let peer = SocketAddr::V6(src);
        if bad_source(IpAddr::V6(*src.ip())) || src.port() == 0 {
            self.drop_in(src, "source address cannot be answered", data);
            return;
        }
        if !self.limiter.allow(IpAddr::V6(*src.ip())) {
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
        let relayed = data.first() == Some(&RELAY_FORW);
        if relayed && !self.relays.contains(&IpAddr::V6(*src.ip())) {
            self.drop_in(
                src,
                "Relay-forward and the source is not a configured relay",
                data,
            );
            return;
        }
        let msg = match client_message(data) {
            Ok(m) => m,
            Err(e) => {
                self.drop_in(src, &format!("malformed: {e}"), data);
                return;
            }
        };
        let identify = |rec: Record| describe(rec, &msg);
        // `--log-packets`: every request that gets this far, whatever happens to it next.
        if self.shared.log.hex_capture() == HexCapture::On {
            self.shared.log.capture(
                Protocol::Dhcp6,
                &peer.to_string(),
                Direction::In,
                data,
                &format!("request type={:?} relayed={}", msg.msg_type, relayed),
            );
        }
        let replies = self.core.handle(data, src);
        if replies.is_empty() {
            let rec = identify(Record::new(
                Protocol::Dhcp6,
                peer.to_string(),
                Decision::Dropped,
                format!(
                    "not answered: {:?} is not a valid stateless boot query for this server",
                    msg.msg_type
                ),
            ));
            // The request itself was captured above, when capture is on.
            self.shared.log.log(&rec);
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
        if !reply_allowed(request_len, dg.payload.len()) {
            let rec = identify(Record::new(
                Protocol::Dhcp6,
                peer.to_string(),
                Decision::Refused,
                format!(
                    "reply of {} bytes exceeds the {request_len} byte request budget",
                    dg.payload.len()
                ),
            ));
            log.log(&rec);
            return;
        }
        let relayed = dg.payload.first() == Some(&RELAY_REPL);
        let port = if relayed {
            self.relay_port
        } else {
            self.client_port
        };
        let dst = SocketAddrV6::new(*dg.dst.ip(), port, 0, dg.dst.scope_id());
        let reply = client_message(&dg.payload).ok();
        let what = match reply.as_ref().map(|r| r.msg_type) {
            Some(MessageType::Advertise) => "ADVERTISE",
            Some(MessageType::Reply) => "REPLY",
            _ => "reply",
        };
        let url = reply
            .as_ref()
            .and_then(|r| r.get(code::BOOTFILE_URL))
            .map(|v| String::from_utf8_lossy(v).into_owned());
        let what = if relayed {
            format!("relayed {what}")
        } else {
            what.to_owned()
        };
        let reason = match url {
            Some(u) => format!("{what} to {dst} with boot file URL {u}"),
            None => format!("{what} to {dst} without boot options"),
        };
        match self.socket.send_to(&dg.payload, SocketAddr::V6(dst)) {
            Ok(_) => {
                let rec = identify(Record::new(
                    Protocol::Dhcp6,
                    peer.to_string(),
                    Decision::Offered,
                    reason,
                ));
                log.log(&rec);
                log.capture(
                    Protocol::Dhcp6,
                    &rec.peer,
                    Direction::Out,
                    &dg.payload,
                    &rec.reason,
                );
            }
            Err(e) => {
                let rec = identify(Record::new(
                    Protocol::Dhcp6,
                    peer.to_string(),
                    Decision::Dropped,
                    format!("send to {dst} failed: {e}"),
                ));
                log.log(&rec);
            }
        }
    }
}

/// The client or server message of a datagram: the datagram itself, or what the relay messages
/// around it carry.
fn client_message(data: &[u8]) -> Result<Message, DecodeError> {
    if matches!(data.first(), Some(&(RELAY_FORW | RELAY_REPL))) {
        Message::decode(decode_relay(data)?.inner)
    } else {
        Message::decode(data)
    }
}

/// Add what the request says about itself to a record.
fn describe(mut rec: Record, msg: &Message) -> Record {
    rec = rec.with_xid(u32::from_be_bytes([0, msg.xid[0], msg.xid[1], msg.xid[2]]));
    if let Some(a) = msg
        .client_arch()
        .ok()
        .flatten()
        .and_then(|l| l.first().copied())
    {
        rec = rec.with_arch(a.0.to_string());
    }
    rec
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reply_budget_has_a_floor_and_a_multiple() {
        assert!(reply_allowed(10, REPLY_FLOOR));
        assert!(!reply_allowed(10, REPLY_FLOOR + 1));
        assert!(reply_allowed(1000, 4000));
        assert!(!reply_allowed(1000, 4001));
    }

    #[test]
    fn duid_is_stable_and_en_typed() {
        let ip: Ipv6Addr = "fd00::7".parse().unwrap();
        let d = server_duid(ip);
        assert_eq!(&d[..2], &[0, 2]);
        assert_eq!(&d[2..6], &32473u32.to_be_bytes());
        assert_eq!(&d[6..], &ip.octets());
        assert_eq!(d, server_duid(ip));
    }

    #[test]
    fn sources_that_must_not_be_answered() {
        let multi: Ipv6Addr = "ff02::1:2".parse().unwrap();
        assert!(bad_source(IpAddr::V6(multi)));
        assert!(bad_source(IpAddr::V6(Ipv6Addr::UNSPECIFIED)));
        assert!(!bad_source(IpAddr::V6(Ipv6Addr::LOCALHOST)));
    }

    #[test]
    fn a_request_from_source_port_0_is_not_answered() {
        use crate::limits::{Limits, SystemClock};
        use crate::logging::PacketLog;

        let log = Arc::new(PacketLog::new(Arc::new(SystemClock), HexCapture::Off).with_memory());
        let config = crate::config::RawConfig::parse(
            &format!("bind = ::1\nroot = {}\n", std::env::temp_dir().display()),
            "t",
        )
        .unwrap()
        .validate()
        .unwrap();
        let limits = Limits::default();
        let r = Responder::new(
            Shared::new(Arc::clone(&log), limits.clone()),
            UdpSocket::bind("[::1]:0").unwrap(),
            Ipv6Addr::LOCALHOST,
            &config,
            (546, 547),
            Arc::new(RateLimiter::from_limits(Arc::new(SystemClock), &limits)),
        )
        .unwrap();
        r.datagram(
            &[11, 1, 2, 3],
            SocketAddrV6::new(Ipv6Addr::LOCALHOST, 0, 0, 0),
        );
        let lines = log.lines();
        assert!(
            lines
                .iter()
                .any(|l| l.contains("source address cannot be answered")),
            "{lines:?}"
        );
    }

    #[test]
    fn paths_are_percent_encoded_but_slashes_stay() {
        assert_eq!(encode_path("boot/a b#c.efi"), "boot/a%20b%23c.efi");
    }
}
