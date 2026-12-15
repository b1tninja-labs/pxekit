//! Sans-I/O `DHCPv4` server: a full server with a small lease pool, or a
//! `ProxyDHCP` responder that only supplies boot information.

use std::net::{Ipv4Addr, SocketAddrV4};

use super::code;
use super::{BootOptions, Message, MessageType, Op};
use crate::classify::{Class, classify};
use crate::error::ConfigError;
use crate::pxe::{
    Arch, BootItem, BootServer, ClientKind, MenuItem, MenuPrompt, PxeVendorOptions, discovery,
    server_type,
};
use crate::uri::BootUri;
use crate::user_class::UserClasses;
use dhcpkit::v4::Leases;

const SERVER_PORT: u16 = 67;
const CLIENT_PORT: u16 = 68;
/// `ProxyDHCP` / PXE boot server port.
pub const PROXY_PORT: u16 = 4011;
const MAX_POOL: u64 = 65_536;
const DECLINE_QUARANTINE_SECS: u64 = 300;
/// Longest client identifier (option 61) the server will key a lease on.
pub const MAX_CLIENT_ID: usize = 255;

/// One row of the boot file table: which architectures it serves and what
/// to hand each kind of client.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArchRule {
    /// Architectures (RFC 4578 option 93 values) this row serves.
    pub archs: Vec<Arch>,
    /// Boot file name for `PXEClient` (TFTP).
    pub tftp_file: Option<String>,
    /// Boot URL for `HTTPClient` (UEFI HTTP Boot).
    pub http_url: Option<String>,
    /// The boot server that holds [`tftp_file`](Self::tftp_file): sent to a `PXEClient` as `siaddr`
    /// and option 66. `None` uses [`ServerConfig::next_server`]. An HTTP URL names its own host.
    pub boot_server: Option<Ipv4Addr>,
}

/// What to hand a client that announced itself as iPXE (user class `iPXE`, option 77) instead of
/// the per-architecture boot program. Handing it the same program again would make it chainload
/// itself forever. Either target may be absent; a client class without a target falls back to the
/// architecture table.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct IpxeScript {
    /// Script file name for `PXEClient` (TFTP).
    pub tftp_file: Option<String>,
    /// Script URL for `HTTPClient` (UEFI HTTP Boot).
    pub http_url: Option<String>,
}

/// Boot file selection by client architecture and class.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BootTable {
    /// Replacement target for clients whose user class is `iPXE`; `None` disables the rule.
    pub ipxe: Option<IpxeScript>,
    /// Rows, consulted for each architecture the client offers, most
    /// preferred first; the first row with a target for the client's class
    /// wins.
    pub rules: Vec<ArchRule>,
}

impl BootTable {
    /// [`select`](Self::select), except that a client announcing itself as iPXE gets the
    /// [`IpxeScript`] target for its class when one is configured.
    #[must_use]
    pub fn select_for(&self, kind: ClientKind, archs: &[Arch], ipxe: bool) -> Option<&str> {
        if ipxe {
            if let Some(s) = &self.ipxe {
                let t = match kind {
                    ClientKind::Pxe => s.tftp_file.as_deref(),
                    ClientKind::Http => s.http_url.as_deref(),
                };
                if t.is_some() {
                    return t;
                }
            }
        }
        self.select(kind, archs)
    }

    /// Pick the boot target for a client. A client that states no
    /// architecture is treated as architecture 0 (BIOS).
    #[must_use]
    pub fn select(&self, kind: ClientKind, archs: &[Arch]) -> Option<&str> {
        self.select_rule(kind, archs).map(|(_, t)| t)
    }

    /// [`select`](Self::select), with the row the target came from.
    fn select_rule(&self, kind: ClientKind, archs: &[Arch]) -> Option<(&ArchRule, &str)> {
        let default = [Arch::INTEL_X86PC];
        let archs = if archs.is_empty() {
            &default[..]
        } else {
            archs
        };
        for a in archs {
            for r in self.rules.iter().filter(|r| r.archs.contains(a)) {
                let t = match kind {
                    ClientKind::Pxe => r.tftp_file.as_deref(),
                    ClientKind::Http => r.http_url.as_deref(),
                };
                if let Some(t) = t {
                    return Some((r, t));
                }
            }
        }
        None
    }
}

/// Address pool and network parameters for [`Mode::Full`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PoolConfig {
    /// First assignable address.
    pub first: Ipv4Addr,
    /// Last assignable address.
    pub last: Ipv4Addr,
    /// Subnet mask handed to clients.
    pub subnet_mask: Ipv4Addr,
    /// Routers handed to clients.
    pub routers: Vec<Ipv4Addr>,
    /// DNS servers handed to clients.
    pub dns: Vec<Ipv4Addr>,
    /// Lease length in seconds.
    pub lease_secs: u32,
    /// How long an offered address is held, in seconds.
    pub offer_hold_secs: u32,
}

/// Two-step `ProxyDHCP`: the offer carries a boot menu and the boot file is
/// delivered by the port 4011 ACK.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MenuConfig {
    /// Boot server type advertised in `PXE_BOOT_SERVERS` and `PXE_BOOT_MENU`.
    pub boot_server_type: u16,
    /// Menu entry text.
    pub menu_text: String,
    /// Prompt text.
    pub prompt: String,
    /// Prompt timeout in seconds.
    pub timeout: u8,
}

/// `ProxyDHCP` settings.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProxyConfig {
    /// Also answer `HTTPClient` requests (default: `PXEClient` only).
    pub answer_http: bool,
    /// Use the two-step menu flow instead of putting the boot file in the
    /// offer.
    pub menu: Option<MenuConfig>,
}

/// Server operating mode.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Mode {
    /// Assign addresses from a pool and supply boot information.
    Full(PoolConfig),
    /// Supply boot information only; never assign addresses.
    Proxy(ProxyConfig),
}

/// Server configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerConfig {
    /// This server's own address: used as server identifier.
    pub server_ip: Ipv4Addr,
    /// Next server (`siaddr`, option 66) for TFTP boot files. Usually the
    /// same as `server_ip`.
    pub next_server: Ipv4Addr,
    /// Operating mode.
    pub mode: Mode,
    /// Boot file table.
    pub boot: BootTable,
    /// Largest reply to build, bounded further by the client's option 57.
    pub max_reply_len: usize,
}

/// A received datagram plus context.
#[derive(Debug, Clone, Copy)]
pub struct Received<'a> {
    /// UDP payload.
    pub data: &'a [u8],
    /// Source address and port.
    pub src: SocketAddrV4,
    /// Local UDP port it arrived on (67 or 4011).
    pub local_port: u16,
    /// Monotonic seconds supplied by the caller.
    pub now: u64,
}

/// A datagram to send.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Datagram {
    /// Destination address and port.
    pub dst: SocketAddrV4,
    /// Local UDP port to send from (67 or 4011).
    pub src_port: u16,
    /// Hardware address to unicast to at layer 2 when `dst` is the not yet
    /// configured client's `yiaddr` (RFC 2131 section 4.1); `None` otherwise.
    pub dst_hw: Option<Vec<u8>>,
    /// UDP payload.
    pub payload: Vec<u8>,
}

struct ClientInfo {
    kind: ClientKind,
    archs: Vec<Arch>,
    /// Option 77 carries the class `iPXE`.
    ipxe: bool,
}

/// Name service information passed to `HTTPClient` clients, for a boot URI whose host is a registered
/// name (UEFI 2.11 24.7.4.1.1 and 24.7.5: the client records "optional name server" information from an
/// offer, needed only when the URI has a name). Nothing here is required: a server without it still
/// serves every boot URI whose host is an IP address.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NameInfo {
    /// Domain name servers, sent as option 6 (RFC 2132 3.8) unless the reply already carries option 6
    /// from the address pool. At most 63, so the list fits one option.
    pub dns: Vec<Ipv4Addr>,
    /// Domain name, sent as option 15 (RFC 2132 3.17): letters, digits, `-` and `.` only, at most 255
    /// octets. UEFI does not mention option 15; it is passed through only when configured.
    pub domain: Option<String>,
}

impl NameInfo {
    fn validate(&self) -> Result<(), ConfigError> {
        if self.dns.len() > 63 {
            return Err(ConfigError("more than 63 name servers do not fit option 6"));
        }
        if self
            .dns
            .iter()
            .any(|a| a.is_unspecified() || a.is_broadcast() || a.is_multicast())
        {
            return Err(ConfigError(
                "name server is unspecified, broadcast or multicast",
            ));
        }
        if let Some(d) = &self.domain {
            let ok = !d.is_empty()
                && d.len() <= 255
                && d.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.');
            if !ok {
                return Err(ConfigError(
                    "domain name must be 1 to 255 of letters, digits, '-' and '.'",
                ));
            }
        }
        Ok(())
    }
}

/// Service to plain BOOTP clients: requests without option 53. Off unless
/// [`Server::with_bootp`] is called, because a DHCP server's support of BOOTP clients is at the
/// administrator's discretion (RFC 1534 section 2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BootpConfig {
    /// The boot file named in `file`: 1 to 127 octets. A BOOTP client states no architecture, so
    /// there is one file and the boot table is not consulted.
    pub boot_file: String,
    /// Give a client that has no address one from the pool, with an infinite lease
    /// ([`Mode::Full`] only). RFC 1534 section 2 requires this to be a switch of its own that is
    /// off unless the administrator turns it on. With it off, only a client that already has an
    /// address (`ciaddr`) is answered.
    pub automatic_addresses: bool,
}

/// The largest BOOTREPLY: the 300-octet BOOTP packet (RFC 951 section 3).
const BOOTREPLY_LEN: usize = dhcpkit::v4::MIN_PACKET;
/// Octets for option data in a BOOTREPLY: what follows the magic cookie, less END.
const BOOTREPLY_OPTION_ROOM: usize = BOOTREPLY_LEN - dhcpkit::v4::FIXED_LEN - 1;

/// What the boot table gives one client.
struct Target<'a> {
    file: &'a str,
    server: Ipv4Addr,
}

/// The server state machine.
#[derive(Debug)]
pub struct Server {
    cfg: ServerConfig,
    leases: Option<Leases>,
    names: NameInfo,
    bootp: Option<BootpConfig>,
    pxe_vendor_option: bool,
}

impl Server {
    /// Validate `cfg` and build a server.
    ///
    /// # Errors
    /// [`ConfigError`] for an empty or oversized pool, zero lease time, a
    /// zero `max_reply_len`, an HTTP boot URL that is not an absolute `http` URI, or a boot table
    /// row whose boot server is unspecified, broadcast or multicast.
    pub fn new(cfg: ServerConfig) -> Result<Self, ConfigError> {
        if cfg.max_reply_len < 300 {
            return Err(ConfigError("max_reply_len below 300"));
        }
        // A boot URL is placed in option 67 as configured, so it must be an absolute `http` URI
        // that the RFC 3986 grammar accepts (ROADMAP `httpboot.uri`); `https` is refused.
        let urls = cfg
            .boot
            .rules
            .iter()
            .filter_map(|r| r.http_url.as_deref())
            .chain(cfg.boot.ipxe.iter().filter_map(|s| s.http_url.as_deref()));
        for u in urls {
            BootUri::http_boot_long(u)
                .map_err(|_| ConfigError("HTTP boot URL is not an absolute http URI"))?;
        }
        if cfg
            .boot
            .rules
            .iter()
            .filter_map(|r| r.boot_server)
            .any(|a| a.is_unspecified() || group_address(a))
        {
            return Err(ConfigError(
                "boot server of a boot table row is unspecified, broadcast or multicast",
            ));
        }
        let leases = match &cfg.mode {
            Mode::Full(p) => {
                let (f, l) = (u32::from(p.first), u32::from(p.last));
                if f > l {
                    return Err(ConfigError("pool first is after last"));
                }
                if u64::from(l - f) + 1 > MAX_POOL {
                    return Err(ConfigError("pool larger than 65536 addresses"));
                }
                if p.lease_secs == 0 || p.offer_hold_secs == 0 {
                    return Err(ConfigError("lease and offer hold must be non-zero"));
                }
                Some(Leases::new(f, l))
            }
            Mode::Proxy(pc) => {
                if let Some(m) = &pc.menu {
                    // Intel PXE 2.1 Table 2-1 (p.20-21): menu type 0 is "local
                    // boot", 9 to 32767 are reserved, "desclen cannot be 0",
                    // and each sub-option holds at most 255 octets.
                    if m.boot_server_type == server_type::MENU_LOCAL_BOOT
                        || server_type::is_reserved(m.boot_server_type)
                    {
                        return Err(ConfigError(
                            "menu boot server type is local boot (0) or reserved (9..=32767)",
                        ));
                    }
                    if m.menu_text.is_empty() || m.menu_text.len() > 252 {
                        return Err(ConfigError("menu text must be 1 to 252 octets"));
                    }
                    if m.prompt.len() > 254 {
                        return Err(ConfigError("menu prompt over 254 octets"));
                    }
                }
                None
            }
        };
        Ok(Self {
            cfg,
            leases,
            names: NameInfo::default(),
            bootp: None,
            pxe_vendor_option: false,
        })
    }

    /// Answer plain BOOTP clients as `bootp` says.
    ///
    /// # Errors
    /// [`ConfigError`] for a boot file that is empty or does not fit the `file` field, or automatic
    /// addresses on a server that has no pool.
    pub fn with_bootp(mut self, bootp: BootpConfig) -> Result<Self, ConfigError> {
        let file = bootp.boot_file.as_bytes();
        if file.is_empty() || file.len() > 127 || file.contains(&0) {
            return Err(ConfigError("BOOTP boot file must be 1 to 127 octets"));
        }
        if bootp.automatic_addresses && !self.assigns_addresses() {
            return Err(ConfigError(
                "automatic BOOTP addresses need a server with an address pool",
            ));
        }
        self.bootp = Some(bootp);
        Ok(self)
    }

    /// In [`Mode::Full`], put option 43 with `PXE_DISCOVERY_CONTROL` "use the boot file" in the OFFER
    /// and ACK of a `PXEClient` that is given a boot file, as a `ProxyDHCP` offer always does. Off by
    /// default, so a full-mode reply is unchanged unless asked; `HTTPClient` replies never carry it,
    /// and a proxy offer is not affected.
    #[must_use]
    pub fn with_pxe_vendor_option(mut self, on: bool) -> Self {
        self.pxe_vendor_option = on;
        self
    }

    /// Set the name service information passed to `HTTPClient` clients.
    ///
    /// # Errors
    /// [`ConfigError`] for more than 63 servers, a server that is unspecified, broadcast or multicast,
    /// or a domain name that is empty, over 255 octets or has a character other than a letter, digit,
    /// `-` or `.`.
    pub fn with_name_info(mut self, names: NameInfo) -> Result<Self, ConfigError> {
        names.validate()?;
        self.names = names;
        Ok(self)
    }

    /// Whether any name server is known: the pool's (full mode) or [`NameInfo::dns`].
    fn dns_known(&self) -> bool {
        !self.names.dns.is_empty() || matches!(&self.cfg.mode, Mode::Full(p) if !p.dns.is_empty())
    }

    /// Configured HTTP boot URLs whose host is a registered name while no name server is configured.
    /// The server offers none of them (a client could not resolve the host); a caller logs this list
    /// at startup.
    #[must_use]
    pub fn unresolvable_http_targets(&self) -> Vec<&str> {
        if self.dns_known() {
            return Vec::new();
        }
        self.cfg
            .boot
            .rules
            .iter()
            .filter_map(|r| r.http_url.as_deref())
            .chain(
                self.cfg
                    .boot
                    .ipxe
                    .iter()
                    .filter_map(|s| s.http_url.as_deref()),
            )
            .filter(|u| BootUri::http_boot_long(u).is_ok_and(|b| b.needs_name_server()))
            .collect()
    }

    /// The boot target for a client, with the HTTP rule applied: a URL whose host is a name is not
    /// offered while no name server is configured. A target from a row of the boot table comes with
    /// that row's boot server; the iPXE script is not a row and keeps the configured next server.
    fn target_for(&self, ci: &ClientInfo) -> Option<Target<'_>> {
        let script = self.cfg.boot.ipxe.as_ref().filter(|_| ci.ipxe);
        let script = script.and_then(|s| match ci.kind {
            ClientKind::Pxe => s.tftp_file.as_deref(),
            ClientKind::Http => s.http_url.as_deref(),
        });
        let (file, server) = if let Some(file) = script {
            (file, None)
        } else {
            let (rule, file) = self.cfg.boot.select_rule(ci.kind, &ci.archs)?;
            (file, rule.boot_server)
        };
        if ci.kind == ClientKind::Http
            && !self.dns_known()
            && BootUri::http_boot_long(file).is_ok_and(|b| b.needs_name_server())
        {
            return None;
        }
        Some(Target {
            file,
            server: server.unwrap_or(self.cfg.next_server),
        })
    }

    /// Whether `req` comes from a boot client for which the boot table has nothing to offer. No
    /// default image stands in: the server offers none, and a caller logs the refusal.
    #[must_use]
    pub fn has_no_boot_target(&self, req: &Message) -> bool {
        Self::classify(req).is_some_and(|ci| self.target_for(&ci).is_none())
    }

    /// Whether this server hands out addresses ([`Mode::Full`]) rather than
    /// only boot information ([`Mode::Proxy`]).
    #[must_use]
    pub fn assigns_addresses(&self) -> bool {
        matches!(self.cfg.mode, Mode::Full(_))
    }

    /// Process one received datagram. Malformed or irrelevant packets yield
    /// no replies.
    pub fn handle(&mut self, rx: &Received<'_>) -> Vec<Datagram> {
        let Ok(msg) = Message::decode(rx.data) else {
            return Vec::new();
        };
        if msg.op != Op::Request {
            return Vec::new();
        }
        // The lease table keys every client by this identifier, twice. A
        // single option is at most 255 octets; RFC 3396 concatenation can
        // build one of 64 KiB, so cap it before it is stored.
        if msg
            .options
            .get(code::CLIENT_ID)
            .is_some_and(|id| id.len() > MAX_CLIENT_ID)
        {
            return Vec::new();
        }
        // RFC 1534 section 2: a message without the DHCP Message Type option is from a BOOTP
        // client, and one with it is from a DHCP client, whatever its value.
        if !msg.options.contains(code::MESSAGE_TYPE) {
            return self.handle_bootp(rx, &msg).into_iter().collect();
        }
        let Some(mt) = msg.message_type() else {
            return Vec::new();
        };
        // Direct unicast to someone else's server id is not for us.
        if let Some(sid) = msg.options.get_ipv4(code::SERVER_ID) {
            if sid != self.cfg.server_ip && mt != MessageType::Request {
                return Vec::new();
            }
        }
        let out = match self.cfg.mode {
            Mode::Full(_) => self.handle_full(rx, &msg, mt),
            Mode::Proxy(_) => self.handle_proxy(rx, &msg, mt),
        };
        out.into_iter().collect()
    }

    fn classify(msg: &Message) -> Option<ClientInfo> {
        // `classify` lets the architecture option win and reports a disagreement, but the family a
        // reply speaks is the class the client announced: UEFI 24.7.4.1.1 has a service answer a
        // request whose option 60 is `HTTPClient` with `HTTPClient`, whatever option 93 holds. The
        // architecture list still selects the boot target.
        let c = classify(
            msg.options.get(code::VENDOR_CLASS),
            msg.options.get(code::CLIENT_ARCH),
        );
        if c.class == Class::NotPxe {
            return None;
        }
        let ipxe = msg
            .options
            .get(code::USER_CLASS)
            .and_then(|v| UserClasses::parse(v).ok())
            .is_some_and(|u| u.is_ipxe());
        Some(ClientInfo {
            kind: c.vendor?.kind,
            archs: c.archs,
            ipxe,
        })
    }

    fn base_reply(&self, req: &Message, mt: MessageType) -> Message {
        let mut r = req.reply_skeleton();
        r.options.set(code::MESSAGE_TYPE, [mt.to_u8()]);
        r.options.set_ipv4(code::SERVER_ID, self.cfg.server_ip);
        // RFC 6842 section 3: a client identifier the client sent comes back unaltered in OFFER, ACK and
        // NAK, and one it did not send is never added.
        if let Some(id) = req.options.get(code::CLIENT_ID) {
            r.options.set(code::CLIENT_ID, id);
        }
        r
    }

    /// Echo class and PXE identification options (RFC 4578 sections 2.1 to
    /// 2.3 require 93, 94 and 97 in server packets too).
    fn echo_identity(req: &Message, reply: &mut Message, kind: ClientKind) {
        reply
            .options
            .set(code::VENDOR_CLASS, kind.class_str().as_bytes());
        for c in [code::CLIENT_ARCH, code::CLIENT_NDI, code::CLIENT_UUID] {
            if let Some(v) = req.options.get(c) {
                reply.options.set(c, v);
            }
        }
    }

    fn add_boot_fields(
        &self,
        req: &Message,
        reply: &mut Message,
        ci: &ClientInfo,
        target: &Target<'_>,
    ) {
        match ci.kind {
            ClientKind::Pxe => {
                reply.siaddr = target.server;
                if target.file.len() <= 127 {
                    reply.file = target.file.as_bytes().to_vec();
                }
                reply
                    .options
                    .set(code::TFTP_SERVER_NAME, target.server.to_string());
                reply.options.set(code::BOOTFILE_NAME, target.file);
            }
            ClientKind::Http => {
                reply.options.set(code::BOOTFILE_NAME, target.file);
                self.add_name_options(reply);
            }
        }
        Self::echo_identity(req, reply, ci.kind);
    }

    /// Pass the configured name service information to an `HTTPClient` (ROADMAP `httpboot.options`).
    /// A name server already set by the address pool is kept.
    fn add_name_options(&self, reply: &mut Message) {
        if !self.names.dns.is_empty() && !reply.options.contains(code::DNS) {
            reply.options.set_ipv4_list(code::DNS, &self.names.dns);
        }
        if let Some(d) = &self.names.domain {
            reply.options.set(code::DOMAIN_NAME, d.as_bytes());
        }
    }

    fn max_len(&self, req: &Message) -> usize {
        let asked = req.options.maximum_message_size().map_or(576, usize::from);
        asked.min(self.cfg.max_reply_len)
    }

    /// Encode and address a reply (RFC 2131 section 4.1).
    fn send(&self, req: &Message, reply: &mut Message) -> Vec<Datagram> {
        let nak = reply.message_type() == Some(MessageType::Nak);
        let mut dst_hw = None;
        let dst = if !req.giaddr.is_unspecified() {
            if group_address(req.giaddr) {
                // A relay agent address is a unicast address; a request that
                // names the limited broadcast or a group would turn the
                // reply into a broadcast or multicast.
                return Vec::new();
            }
            if nak {
                reply.flags |= 0x8000;
            }
            SocketAddrV4::new(req.giaddr, SERVER_PORT)
        } else if nak {
            SocketAddrV4::new(Ipv4Addr::BROADCAST, CLIENT_PORT)
        } else if !req.ciaddr.is_unspecified() {
            if group_address(req.ciaddr) {
                return Vec::new();
            }
            SocketAddrV4::new(req.ciaddr, CLIENT_PORT)
        } else if req.broadcast() || reply.yiaddr.is_unspecified() {
            SocketAddrV4::new(Ipv4Addr::BROADCAST, CLIENT_PORT)
        } else {
            dst_hw = Some(req.hw_addr().to_vec());
            SocketAddrV4::new(reply.yiaddr, CLIENT_PORT)
        };
        match reply.encode(self.max_len(req)) {
            Ok(payload) => vec![Datagram {
                dst,
                src_port: SERVER_PORT,
                dst_hw,
                payload,
            }],
            Err(_) => Vec::new(),
        }
    }

    // ---------------------------------------------------------------- full

    fn lease_opts(r: &mut Message, p: &PoolConfig) {
        r.options.set_u32(code::LEASE_TIME, p.lease_secs);
        r.options.set_u32(code::RENEWAL_TIME, p.lease_secs / 2);
        r.options
            .set_u32(code::REBINDING_TIME, p.lease_secs / 8 * 7);
        Self::net_opts(r, p);
    }

    fn net_opts(r: &mut Message, p: &PoolConfig) {
        r.options.set_ipv4(code::SUBNET_MASK, p.subnet_mask);
        if !p.routers.is_empty() {
            r.options.set_ipv4_list(code::ROUTER, &p.routers);
        }
        if !p.dns.is_empty() {
            r.options.set_ipv4_list(code::DNS, &p.dns);
        }
    }

    fn handle_full(
        &mut self,
        rx: &Received<'_>,
        req: &Message,
        mt: MessageType,
    ) -> Option<Datagram> {
        let Mode::Full(pool) = self.cfg.mode.clone() else {
            return None;
        };
        let key = req.client_key();
        let ci = Self::classify(req);
        let sid = req.options.get_ipv4(code::SERVER_ID);
        let ours = sid.is_none_or(|s| s == self.cfg.server_ip);
        let now = rx.now;
        let leases = self.leases.as_mut()?;
        match mt {
            MessageType::Discover => {
                let requested = req.options.get_ipv4(code::REQUESTED_IP).map(u32::from);
                let ip = leases.allocate(&key, requested, now, u64::from(pool.offer_hold_secs))?;
                let mut r = self.compose_offer(req, Some(Ipv4Addr::from(ip)))?;
                self.send(req, &mut r).pop()
            }
            MessageType::Request => {
                if !ours {
                    // The client chose another server: drop our offer.
                    leases.release(&key);
                    return None;
                }
                let held = leases.find(&key, now);
                let requested = req.options.get_ipv4(code::REQUESTED_IP);
                let decision = if sid.is_some() {
                    // SELECTING
                    match (held, requested) {
                        (Some(h), Some(r)) if Ipv4Addr::from(h) == r => Ok(h),
                        (_, None) => return None,
                        _ => Err(()),
                    }
                } else if let Some(want) = requested {
                    // INIT-REBOOT
                    let w = u32::from(want);
                    match held {
                        Some(h) if h == w => Ok(h),
                        Some(_) => Err(()),
                        None if !same_subnet(want, self.cfg.server_ip, pool.subnet_mask) => Err(()),
                        None => return None,
                    }
                } else if !req.ciaddr.is_unspecified() {
                    // RENEWING / REBINDING
                    match held {
                        Some(h) if Ipv4Addr::from(h) == req.ciaddr => Ok(h),
                        Some(_) => Err(()),
                        None => return None,
                    }
                } else {
                    return None;
                };
                let mut r = if let Ok(ip) = decision {
                    leases.bind(ip, &key, now, u64::from(pool.lease_secs));
                    let mut r = self.base_reply(req, MessageType::Ack);
                    r.yiaddr = Ipv4Addr::from(ip);
                    r.ciaddr = req.ciaddr;
                    Self::lease_opts(&mut r, &pool);
                    self.maybe_boot(req, &mut r, ci.as_ref());
                    r
                } else {
                    let mut r = self.base_reply(req, MessageType::Nak);
                    r.options.set(code::MESSAGE, "wrong address");
                    r
                };
                self.send(req, &mut r).pop()
            }
            MessageType::Decline => {
                if ours {
                    if let Some(ip) = req.options.get_ipv4(code::REQUESTED_IP) {
                        leases.decline(u32::from(ip), &key, now, DECLINE_QUARANTINE_SECS);
                    }
                }
                None
            }
            MessageType::Release => {
                if ours && leases.find(&key, now) == Some(u32::from(req.ciaddr)) {
                    leases.release(&key);
                }
                None
            }
            MessageType::Inform => {
                let mut r = self.base_reply(req, MessageType::Ack);
                r.ciaddr = req.ciaddr;
                Self::net_opts(&mut r, &pool);
                self.maybe_boot(req, &mut r, ci.as_ref());
                self.send(req, &mut r).pop()
            }
            MessageType::Offer | MessageType::Ack | MessageType::Nak => None,
        }
    }

    fn maybe_boot(&self, req: &Message, reply: &mut Message, ci: Option<&ClientInfo>) {
        let Some(ci) = ci else { return };
        if let Some(t) = self.target_for(ci) {
            self.add_boot_fields(req, reply, ci, &t);
            if self.pxe_vendor_option && ci.kind == ClientKind::Pxe {
                // Intel PXE 2.1 Table 2-1: sub-option 6 (1 octet), bit 3 "use the boot file named in
                // the reply"; `encode` ends the option with sub-option 255.
                let v = PxeVendorOptions {
                    discovery_control: Some(discovery::USE_BOOTFILE),
                    ..Default::default()
                };
                if let Ok(v) = v.encode() {
                    reply.options.set(code::VENDOR_SPECIFIC, v);
                }
            }
        }
    }

    // --------------------------------------------------------------- bootp

    /// A BOOTREPLY to a BOOTREQUEST without option 53 (RFC 951 section 7.3, RFC 1534 section 2,
    /// RFC 1542 section 5.4): `file` and `siaddr` filled, no DHCP message type, at most 300 octets.
    fn handle_bootp(&mut self, rx: &Received<'_>, req: &Message) -> Option<Datagram> {
        let cfg = self.bootp.as_ref()?;
        // RFC 951 7.3: the BOOTP server port only; a request for a server of another name (this
        // one has none) or for a file this server does not have is discarded.
        if rx.local_port != SERVER_PORT
            || !req.sname.is_empty()
            || !(req.file.is_empty() || req.file == cfg.boot_file.as_bytes())
        {
            return None;
        }
        if group_address(req.ciaddr) || group_address(req.giaddr) {
            return None;
        }
        let mut r = req.reply_skeleton();
        r.siaddr = self.cfg.next_server;
        r.file = cfg.boot_file.as_bytes().to_vec();
        r.ciaddr = req.ciaddr;
        if req.ciaddr.is_unspecified() {
            // Without an address the client can only be served one from the pool, and only if the
            // administrator switched that on.
            if !cfg.automatic_addresses || req.hlen == 0 {
                return None;
            }
            let leases = self.leases.as_mut()?;
            let key = req.client_key();
            let ip = leases.allocate(&key, None, rx.now, u64::MAX)?;
            // RFC 1534 section 2: an infinite lease, as the client knows nothing of leases.
            leases.bind(ip, &key, rx.now, u64::MAX);
            r.yiaddr = Ipv4Addr::from(ip);
        }
        if let (true, Mode::Full(pool)) = (req.has_cookie, &self.cfg.mode) {
            Self::vendor_extensions(&mut r, pool);
        }
        let mut payload = r.encode(BOOTREPLY_LEN).ok()?;
        payload.truncate(BOOTREPLY_LEN);
        if !req.has_cookie {
            // A client that sent no magic cookie gets none back: a zero vendor area (RFC 951 3).
            payload[dhcpkit::v4::HEADER_LEN..].fill(0);
        }
        // RFC 1542 section 5.4: `ciaddr` first, then `giaddr`, then the broadcast flag.
        let mut dst_hw = None;
        let dst = if !req.ciaddr.is_unspecified() {
            SocketAddrV4::new(req.ciaddr, CLIENT_PORT)
        } else if !req.giaddr.is_unspecified() {
            SocketAddrV4::new(req.giaddr, SERVER_PORT)
        } else if req.broadcast() {
            SocketAddrV4::new(Ipv4Addr::BROADCAST, CLIENT_PORT)
        } else {
            dst_hw = Some(req.hw_addr().to_vec());
            SocketAddrV4::new(r.yiaddr, CLIENT_PORT)
        };
        Some(Datagram {
            dst,
            src_port: SERVER_PORT,
            dst_hw,
            payload,
        })
    }

    /// The pool's network parameters as RFC 1497 vendor extensions, as far as they fit a
    /// BOOTREPLY: subnet mask first (RFC 2132 section 3.3), then routers, then name servers.
    fn vendor_extensions(r: &mut Message, p: &PoolConfig) {
        let mut room = BOOTREPLY_OPTION_ROOM;
        let mut fits = |addresses: usize| {
            let need = 2 + 4 * addresses;
            let ok = addresses > 0 && need <= room;
            if ok {
                room -= need;
            }
            ok
        };
        if fits(1) {
            r.options.set_ipv4(code::SUBNET_MASK, p.subnet_mask);
        }
        if fits(p.routers.len()) {
            r.options.set_ipv4_list(code::ROUTER, &p.routers);
        }
        if fits(p.dns.len()) {
            r.options.set_ipv4_list(code::DNS, &p.dns);
        }
    }

    /// Compose the DHCPOFFER for a DISCOVER: the one place both server modes build an offer.
    ///
    /// - Full mode (`yiaddr` is the address the pool allocated): the lease options, and the boot fields
    ///   when the client is a boot client with a target in the boot table.
    /// - Proxy mode (`yiaddr` must be `None`): `yiaddr` stays zero (Intel PXE 2.1 2.2.3 and Table 2-3),
    ///   with either the boot fields and option 43 `PXE_DISCOVERY_CONTROL` "use the boot file" bit, or,
    ///   in the two-step menu flow, option 43 carrying `PXE_BOOT_SERVERS`, `PXE_BOOT_MENU`,
    ///   `PXE_MENU_PROMPT` and the discovery control bits that send the client to unicast discovery.
    ///
    /// For a boot client the offer carries option 60 `PXEClient` (or `HTTPClient`) and echoes the client's
    /// options 93, 94 and 97 where it sent them: RFC 4578 sections 2.1 to 2.3 say each "MUST be present
    /// in all DHCP and PXE packets sent by PXE-compliant clients and servers". An option the client did
    /// not send is not invented. A client identifier (option 61) it sent comes back unaltered
    /// (RFC 6842 section 3).
    ///
    /// `None` when there is no offer to make: a proxy for a client it has no target for or does not
    /// answer, a proxy given an address, or full mode without one.
    #[must_use]
    pub fn compose_offer(&self, req: &Message, yiaddr: Option<Ipv4Addr>) -> Option<Message> {
        let ci = Self::classify(req);
        match &self.cfg.mode {
            Mode::Full(pool) => {
                let mut r = self.base_reply(req, MessageType::Offer);
                r.yiaddr = yiaddr?;
                Self::lease_opts(&mut r, pool);
                self.maybe_boot(req, &mut r, ci.as_ref());
                Some(r)
            }
            Mode::Proxy(pc) => {
                if yiaddr.is_some() {
                    return None;
                }
                let ci = ci?;
                if ci.kind == ClientKind::Http && !pc.answer_http {
                    return None;
                }
                let target = self.target_for(&ci)?;
                let mut r = self.base_reply(req, MessageType::Offer);
                Self::echo_identity(req, &mut r, ci.kind);
                match (&pc.menu, ci.kind) {
                    (Some(m), ClientKind::Pxe) => {
                        // The menu sends the client to this server; the row's boot server is in
                        // the port 4011 ACK.
                        let v = PxeVendorOptions {
                            boot_servers: vec![BootServer {
                                kind: m.boot_server_type,
                                addrs: vec![self.cfg.server_ip],
                            }],
                            boot_menu: vec![MenuItem {
                                kind: m.boot_server_type,
                                desc: m.menu_text.clone().into_bytes(),
                            }],
                            menu_prompt: Some(MenuPrompt {
                                timeout: m.timeout,
                                prompt: m.prompt.clone().into_bytes(),
                            }),
                            // Note #3: send the client straight to unicast
                            // discovery of the listed server, because this
                            // proxy does not answer a broadcast REQUEST on 67.
                            discovery_control: Some(
                                discovery::NO_BROADCAST
                                    | discovery::NO_MULTICAST
                                    | discovery::ONLY_LISTED_SERVERS,
                            ),
                            ..Default::default()
                        };
                        r.options.set(code::VENDOR_SPECIFIC, v.encode().ok()?);
                    }
                    (None, ClientKind::Pxe) => {
                        self.add_boot_fields(req, &mut r, &ci, &target);
                        let v = PxeVendorOptions {
                            discovery_control: Some(discovery::USE_BOOTFILE),
                            ..Default::default()
                        };
                        r.options.set(code::VENDOR_SPECIFIC, v.encode().ok()?);
                    }
                    (_, ClientKind::Http) => self.add_boot_fields(req, &mut r, &ci, &target),
                }
                Some(r)
            }
        }
    }

    // --------------------------------------------------------------- proxy

    fn handle_proxy(&self, rx: &Received<'_>, req: &Message, mt: MessageType) -> Option<Datagram> {
        let Mode::Proxy(pc) = &self.cfg.mode else {
            return None;
        };
        let ci = Self::classify(req)?;
        if ci.kind == ClientKind::Http && !pc.answer_http {
            return None;
        }
        let target = self.target_for(&ci)?;
        let on_proxy_port = rx.local_port == PROXY_PORT;
        match (mt, on_proxy_port) {
            (MessageType::Discover, false) => {
                let mut r = self.compose_offer(req, None)?;
                self.send(req, &mut r).pop()
            }
            (MessageType::Request | MessageType::Inform, true) => {
                self.boot_service_ack(rx, req, &ci, &target, pc, mt)
            }
            (MessageType::Inform, false) => {
                let mut r = self.base_reply(req, MessageType::Ack);
                self.add_boot_fields(req, &mut r, &ci, &target);
                self.send(req, &mut r).pop()
            }
            _ => None,
        }
    }

    /// The boot service's DHCPACK on port 4011 (Intel PXE 2.1 2.4.5 Table 2-5
    /// and 2.5.3): always `ciaddr` 0, the ACK goes to the client's source port,
    /// and option 43 carries the boot item the server provides.
    fn boot_service_ack(
        &self,
        rx: &Received<'_>,
        req: &Message,
        ci: &ClientInfo,
        target: &Target<'_>,
        pc: &ProxyConfig,
        mt: MessageType,
    ) -> Option<Datagram> {
        // The ACK goes to the source address of the request. A client that
        // is on 4011 already has an address, so a broadcast, group or
        // unspecified source (or port 0) is a forgery meant to make this
        // reply reach someone else.
        if group_address(*rx.src.ip()) || rx.src.ip().is_unspecified() || rx.src.port() == 0 {
            return None;
        }
        if mt == MessageType::Request {
            if let Some(sid) = req.options.get_ipv4(code::SERVER_ID) {
                if sid != self.cfg.server_ip {
                    return None;
                }
            }
        }
        let asked = match req.options.get(code::VENDOR_SPECIFIC) {
            Some(v) => PxeVendorOptions::decode(v).ok()?.boot_item,
            None => None,
        };
        // Table 2-1: with no boot item, type 0 and layer 0 are assumed.
        let item = asked.unwrap_or(BootItem { kind: 0, layer: 0 });
        // Note #6 and 2.5.3: only layer 0 is provided here; any other layer,
        // and every credentials request (layer MSB set), gets no answer.
        if item.layer != 0 {
            return None;
        }
        if let (Some(m), Some(_)) = (&pc.menu, asked) {
            // Honour a menu choice: only our own type is served.
            if item.kind != m.boot_server_type {
                return None;
            }
        }
        let mut r = self.base_reply(req, MessageType::Ack);
        self.add_boot_fields(req, &mut r, ci, target);
        if ci.kind == ClientKind::Pxe {
            let v = PxeVendorOptions {
                boot_item: Some(item),
                ..Default::default()
            };
            r.options.set(code::VENDOR_SPECIFIC, v.encode().ok()?);
            // Table 2-5 lists "97 & 61": the client's request carries both (Table 2-4), and
            // `base_reply` returns option 61 unaltered. Where the client sent no option 61, none is
            // added: RFC 6842 section 3 says a server MUST NOT, and it is later than the PXE text.
        }
        match r.encode(self.max_len(req)) {
            Ok(payload) => Some(Datagram {
                dst: rx.src,
                src_port: PROXY_PORT,
                dst_hw: None,
                payload,
            }),
            Err(_) => None,
        }
    }
}

/// The limited broadcast or a multicast group: never a unicast reply target.
fn group_address(a: Ipv4Addr) -> bool {
    a.is_broadcast() || a.is_multicast()
}

fn same_subnet(a: Ipv4Addr, b: Ipv4Addr, mask: Ipv4Addr) -> bool {
    let m = u32::from(mask);
    u32::from(a) & m == u32::from(b) & m
}
