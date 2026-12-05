//! Sans-I/O `DHCPv4` server: a full server with a small lease pool, or a
//! `ProxyDHCP` responder that only supplies boot information.

use std::net::{Ipv4Addr, SocketAddrV4};

use super::lease::Leases;
use super::message::{Message, MessageType, Op};
use super::options::code;
use crate::error::ConfigError;
use crate::pxe::{
    Arch, BootItem, BootServer, ClientKind, MenuItem, MenuPrompt, PxeVendorOptions, VendorClass,
    discovery, parse_arch_list, server_type,
};
use crate::user_class::UserClasses;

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
                if t.is_some() {
                    return t;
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

/// The server state machine.
#[derive(Debug)]
pub struct Server {
    cfg: ServerConfig,
    leases: Option<Leases>,
}

impl Server {
    /// Validate `cfg` and build a server.
    ///
    /// # Errors
    /// [`ConfigError`] for an empty or oversized pool, zero lease time, or a
    /// zero `max_reply_len`.
    pub fn new(cfg: ServerConfig) -> Result<Self, ConfigError> {
        if cfg.max_reply_len < 300 {
            return Err(ConfigError("max_reply_len below 300"));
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
        Ok(Self { cfg, leases })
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
        if msg.op != Op::Request || !msg.has_cookie {
            return Vec::new();
        }
        let Some(mt) = msg.message_type() else {
            return Vec::new();
        };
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
        let vc = VendorClass::parse(msg.options.get(code::VENDOR_CLASS)?)?;
        let mut archs = msg
            .options
            .get(code::CLIENT_ARCH)
            .and_then(|v| parse_arch_list(v).ok())
            .unwrap_or_default();
        if archs.is_empty() {
            archs.extend(vc.arch);
        }
        let ipxe = msg
            .options
            .get(code::USER_CLASS)
            .and_then(|v| UserClasses::parse(v).ok())
            .is_some_and(|u| u.is_ipxe());
        Some(ClientInfo {
            kind: vc.kind,
            archs,
            ipxe,
        })
    }

    fn base_reply(&self, req: &Message, mt: MessageType) -> Message {
        let mut r = req.reply_skeleton();
        r.options.set(code::MESSAGE_TYPE, [mt.to_u8()]);
        r.options.set_ipv4(code::SERVER_ID, self.cfg.server_ip);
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

    fn add_boot_fields(&self, req: &Message, reply: &mut Message, ci: &ClientInfo, target: &str) {
        match ci.kind {
            ClientKind::Pxe => {
                reply.siaddr = self.cfg.next_server;
                if target.len() <= 127 {
                    reply.file = target.as_bytes().to_vec();
                }
                reply
                    .options
                    .set(code::TFTP_SERVER_NAME, self.cfg.next_server.to_string());
                reply.options.set(code::BOOTFILE_NAME, target);
            }
            ClientKind::Http => {
                reply.options.set(code::BOOTFILE_NAME, target);
            }
        }
        Self::echo_identity(req, reply, ci.kind);
    }

    fn max_len(&self, req: &Message) -> usize {
        let asked = req
            .options
            .get_u16(code::MAX_MESSAGE_SIZE)
            .map_or(576, |v| usize::from(v).max(576));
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
                let mut r = self.base_reply(req, MessageType::Offer);
                r.yiaddr = Ipv4Addr::from(ip);
                Self::lease_opts(&mut r, &pool);
                self.maybe_boot(req, &mut r, ci.as_ref());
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
        if let Some(t) = self.cfg.boot.select_for(ci.kind, &ci.archs, ci.ipxe) {
            self.add_boot_fields(req, reply, ci, t);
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
        let target = self.cfg.boot.select_for(ci.kind, &ci.archs, ci.ipxe)?;
        let on_proxy_port = rx.local_port == PROXY_PORT;
        match (mt, on_proxy_port) {
            (MessageType::Discover, false) => {
                let mut r = self.base_reply(req, MessageType::Offer);
                Self::echo_identity(req, &mut r, ci.kind);
                match (&pc.menu, ci.kind) {
                    (Some(m), ClientKind::Pxe) => {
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
                        self.add_boot_fields(req, &mut r, &ci, target);
                        let v = PxeVendorOptions {
                            discovery_control: Some(discovery::USE_BOOTFILE),
                            ..Default::default()
                        };
                        r.options.set(code::VENDOR_SPECIFIC, v.encode().ok()?);
                    }
                    (_, ClientKind::Http) => self.add_boot_fields(req, &mut r, &ci, target),
                }
                self.send(req, &mut r).pop()
            }
            (MessageType::Request | MessageType::Inform, true) => {
                self.boot_service_ack(rx, req, &ci, target, pc, mt)
            }
            (MessageType::Inform, false) => {
                let mut r = self.base_reply(req, MessageType::Ack);
                self.add_boot_fields(req, &mut r, &ci, target);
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
        target: &str,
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
            // Table 2-5 lists "97 & 61": option 61 repeats the UUID.
            let uuid = req
                .options
                .get(code::CLIENT_ID)
                .or_else(|| req.options.get(code::CLIENT_UUID));
            if let Some(u) = uuid {
                r.options.set(code::CLIENT_ID, u);
            }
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
