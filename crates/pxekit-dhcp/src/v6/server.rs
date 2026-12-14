//! A stateless `DHCPv6` network-boot responder.
//!
//! It never assigns addresses. A SOLICIT is answered with an ADVERTISE and a
//! REQUEST with a REPLY, both carrying only the boot options of RFC 5970 and
//! a `NoAddrsAvail` status for any `IA_NA` the client sent; an
//! INFORMATION-REQUEST gets a REPLY. Validation follows RFC 9915 section 16.
//! A message that arrives in Relay-forward messages is answered in matching Relay-reply messages
//! (sections 18.3 and 19.3), to the relay agent's port.

use std::net::SocketAddrV6;

use dhcpkit::v6::relay::{self, RELAY_FORW, RelayKind};

use super::vendor_class::{OPTION_VENDOR_CLASS, boot_class, reply_item};
use super::{IaNa, Message, MessageArchExt, MessageType, Opt, StatusCode, code};
use crate::error::ConfigError;
use crate::pxe::{Arch, encode_arch_list};
use crate::uri::BootUri;

/// UDP port clients listen on (RFC 9915 section 7.2).
const CLIENT_PORT: u16 = 546;
/// UDP port relay agents listen on: "Servers MUST send Relay-reply messages to UDP destination
/// port 547" (RFC 9915 section 7.2).
const RELAY_PORT: u16 = 547;
/// `IA_PD` option code (RFC 9915 section 21.21), an IA option for validation.
const OPT_IA_PD: u16 = 25;
/// `IA_TA` option code 4: RFC 9915 section 24 says the "Option Codes" registry
/// marks "`IA_TA` (option code 4)" obsolete, and section 21.5 obsoletes the
/// option. The server still discards an Information-request that carries it,
/// the conservative reading of section 16.12 ("includes an IA option").
const OPT_IA_TA: u16 = 4;
/// Longest Client Identifier the server accepts: a DUID is a 2-octet type and
/// at most 128 octets (RFC 9915 section 11.1). The server echoes it, so an
/// unchecked one is a 1:1 reflection of up to 64 KiB.
const MAX_DUID_OPTION: usize = 130;
/// Largest UDP payload (65535 less the IPv4 and UDP headers). A reply above it
/// cannot be sent as one datagram, so it is not built.
const MAX_REPLY: usize = 65_507;

/// Boot URL selection by client architecture.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct V6BootTable {
    /// `(architectures, URL)` rows, consulted for each architecture the
    /// client lists, most preferred first.
    pub rules: Vec<(Vec<Arch>, String)>,
    /// URL used when the client sends no architecture option.
    pub default_url: Option<String>,
}

impl V6BootTable {
    /// The `(matched architecture, URL)` for a client, if any.
    #[must_use]
    pub fn select(&self, archs: Option<&[Arch]>) -> Option<(Option<Arch>, &str)> {
        match archs {
            None => self.default_url.as_deref().map(|u| (None, u)),
            Some(list) => list.iter().find_map(|a| {
                self.rules
                    .iter()
                    .find(|(set, _)| set.contains(a))
                    .map(|(_, u)| (Some(*a), u.as_str()))
            }),
        }
    }
}

/// Server configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerConfig {
    /// This server's DUID (opaque).
    pub server_duid: Vec<u8>,
    /// Boot URL table.
    pub boot: V6BootTable,
    /// Parameters returned in `OPT_BOOTFILE_PARAM`.
    pub params: Vec<String>,
    /// Value of the Preference option in ADVERTISE, if any.
    pub preference: Option<u8>,
}

/// A datagram to send.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Datagram {
    /// Destination (the client, port 546).
    pub dst: SocketAddrV6,
    /// UDP payload.
    pub payload: Vec<u8>,
}

/// The server.
#[derive(Debug)]
pub struct Server {
    cfg: ServerConfig,
}

impl Server {
    /// Validate and build.
    ///
    /// # Errors
    /// [`ConfigError`] for an empty DUID.
    pub fn new(cfg: ServerConfig) -> Result<Self, ConfigError> {
        if cfg.server_duid.is_empty() {
            return Err(ConfigError("server DUID is empty"));
        }
        // RFC 5970 3.1: the boot file URL "MUST comply with STD 66" (RFC 3986). The lab server serves
        // `tftp` and `http` only (ROADMAP `dhcp6.bootfile-url`).
        let urls = cfg
            .boot
            .rules
            .iter()
            .map(|(_, u)| u.as_str())
            .chain(cfg.boot.default_url.as_deref());
        for u in urls {
            BootUri::boot_file_url(u)
                .map_err(|_| ConfigError("boot file URL is not a tftp or http URI per RFC 3986"))?;
        }
        Ok(Self { cfg })
    }

    /// Process one received datagram from `src`, a client or a relay agent. Nesting deeper than
    /// [`dhcpkit::v6::relay::MAX_RELAY_DEPTH`] Relay-forward levels is refused.
    #[must_use]
    pub fn handle(&self, data: &[u8], src: SocketAddrV6) -> Vec<Datagram> {
        if src.ip().is_multicast() || src.ip().is_unspecified() {
            // A client message never comes from these; answering one would
            // reflect the reply to a group or to nobody.
            return Vec::new();
        }
        let (payload, port) = if data.first() == Some(&RELAY_FORW) {
            (self.relayed(data), RELAY_PORT)
        } else {
            (self.answer(data), CLIENT_PORT)
        };
        let Some(payload) = payload else {
            return Vec::new();
        };
        if payload.len() > MAX_REPLY {
            return Vec::new();
        }
        vec![Datagram {
            dst: SocketAddrV6::new(*src.ip(), port, 0, src.scope_id()),
            payload,
        }]
    }

    /// The Relay-reply chain around the answer to the client message inside `data`. Each level
    /// copies the Relay-forward's hop count, link address, peer address and Interface-Id
    /// (RFC 9915 sections 19.3 and 21.18).
    fn relayed(&self, data: &[u8]) -> Option<Vec<u8>> {
        let chain = relay::decode_relay(data).ok()?;
        // A Relay-reply inside a Relay-forward is not something a relay sends.
        if chain.layers.iter().any(|l| l.kind != RelayKind::Forward) {
            return None;
        }
        let reply = self.answer(chain.inner)?;
        relay::wrap_reply(&chain.layers, &reply).ok()
    }

    /// The encoded answer to one client message, if it gets one.
    fn answer(&self, data: &[u8]) -> Option<Vec<u8>> {
        let msg = Message::decode(data).ok()?;
        if msg.client_id().is_some_and(|c| c.len() > MAX_DUID_OPTION) {
            return None;
        }
        let reply_type = match msg.msg_type {
            MessageType::Solicit => {
                if msg.client_id().is_none() || msg.server_id().is_some() {
                    return None;
                }
                MessageType::Advertise
            }
            MessageType::Request => {
                if msg.client_id().is_none() || msg.server_id() != Some(&self.cfg.server_duid[..]) {
                    return None;
                }
                MessageType::Reply
            }
            MessageType::InformationRequest => {
                if msg
                    .server_id()
                    .is_some_and(|s| s != &self.cfg.server_duid[..])
                    || msg
                        .options
                        .iter()
                        .any(|o| matches!(o.code, code::IA_NA | OPT_IA_TA | OPT_IA_PD))
                {
                    return None;
                }
                MessageType::Reply
            }
            _ => return None,
        };
        self.build(&msg, reply_type)?.encode().ok()
    }

    fn build(&self, req: &Message, reply_type: MessageType) -> Option<Message> {
        let mut r = Message::new(reply_type, req.xid);
        r.set(code::SERVERID, self.cfg.server_duid.clone());
        if let Some(c) = req.client_id() {
            r.set(code::CLIENTID, c);
        }
        if reply_type == MessageType::Advertise {
            if let Some(p) = self.cfg.preference {
                r.set(code::PREFERENCE, [p]);
            }
        }
        // Stateless: acknowledge each `IA_NA` with `NoAddrsAvail`.
        if req.msg_type != MessageType::InformationRequest {
            for ia in req.ia_nas() {
                let status = StatusCode {
                    status: StatusCode::NO_ADDRS_AVAIL,
                    message: "stateless boot server".to_owned(),
                };
                let reply_ia = IaNa {
                    iaid: ia.iaid,
                    t1: 0,
                    t2: 0,
                    options: vec![Opt::new(code::STATUS_CODE, status.encode())],
                };
                r.options
                    .push(Opt::new(code::IA_NA, reply_ia.encode().ok()?));
            }
        }
        // UEFI 2.11 24.7.9.1.2: a server that recognises the HTTP extensions "must respond with an
        // Advertisement that has Option 16 ... set to HTTPClient"; 24.3.18.3 has the proxy answer
        // `PXEClient` the same way. The reply uses the enterprise number the client used.
        let class = boot_class(req);
        let boot_client = class.is_some();
        if let Some((enterprise, vc)) = class {
            r.set(OPTION_VENDOR_CLASS, reply_item(enterprise, vc.kind).ok()?);
        }
        // Boot options go to a client that asks for them in its ORO (RFC 9915 section 21.7), or
        // whose vendor class says it is booting from the network: a server "MAY return additional
        // options" it was not asked for (RFC 9915 section 18.3).
        let oro = req.oro().unwrap_or_default();
        let archs = req.client_arch().ok().flatten();
        if boot_client || oro.contains(&code::BOOTFILE_URL) {
            if let Some((matched, url)) = self.cfg.boot.select(archs.as_deref()) {
                r.set(code::BOOTFILE_URL, url);
                if (boot_client || oro.contains(&code::BOOTFILE_PARAM))
                    && !self.cfg.params.is_empty()
                {
                    let mut p = Vec::new();
                    for s in &self.cfg.params {
                        p.extend_from_slice(&u16::try_from(s.len()).ok()?.to_be_bytes());
                        p.extend_from_slice(s.as_bytes());
                    }
                    r.set(code::BOOTFILE_PARAM, p);
                }
                // RFC 5970 section 3.3: echo the supported architecture.
                if let Some(a) = matched {
                    r.set(code::CLIENT_ARCH_TYPE, encode_arch_list(&[a]));
                }
            }
        }
        Some(r)
    }
}
