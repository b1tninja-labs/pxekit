//! Configuration of `pxeserve`: parsing, merging and validation, all before any socket is opened.
//!
//! # Format
//!
//! The file format is a tiny hand-written `key = value` line format with `[section]` headers. TOML was
//! not adopted (owner decision D8) to avoid a parser dependency; this crate has no third-party
//! dependency. Rules:
//!
//! - Blank lines and lines starting with `#` or `;` are ignored. There are no inline comments, because
//!   Windows paths may contain `#` and `;`.
//! - Keys before the first section header are top-level keys. `[ports]`, `[arch]`, `[boot_server]`,
//!   `[http_boot]` and `[limits]` are the only sections.
//! - A key may appear once, except `bind` and `relay`, which may repeat (one address per line).
//! - Values are taken verbatim after trimming; there is no quoting.
//!
//! ```text
//! root = D:\lab\tftproot
//! log_file = D:\lab\pxeserve.log
//! bind = 192.168.50.1
//! mode = proxydhcp
//!
//! [ports]
//! tftp = 69
//!
//! [arch]
//! 0 = pxelinux.0
//! 7 = boot\bootx64.efi
//!
//! [http_boot]
//! 7 = http://192.168.50.1/boot/bootx64.efi
//!
//! [limits]
//! max_tftp_transfers = 8
//! ```
//!
//! Top-level keys: `root`, `log_file`, `bind`, `relay` (see [`Config::relays`]), `allow_wildcard`, `broadcast_listen` (Linux, see
//! [`Config::broadcast_listen`]), `mode`, `switch`, `interface` (the
//! IPv6 interface index, see [`Config::interface`]), `bootp_file` and `bootp_addresses` (see
//! [`Config::bootp_file`]), `log_packets` ([`Config::log_packets`]) and `pxe_vendor_option`
//! ([`Config::pxe_vendor_option`]). Full DHCP is
//! acknowledged only on the command line (`--i-am-the-only-dhcp-server`), never in a file, so a copied
//! config cannot switch a lab server into answering as the DHCP server.
//!
//! The `[arch]` keys are client architecture numbers (`u16`) as they appear in DHCP option 93. This
//! crate carries no table of those numbers: they come from the config text, so the file is the record.
//! The `[limits]` section is passed through as raw key/value pairs for the limits module.

use std::collections::BTreeMap;
use std::fmt;
use std::io;
use std::net::{IpAddr, Ipv4Addr};
use std::path::{Component, Path, PathBuf};

use pxekit_dhcp::uri::{BootUri, UriError};
use tftpkit::sandbox::validate_name;

/// The exact acknowledgement text `--i-am-the-only-dhcp-server` must carry for full DHCP mode.
pub const DHCP_ACK_TEXT: &str = "no-other-dhcp-server-on-this-switch";

/// Default DHCP server port (67).
pub const DEFAULT_DHCP_PORT: u16 = 67;
/// Default DHCP client port (68).
pub const DEFAULT_DHCP_CLIENT_PORT: u16 = 68;
/// Default TFTP port (69).
pub const DEFAULT_TFTP_PORT: u16 = 69;
/// Default `ProxyDHCP` boot-server port (4011).
pub const DEFAULT_PROXY_PORT: u16 = 4011;
/// Default HTTP boot TCP port (80).
pub const DEFAULT_HTTP_PORT: u16 = 80;
/// The default UDP port of the `DHCPv6` server (RFC 9915 section 7.2).
pub const DEFAULT_DHCP6_PORT: u16 = 547;

/// A configuration error. `Display` names the offending key where there is one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfigError {
    /// A line is neither blank, a comment, a section header nor `key = value`.
    Syntax {
        /// Where the line came from.
        source: String,
        /// One-based line number.
        line: usize,
        /// What is wrong.
        reason: String,
    },
    /// A key that no section defines.
    UnknownKey {
        /// The full key, `section.key` or `key`.
        key: String,
    },
    /// A section header that is not one of the known sections.
    UnknownSection {
        /// The header text.
        section: String,
    },
    /// A key given more than once.
    DuplicateKey {
        /// The full key.
        key: String,
    },
    /// A value that does not parse or is out of range.
    InvalidValue {
        /// The full key.
        key: String,
        /// The value as given.
        value: String,
        /// Why it was rejected.
        reason: String,
    },
    /// A required key is absent.
    Missing {
        /// The full key.
        key: String,
        /// What to do about it.
        hint: String,
    },
    /// No address named: refuse to start.
    NoBind,
    /// A wildcard address without `--allow-wildcard`.
    WildcardNotAllowed {
        /// The key (`bind`).
        key: String,
        /// The address.
        addr: IpAddr,
    },
    /// A path that must exist does not (or is the wrong kind).
    PathMissing {
        /// The full key.
        key: String,
        /// The path as resolved.
        path: PathBuf,
        /// What was expected.
        expected: &'static str,
    },
    /// A path escapes the served root where it must stay inside.
    PathEscapesRoot {
        /// The full key.
        key: String,
        /// The offending path as given.
        path: String,
    },
    /// The log file lies inside the served root, where a guest could fetch it.
    LogInsideRoot {
        /// The log path.
        path: PathBuf,
        /// The root.
        root: PathBuf,
    },
    /// Full DHCP was requested without all its guards, or the guard is inconsistent.
    DhcpGuard {
        /// The full key concerned.
        key: String,
        /// What is wrong.
        reason: String,
    },
    /// A configuration file could not be read.
    Io {
        /// The path.
        path: PathBuf,
        /// The system message.
        message: String,
    },
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Syntax {
                source,
                line,
                reason,
            } => write!(f, "{source}:{line}: {reason}"),
            Self::UnknownKey { key } => write!(f, "unknown key `{key}`"),
            Self::UnknownSection { section } => write!(f, "unknown section `[{section}]`"),
            Self::DuplicateKey { key } => write!(f, "key `{key}` is set more than once"),
            Self::InvalidValue { key, value, reason } => {
                write!(f, "key `{key}`: invalid value `{value}`: {reason}")
            }
            Self::Missing { key, hint } => write!(f, "key `{key}` is required: {hint}"),
            Self::NoBind => write!(
                f,
                "key `bind`: no address named; pxeserve binds only what it is told to \
                 (give --bind <ip> or `bind = <ip>`)"
            ),
            Self::WildcardNotAllowed { key, addr } => write!(
                f,
                "key `{key}`: `{addr}` is a wildcard address; it listens on every interface, \
                 so it needs --allow-wildcard (or `allow_wildcard = true`)"
            ),
            Self::PathMissing {
                key,
                path,
                expected,
            } => write!(f, "key `{key}`: {} is not {expected}", path.display()),
            Self::PathEscapesRoot { key, path } => write!(
                f,
                "key `{key}`: `{path}` must be a relative path inside the root \
                 (no `..`, no drive or leading slash)"
            ),
            Self::LogInsideRoot { path, root } => write!(
                f,
                "key `log_file`: {} is inside the served root {}; a guest could download the log",
                path.display(),
                root.display()
            ),
            Self::DhcpGuard { key, reason } => write!(f, "key `{key}`: {reason}"),
            Self::Io { path, message } => write!(f, "cannot read {}: {message}", path.display()),
        }
    }
}

impl std::error::Error for ConfigError {}

/// How the server answers DHCP.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Mode {
    /// Answer only the PXE part, beside the real DHCP server. The default.
    ProxyDhcp,
    /// Answer as the DHCP server on the named switch or interface.
    Dhcp {
        /// The named switch or interface the operator vouches for.
        switch: String,
    },
}

/// The configured port numbers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ports {
    /// UDP, DHCP server port (67).
    pub dhcp: u16,
    /// UDP, DHCP client port (68).
    pub dhcp_client: u16,
    /// UDP, TFTP (69).
    pub tftp: u16,
    /// UDP, `ProxyDHCP` boot server (4011).
    pub proxy: u16,
    /// TCP, HTTP boot (80).
    pub http: u16,
    /// UDP, `DHCPv6` server (547); used only on IPv6 bind addresses.
    pub dhcp6: u16,
}

impl Default for Ports {
    fn default() -> Self {
        Self {
            dhcp: DEFAULT_DHCP_PORT,
            dhcp_client: DEFAULT_DHCP_CLIENT_PORT,
            tftp: DEFAULT_TFTP_PORT,
            proxy: DEFAULT_PROXY_PORT,
            http: DEFAULT_HTTP_PORT,
            dhcp6: DEFAULT_DHCP6_PORT,
        }
    }
}

/// A boot file entry of the architecture table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BootFile {
    /// The name as written, relative to the root; this is what is sent to clients.
    pub name: String,
    /// The file on disk (root joined with the name); it existed at validation time.
    pub path: PathBuf,
}

/// A fully validated configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(
    clippy::struct_excessive_bools,
    reason = "each switch is its own flag and key with its own documentation and default"
)]
pub struct Config {
    /// The addresses to bind, non-empty.
    pub binds: Vec<IpAddr>,
    /// The source addresses of the DHCP relay agents this server answers, empty by default. A
    /// `DHCPv4` request with a non-zero `giaddr` makes the reply go to the address in `giaddr`
    /// (RFC 2131 section 4.1), so it is dropped unless its source address is listed here. A
    /// `DHCPv6` Relay-forward is likewise dropped unless its source address is listed.
    pub relays: Vec<IpAddr>,
    /// Whether wildcard addresses were explicitly allowed.
    pub allow_wildcard: bool,
    /// On Linux, also receive DHCP sent to the limited broadcast 255.255.255.255, which a socket
    /// bound to a unicast address never hears there. The extra socket receives such datagrams from
    /// **every** interface (std cannot bind it to one), so it is off unless asked for, and it needs
    /// exactly one IPv4 `bind`. Replies still leave only by the interface of that address. No effect
    /// on other systems.
    pub broadcast_listen: bool,
    /// `ProxyDHCP` (default) or full DHCP.
    pub mode: Mode,
    /// The named switch or interface, when given (required for full DHCP).
    pub switch: Option<String>,
    /// The IPv6 interface index (`ifIndex`), non-zero. With it the `DHCPv6` responder joins the
    /// servers multicast group on that interface and link-local binds are scoped to it; it needs a
    /// specific IPv6 bind address, and a link-local bind needs it. `None` keeps `DHCPv6` unicast only.
    pub interface: Option<u32>,
    /// The served root, an existing directory (canonical).
    pub root: PathBuf,
    /// The log file, outside the root, when configured.
    pub log_file: Option<PathBuf>,
    /// Port numbers.
    pub ports: Ports,
    /// Client architecture number to boot file.
    pub boot_files: BTreeMap<u16, BootFile>,
    /// Client architecture number to the boot server that holds that architecture's file, sent as
    /// `siaddr` and option 66 in place of the bind address. Empty by default.
    pub boot_servers: BTreeMap<u16, Ipv4Addr>,
    /// The file for plain BOOTP clients (requests without DHCP option 53). `None`, the default,
    /// does not answer them.
    pub bootp_file: Option<BootFile>,
    /// Give a BOOTP client that has no address one from the pool, with an infinite lease. Full
    /// DHCP only, and only with [`Config::bootp_file`]. Off by default.
    pub bootp_addresses: bool,
    /// Log every `DHCPv4` and `DHCPv6` datagram received or sent as hex (`kind=packet` lines) with a
    /// decoded summary. Off by default: the log then carries no payload.
    pub log_packets: bool,
    /// In full DHCP mode, add option 43 with `PXE_DISCOVERY_CONTROL` "use the boot file" to the
    /// OFFER and ACK of a `PXEClient`. Off by default.
    pub pxe_vendor_option: bool,
    /// Client architecture number to HTTP-boot URL.
    pub http_boot_urls: BTreeMap<u16, String>,
    /// The iPXE chainload script (a file under the root) handed to clients whose user class is
    /// `iPXE`, instead of their architecture's boot file.
    pub ipxe_script: Option<BootFile>,
    /// The same for HTTP-boot clients: an `http://` URL.
    pub ipxe_script_url: Option<String>,
    /// Raw `[limits]` pairs in file order, interpreted by the limits module.
    pub limits: Vec<(String, String)>,
}

/// An unvalidated configuration: text values exactly as given by file or command line.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RawConfig {
    /// `bind` values, in order.
    pub bind: Vec<String>,
    /// `relay` values, in order.
    pub relay: Vec<String>,
    /// `allow_wildcard`.
    pub allow_wildcard: Option<String>,
    /// `broadcast_listen`.
    pub broadcast_listen: Option<String>,
    /// `mode`.
    pub mode: Option<String>,
    /// `switch`.
    pub switch: Option<String>,
    /// `interface`: the IPv6 interface index.
    pub interface: Option<String>,
    /// The acknowledgement text (command line only).
    pub dhcp_ack: Option<String>,
    /// `root`.
    pub root: Option<String>,
    /// `log_file`.
    pub log_file: Option<String>,
    /// `[ports]` values by key (`dhcp`, `dhcp_client`, `tftp`, `proxy`, `http`, `dhcp6`).
    pub ports: BTreeMap<String, String>,
    /// `ipxe_script`.
    pub ipxe_script: Option<String>,
    /// `ipxe_script_url`.
    pub ipxe_script_url: Option<String>,
    /// `bootp_file`.
    pub bootp_file: Option<String>,
    /// `bootp_addresses`.
    pub bootp_addresses: Option<String>,
    /// `log_packets`.
    pub log_packets: Option<String>,
    /// `pxe_vendor_option`.
    pub pxe_vendor_option: Option<String>,
    /// `[boot_server]` entries in order.
    pub boot_server: Vec<(String, String)>,
    /// `[arch]` entries in order.
    pub arch: Vec<(String, String)>,
    /// `[http_boot]` entries in order.
    pub http_boot: Vec<(String, String)>,
    /// `[limits]` entries in order.
    pub limits: Vec<(String, String)>,
}

const PORT_KEYS: [&str; 6] = ["dhcp", "dhcp_client", "tftp", "proxy", "http", "dhcp6"];

fn once(slot: &mut Option<String>, key: &str, value: &str) -> Result<(), ConfigError> {
    if slot.is_some() {
        return Err(ConfigError::DuplicateKey {
            key: key.to_owned(),
        });
    }
    *slot = Some(value.to_owned());
    Ok(())
}

/// Whether two table keys name the same entry: architecture numbers compare as numbers.
fn same_key(a: &str, b: &str) -> bool {
    a == b || matches!((a.parse::<u16>(), b.parse::<u16>()), (Ok(x), Ok(y)) if x == y)
}

fn push_unique(
    list: &mut Vec<(String, String)>,
    section: &str,
    key: &str,
    value: &str,
) -> Result<(), ConfigError> {
    if list.iter().any(|(k, _)| k == key) {
        return Err(ConfigError::DuplicateKey {
            key: format!("{section}.{key}"),
        });
    }
    list.push((key.to_owned(), value.to_owned()));
    Ok(())
}

impl RawConfig {
    /// Parse config text. `source` names the text in syntax errors (a file name, say).
    ///
    /// # Errors
    ///
    /// Syntax errors, unknown sections or keys and duplicate keys; nothing is read from disk.
    pub fn parse(text: &str, source: &str) -> Result<Self, ConfigError> {
        let mut raw = Self::default();
        let mut section = String::new();
        // Windows editors may save a UTF-8 byte order mark; it is not part of the first line.
        let text = text.strip_prefix('\u{feff}').unwrap_or(text);
        for (index, line) in text.lines().enumerate() {
            let line_no = index + 1;
            let syntax = |reason: &str| ConfigError::Syntax {
                source: source.to_owned(),
                line: line_no,
                reason: reason.to_owned(),
            };
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with(';') {
                continue;
            }
            if let Some(rest) = trimmed.strip_prefix('[') {
                let Some(name) = rest.strip_suffix(']') else {
                    return Err(syntax("section header is missing `]`"));
                };
                let name = name.trim();
                if !matches!(
                    name,
                    "ports" | "arch" | "boot_server" | "http_boot" | "limits"
                ) {
                    return Err(ConfigError::UnknownSection {
                        section: name.to_owned(),
                    });
                }
                name.clone_into(&mut section);
                continue;
            }
            let Some((key, value)) = trimmed.split_once('=') else {
                return Err(syntax("expected `key = value`"));
            };
            let (key, value) = (key.trim(), value.trim());
            if key.is_empty() {
                return Err(syntax("empty key"));
            }
            if value.is_empty() {
                return Err(syntax("empty value"));
            }
            raw.set(&section, key, value)?;
        }
        Ok(raw)
    }

    fn set(&mut self, section: &str, key: &str, value: &str) -> Result<(), ConfigError> {
        match (section, key) {
            ("", "bind") => self.bind.push(value.to_owned()),
            ("", "relay") => self.relay.push(value.to_owned()),
            ("", "allow_wildcard") => once(&mut self.allow_wildcard, key, value)?,
            ("", "broadcast_listen") => once(&mut self.broadcast_listen, key, value)?,
            ("", "mode") => once(&mut self.mode, key, value)?,
            ("", "switch") => once(&mut self.switch, key, value)?,
            ("", "interface") => once(&mut self.interface, key, value)?,
            ("", "root") => once(&mut self.root, key, value)?,
            ("", "log_file") => once(&mut self.log_file, key, value)?,
            ("", "ipxe_script") => once(&mut self.ipxe_script, key, value)?,
            ("", "ipxe_script_url") => once(&mut self.ipxe_script_url, key, value)?,
            ("", "bootp_file") => once(&mut self.bootp_file, key, value)?,
            ("", "bootp_addresses") => once(&mut self.bootp_addresses, key, value)?,
            ("", "log_packets") => once(&mut self.log_packets, key, value)?,
            ("", "pxe_vendor_option") => once(&mut self.pxe_vendor_option, key, value)?,
            ("boot_server", k) => push_unique(&mut self.boot_server, section, k, value)?,
            ("ports", k) if PORT_KEYS.contains(&k) => {
                if self.ports.insert(k.to_owned(), value.to_owned()).is_some() {
                    return Err(ConfigError::DuplicateKey {
                        key: format!("ports.{k}"),
                    });
                }
            }
            ("arch", k) => push_unique(&mut self.arch, section, k, value)?,
            ("http_boot", k) => push_unique(&mut self.http_boot, section, k, value)?,
            ("limits", k) => push_unique(&mut self.limits, section, k, value)?,
            ("", k) => {
                return Err(ConfigError::UnknownKey { key: k.to_owned() });
            }
            (s, k) => {
                return Err(ConfigError::UnknownKey {
                    key: format!("{s}.{k}"),
                });
            }
        }
        Ok(())
    }

    /// Read and parse a config file.
    ///
    /// # Errors
    ///
    /// [`ConfigError::Io`] when unreadable, or any parse error.
    pub fn from_file(path: &Path) -> Result<Self, ConfigError> {
        let text = std::fs::read_to_string(path).map_err(|e| ConfigError::Io {
            path: path.to_owned(),
            message: e.to_string(),
        })?;
        Self::parse(&text, &path.display().to_string())
    }

    /// Overlay `other` (the command line) on `self` (the file): scalars in `other` win, a
    /// non-empty `bind` or `relay` list replaces the file's, and table entries replace entries with the same key.
    pub fn merge(&mut self, other: Self) {
        if !other.bind.is_empty() {
            self.bind = other.bind;
        }
        if !other.relay.is_empty() {
            self.relay = other.relay;
        }
        let scalars = [
            (&mut self.allow_wildcard, other.allow_wildcard),
            (&mut self.broadcast_listen, other.broadcast_listen),
            (&mut self.mode, other.mode),
            (&mut self.switch, other.switch),
            (&mut self.interface, other.interface),
            (&mut self.dhcp_ack, other.dhcp_ack),
            (&mut self.root, other.root),
            (&mut self.log_file, other.log_file),
            (&mut self.ipxe_script, other.ipxe_script),
            (&mut self.ipxe_script_url, other.ipxe_script_url),
            (&mut self.bootp_file, other.bootp_file),
            (&mut self.bootp_addresses, other.bootp_addresses),
            (&mut self.log_packets, other.log_packets),
            (&mut self.pxe_vendor_option, other.pxe_vendor_option),
        ];
        for (slot, new) in scalars {
            if new.is_some() {
                *slot = new;
            }
        }
        self.ports.extend(other.ports);
        for (mine, theirs) in [
            (&mut self.arch, other.arch),
            (&mut self.boot_server, other.boot_server),
            (&mut self.http_boot, other.http_boot),
            (&mut self.limits, other.limits),
        ] {
            // Each entry of `mine` is replaced at most once, so `other` naming one number
            // twice is still a duplicate for `validate` to report.
            let mut open: Vec<bool> = vec![true; mine.len()];
            for (k, v) in theirs {
                let found = (0..open.len()).find(|&i| open[i] && same_key(&mine[i].0, &k));
                if let Some(i) = found {
                    mine[i].1 = v;
                    open[i] = false;
                } else {
                    mine.push((k, v));
                }
            }
        }
    }

    /// Validate everything, touching the file system only to stat the root, the log directory and
    /// the boot files. No socket is opened.
    ///
    /// # Errors
    ///
    /// The first problem found, as a [`ConfigError`] naming the key.
    pub fn validate(&self) -> Result<Config, ConfigError> {
        let allow_wildcard = parse_bool("allow_wildcard", self.allow_wildcard.as_deref())?;
        let binds = self.validate_binds(allow_wildcard)?;
        let relays = self.validate_relays()?;
        let broadcast_listen = self.validate_broadcast_listen(&binds)?;
        let interface = self.validate_interface(&binds)?;
        let ports = self.validate_ports()?;
        let (mode, switch) = self.validate_mode(&binds)?;
        let root = self.validate_root()?;
        let log_file = self.validate_log(&root)?;
        let boot_servers = self.validate_boot_servers()?;
        let boot_files = self.validate_boot_files(&root, &boot_servers, &binds)?;
        if let Some(arch) = boot_servers.keys().find(|a| !boot_files.contains_key(a)) {
            return Err(ConfigError::Missing {
                key: format!("arch.{arch}"),
                hint: format!(
                    "`boot_server.{arch}` needs the file that server holds (--arch {arch}=<file>)"
                ),
            });
        }
        let (bootp_file, bootp_addresses) = self.validate_bootp(&root, &mode)?;
        let log_packets = parse_bool("log_packets", self.log_packets.as_deref())?;
        let pxe_vendor_option = parse_bool("pxe_vendor_option", self.pxe_vendor_option.as_deref())?;
        if pxe_vendor_option && matches!(mode, Mode::ProxyDhcp) {
            return Err(ConfigError::InvalidValue {
                key: "pxe_vendor_option".to_owned(),
                value: "true".to_owned(),
                reason:
                    "only full DHCP (`--mode dhcp`) needs it: a ProxyDHCP offer always carries \
                         option 43"
                        .to_owned(),
            });
        }
        let http_boot_urls = self.validate_http_urls()?;
        let ipxe_script = self.validate_ipxe_script(&root)?;
        let ipxe_script_url = self.validate_ipxe_script_url()?;
        for (k, v) in &self.limits {
            if v.is_empty() {
                return Err(ConfigError::InvalidValue {
                    key: format!("limits.{k}"),
                    value: v.clone(),
                    reason: "empty".to_owned(),
                });
            }
        }
        Ok(Config {
            binds,
            relays,
            allow_wildcard,
            broadcast_listen,
            mode,
            switch,
            interface,
            root,
            log_file,
            ports,
            boot_files,
            boot_servers,
            bootp_file,
            bootp_addresses,
            log_packets,
            pxe_vendor_option,
            http_boot_urls,
            ipxe_script,
            ipxe_script_url,
            limits: self.limits.clone(),
        })
    }

    fn validate_binds(&self, allow_wildcard: bool) -> Result<Vec<IpAddr>, ConfigError> {
        if self.bind.is_empty() {
            return Err(ConfigError::NoBind);
        }
        let mut out: Vec<IpAddr> = Vec::new();
        for text in &self.bind {
            let addr: IpAddr =
                text.parse()
                    .map_err(|e: std::net::AddrParseError| ConfigError::InvalidValue {
                        key: "bind".to_owned(),
                        value: text.clone(),
                        reason: format!("{e} (an interface IP address is required, not a name)"),
                    })?;
            if addr.to_canonical().is_unspecified() && !allow_wildcard {
                return Err(ConfigError::WildcardNotAllowed {
                    key: "bind".to_owned(),
                    addr,
                });
            }
            if addr.is_multicast() {
                return Err(ConfigError::InvalidValue {
                    key: "bind".to_owned(),
                    value: text.clone(),
                    reason: "a multicast address cannot be bound as an interface".to_owned(),
                });
            }
            if out.contains(&addr) {
                return Err(ConfigError::DuplicateKey {
                    key: format!("bind ({addr})"),
                });
            }
            out.push(addr);
        }
        Ok(out)
    }

    /// Each relay is one unicast IP address: the source its requests come from.
    fn validate_relays(&self) -> Result<Vec<IpAddr>, ConfigError> {
        let mut out: Vec<IpAddr> = Vec::new();
        for text in &self.relay {
            let addr = text
                .parse::<IpAddr>()
                .ok()
                .filter(|a| unicast(*a))
                .ok_or_else(|| ConfigError::InvalidValue {
                    key: "relay".to_owned(),
                    value: text.clone(),
                    reason: "expected the unicast IP address of a DHCP relay agent".to_owned(),
                })?;
            if out.contains(&addr) {
                return Err(ConfigError::DuplicateKey {
                    key: format!("relay ({addr})"),
                });
            }
            out.push(addr);
        }
        Ok(out)
    }

    /// A broadcast does not say which `bind` it was meant for, so there may be only one IPv4 one.
    fn validate_broadcast_listen(&self, binds: &[IpAddr]) -> Result<bool, ConfigError> {
        let on = parse_bool("broadcast_listen", self.broadcast_listen.as_deref())?;
        let v4: Vec<&IpAddr> = binds.iter().filter(|b| b.is_ipv4()).collect();
        if on && !matches!(v4[..], [one] if !one.is_unspecified()) {
            return Err(ConfigError::InvalidValue {
                key: "broadcast_listen".to_owned(),
                value: "true".to_owned(),
                reason: "needs exactly one IPv4 `bind` address, not 0.0.0.0".to_owned(),
            });
        }
        Ok(on)
    }

    fn validate_interface(&self, binds: &[IpAddr]) -> Result<Option<u32>, ConfigError> {
        let Some(text) = &self.interface else {
            let link_local = binds
                .iter()
                .find(|b| matches!(b, IpAddr::V6(v) if v.is_unicast_link_local()));
            return match link_local {
                Some(addr) => Err(ConfigError::Missing {
                    key: "interface".to_owned(),
                    hint: format!(
                        "bind address {addr} is link-local (fe80::/10) and needs the interface                          index as its scope id (`interface = <ifIndex>` or --interface <ifIndex>)"
                    ),
                }),
                None => Ok(None),
            };
        };
        let invalid = |reason: &str| ConfigError::InvalidValue {
            key: "interface".to_owned(),
            value: text.clone(),
            reason: reason.to_owned(),
        };
        let index = match text.parse::<u32>() {
            Ok(n) if n != 0 => n,
            _ => {
                return Err(invalid(
                    "expected an interface index, a non-zero number (not a name)",
                ));
            }
        };
        if !binds
            .iter()
            .any(|b| matches!(b, IpAddr::V6(v) if !v.is_unspecified()))
        {
            return Err(invalid(
                "the interface index is used for IPv6 only and needs a specific IPv6 `bind`                  address (not :: and not IPv4)",
            ));
        }
        Ok(Some(index))
    }

    fn validate_ports(&self) -> Result<Ports, ConfigError> {
        let mut ports = Ports::default();
        let slots: [(&str, &mut u16); 6] = [
            ("dhcp", &mut ports.dhcp),
            ("dhcp_client", &mut ports.dhcp_client),
            ("tftp", &mut ports.tftp),
            ("proxy", &mut ports.proxy),
            ("http", &mut ports.http),
            ("dhcp6", &mut ports.dhcp6),
        ];
        for (name, slot) in slots {
            if let Some(text) = self.ports.get(name) {
                match text.parse::<u16>() {
                    Ok(p) if p != 0 => *slot = p,
                    _ => {
                        return Err(ConfigError::InvalidValue {
                            key: format!("ports.{name}"),
                            value: text.clone(),
                            reason: "expected a port number from 1 to 65535".to_owned(),
                        });
                    }
                }
            }
        }
        // The four UDP listeners must not collide. The TCP port is a different namespace.
        let udp = [
            ("ports.dhcp", ports.dhcp),
            ("ports.dhcp_client", ports.dhcp_client),
            ("ports.tftp", ports.tftp),
            ("ports.proxy", ports.proxy),
            ("ports.dhcp6", ports.dhcp6),
        ];
        for (i, (key, port)) in udp.iter().enumerate() {
            if let Some((other, _)) = udp[..i].iter().find(|(_, p)| p == port) {
                return Err(ConfigError::InvalidValue {
                    key: (*key).to_owned(),
                    value: port.to_string(),
                    reason: format!("same UDP port as `{other}`"),
                });
            }
        }
        Ok(ports)
    }

    fn validate_mode(&self, binds: &[IpAddr]) -> Result<(Mode, Option<String>), ConfigError> {
        if let Some(s) = self.switch.as_ref().filter(|s| s.trim().is_empty()) {
            return Err(ConfigError::InvalidValue {
                key: "switch".to_owned(),
                value: s.clone(),
                reason: "empty".to_owned(),
            });
        }
        let switch = self.switch.clone();
        let guard = |key: &str, reason: String| ConfigError::DhcpGuard {
            key: key.to_owned(),
            reason,
        };
        match self.mode.as_deref() {
            None | Some("proxydhcp") => {
                if self.dhcp_ack.is_some() {
                    return Err(guard(
                        "i-am-the-only-dhcp-server",
                        "given without `--mode dhcp`; the default mode is ProxyDHCP".to_owned(),
                    ));
                }
                Ok((Mode::ProxyDhcp, switch))
            }
            Some("dhcp") => {
                let Some(switch) = switch else {
                    return Err(guard(
                        "switch",
                        "full DHCP mode needs a named switch or interface (--switch <name>)"
                            .to_owned(),
                    ));
                };
                match self.dhcp_ack.as_deref() {
                    Some(DHCP_ACK_TEXT) => {}
                    Some(_) => {
                        return Err(guard(
                            "i-am-the-only-dhcp-server",
                            format!("acknowledgement text must be exactly `{DHCP_ACK_TEXT}`"),
                        ));
                    }
                    None => {
                        return Err(guard(
                            "i-am-the-only-dhcp-server",
                            format!(
                                "full DHCP mode needs `--i-am-the-only-dhcp-server {DHCP_ACK_TEXT}`"
                            ),
                        ));
                    }
                }
                if binds.iter().any(|b| b.to_canonical().is_unspecified()) {
                    return Err(guard(
                        "bind",
                        "full DHCP mode must not use a wildcard address; name the interface address"
                            .to_owned(),
                    ));
                }
                Ok((
                    Mode::Dhcp {
                        switch: switch.clone(),
                    },
                    Some(switch),
                ))
            }
            Some(other) => Err(ConfigError::InvalidValue {
                key: "mode".to_owned(),
                value: other.to_owned(),
                reason: "expected `proxydhcp` or `dhcp`".to_owned(),
            }),
        }
    }

    fn validate_root(&self) -> Result<PathBuf, ConfigError> {
        let Some(text) = &self.root else {
            return Err(ConfigError::Missing {
                key: "root".to_owned(),
                hint: "name the directory to serve (--root <dir>)".to_owned(),
            });
        };
        let path = PathBuf::from(text);
        match std::fs::canonicalize(&path) {
            Ok(canon) if canon.is_dir() => Ok(canon),
            _ => Err(ConfigError::PathMissing {
                key: "root".to_owned(),
                path,
                expected: "an existing directory",
            }),
        }
    }

    fn validate_log(&self, root: &Path) -> Result<Option<PathBuf>, ConfigError> {
        let Some(text) = &self.log_file else {
            return Ok(None);
        };
        let path = PathBuf::from(text);
        let missing = |p: PathBuf| ConfigError::PathMissing {
            key: "log_file".to_owned(),
            path: p,
            expected: "inside an existing directory",
        };
        let Some(name) = path.file_name() else {
            return Err(missing(path));
        };
        let parent = match path.parent() {
            Some(p) if !p.as_os_str().is_empty() => p.to_owned(),
            _ => PathBuf::from("."),
        };
        let Ok(parent_canon) = std::fs::canonicalize(&parent) else {
            return Err(missing(path));
        };
        if !parent_canon.is_dir() {
            return Err(missing(path));
        }
        let resolved = parent_canon.join(name);
        // The file itself may already exist as a link into the root; resolve it when it does.
        let effective = std::fs::canonicalize(&resolved).unwrap_or_else(|_| resolved.clone());
        if effective.starts_with(root) || resolved.starts_with(root) {
            return Err(ConfigError::LogInsideRoot {
                path: resolved,
                root: root.to_owned(),
            });
        }
        Ok(Some(resolved))
    }

    fn validate_boot_servers(&self) -> Result<BTreeMap<u16, Ipv4Addr>, ConfigError> {
        let mut out = BTreeMap::new();
        for (k, text) in &self.boot_server {
            let key = format!("boot_server.{k}");
            let arch = parse_arch(&key, k)?;
            if out.contains_key(&arch) {
                return Err(ConfigError::DuplicateKey { key });
            }
            let addr = text
                .parse::<Ipv4Addr>()
                .ok()
                .filter(|a| unicast(IpAddr::V4(*a)))
                .ok_or_else(|| ConfigError::InvalidValue {
                    key,
                    value: text.clone(),
                    reason: "expected the unicast IPv4 address of a boot server".to_owned(),
                })?;
            out.insert(arch, addr);
        }
        Ok(out)
    }

    /// The BOOTP file (under the root, at most 127 octets) and whether BOOTP clients get addresses.
    fn validate_bootp(
        &self,
        root: &Path,
        mode: &Mode,
    ) -> Result<(Option<BootFile>, bool), ConfigError> {
        let addresses = parse_bool("bootp_addresses", self.bootp_addresses.as_deref())?;
        let invalid = |key: &str, value: &str, reason: &str| ConfigError::InvalidValue {
            key: key.to_owned(),
            value: value.to_owned(),
            reason: reason.to_owned(),
        };
        if addresses && matches!(mode, Mode::ProxyDhcp) {
            return Err(invalid(
                "bootp_addresses",
                "true",
                "only full DHCP (`--mode dhcp`) has an address pool",
            ));
        }
        let Some(name) = &self.bootp_file else {
            if addresses {
                return Err(ConfigError::Missing {
                    key: "bootp_file".to_owned(),
                    hint: "`bootp_addresses` needs the BOOTP boot file (--bootp-file <file>)"
                        .to_owned(),
                });
            }
            return Ok((None, false));
        };
        let key = "bootp_file".to_owned();
        if !clean_relative(name) {
            return Err(ConfigError::PathEscapesRoot {
                key,
                path: name.clone(),
            });
        }
        check_tftp_name(&key, name)?;
        if name.len() > 127 {
            return Err(invalid(
                "bootp_file",
                name,
                "longer than the 127 octets the BOOTP `file` field holds",
            ));
        }
        let path = root.join(name);
        if !path.is_file() {
            return Err(ConfigError::PathMissing {
                key,
                path,
                expected: "an existing file",
            });
        }
        let file = BootFile {
            name: name.clone(),
            path,
        };
        Ok((Some(file), addresses))
    }

    /// A file named for another boot server need not exist here: that server holds it. One whose
    /// boot server is a bind address of this server is served from the root like any other.
    fn validate_boot_files(
        &self,
        root: &Path,
        boot_servers: &BTreeMap<u16, Ipv4Addr>,
        binds: &[IpAddr],
    ) -> Result<BTreeMap<u16, BootFile>, ConfigError> {
        let mut out = BTreeMap::new();
        for (k, name) in &self.arch {
            let key = format!("arch.{k}");
            let arch = parse_arch(&key, k)?;
            if out.contains_key(&arch) {
                return Err(ConfigError::DuplicateKey { key });
            }
            if !clean_relative(name) {
                return Err(ConfigError::PathEscapesRoot {
                    key,
                    path: name.clone(),
                });
            }
            let path = root.join(name);
            let elsewhere = boot_servers
                .get(&arch)
                .is_some_and(|server| !binds.contains(&IpAddr::V4(*server)));
            if !elsewhere {
                check_tftp_name(&key, name)?;
            }
            if !elsewhere && !path.is_file() {
                return Err(ConfigError::PathMissing {
                    key,
                    path,
                    expected: "an existing file",
                });
            }
            out.insert(
                arch,
                BootFile {
                    name: name.clone(),
                    path,
                },
            );
        }
        Ok(out)
    }

    fn validate_ipxe_script(&self, root: &Path) -> Result<Option<BootFile>, ConfigError> {
        let Some(name) = &self.ipxe_script else {
            return Ok(None);
        };
        let key = "ipxe_script".to_owned();
        let rel = Path::new(name);
        let clean = !name.contains('\0')
            && !rel.has_root()
            && rel.components().all(|c| matches!(c, Component::Normal(_)));
        if !clean {
            return Err(ConfigError::PathEscapesRoot {
                key,
                path: name.clone(),
            });
        }
        check_tftp_name(&key, name)?;
        let path = root.join(rel);
        if !path.is_file() {
            return Err(ConfigError::PathMissing {
                key,
                path,
                expected: "an existing file",
            });
        }
        Ok(Some(BootFile {
            name: name.clone(),
            path,
        }))
    }

    fn validate_ipxe_script_url(&self) -> Result<Option<String>, ConfigError> {
        let Some(url) = &self.ipxe_script_url else {
            return Ok(None);
        };
        Self::check_http_url("ipxe_script_url", url)?;
        Ok(Some(url.clone()))
    }

    /// A boot URL must pass the check the DHCP server makes at start, and its host must be an IP
    /// address: no name server is configured, so the server would never offer a URL with a name.
    fn check_http_url(key: &str, url: &str) -> Result<(), ConfigError> {
        let bad = |reason: String| ConfigError::InvalidValue {
            key: key.to_owned(),
            value: url.to_owned(),
            reason,
        };
        let uri = BootUri::http_boot_long(url).map_err(|e| {
            bad(match e {
                UriError::HttpsRefused => "HTTPS is not supported; use an http:// URL".to_owned(),
                e => format!("expected http://address/path: {e}"),
            })
        })?;
        uri.require_ip_literal().map_err(|_| {
            bad(
                "the host must be an IP address, not a name: no name server is configured, so \
                 a client could not resolve it"
                    .to_owned(),
            )
        })
    }

    fn validate_http_urls(&self) -> Result<BTreeMap<u16, String>, ConfigError> {
        let mut out = BTreeMap::new();
        for (k, url) in &self.http_boot {
            let key = format!("http_boot.{k}");
            let arch = parse_arch(&key, k)?;
            if out.contains_key(&arch) {
                return Err(ConfigError::DuplicateKey { key });
            }
            Self::check_http_url(&key, url)?;
            out.insert(arch, url.clone());
        }
        Ok(out)
    }
}

/// Whether `addr` can be one peer: not unspecified, not a group, not the limited broadcast.
fn unicast(addr: IpAddr) -> bool {
    !(addr.is_unspecified() || addr.is_multicast() || addr == IpAddr::V4(Ipv4Addr::BROADCAST))
}

/// Refuse a name the TFTP server would refuse when a client asks for it. It goes on the wire with
/// `/` separators, and 255 is the server's default name limit.
fn check_tftp_name(key: &str, name: &str) -> Result<(), ConfigError> {
    validate_name(&name.replace('\\', "/"), 255)
        .map(drop)
        .map_err(|e| ConfigError::InvalidValue {
            key: key.to_owned(),
            value: name.to_owned(),
            reason: format!("the TFTP server would refuse this name: {e}"),
        })
}

/// Whether `name` is a relative path that stays inside the directory it is joined to.
fn clean_relative(name: &str) -> bool {
    let rel = Path::new(name);
    !name.contains('\0')
        && !rel.has_root()
        && rel.components().all(|c| matches!(c, Component::Normal(_)))
}

fn parse_bool(key: &str, value: Option<&str>) -> Result<bool, ConfigError> {
    match value {
        None | Some("false") => Ok(false),
        Some("true") => Ok(true),
        Some(other) => Err(ConfigError::InvalidValue {
            key: key.to_owned(),
            value: other.to_owned(),
            reason: "expected `true` or `false`".to_owned(),
        }),
    }
}

fn parse_arch(key: &str, text: &str) -> Result<u16, ConfigError> {
    text.parse::<u16>().map_err(|_| ConfigError::InvalidValue {
        key: key.to_owned(),
        value: text.to_owned(),
        reason: "expected a client architecture number (0 to 65535)".to_owned(),
    })
}

impl Config {
    /// The startup message: mode, interfaces, ports, root and tables, one fact per line.
    #[must_use]
    pub fn startup_message(&self) -> String {
        use fmt::Write as _;
        let mut s = String::new();
        let binds: Vec<String> = self.binds.iter().map(ToString::to_string).collect();
        let binds = binds.join(", ");
        let _ = match &self.mode {
            Mode::ProxyDhcp => writeln!(
                s,
                "mode: ProxyDHCP (answers PXE requests beside the real DHCP server) on interface {binds}{}",
                self.switch
                    .as_ref()
                    .map_or_else(String::new, |sw| format!(" (switch {sw})"))
            ),
            Mode::Dhcp { switch } => writeln!(
                s,
                "mode: FULL DHCP (answers as the DHCP server) on switch {switch}, interface {binds}"
            ),
        };
        for relay in &self.relays {
            let _ = writeln!(s, "relay: DHCP requests relayed by {relay} are answered");
        }
        if let Some(index) = self.interface {
            let _ = writeln!(s, "interface: IPv6 interface index {index}");
        }
        if self.broadcast_listen {
            let _ = writeln!(s, "broadcast listen: on (Linux only)");
        }
        let p = &self.ports;
        let _ = writeln!(
            s,
            "ports: udp dhcp {}, udp client {}, udp tftp {}, udp proxy {}, tcp http {}, udp dhcp6 {}",
            p.dhcp, p.dhcp_client, p.tftp, p.proxy, p.http, p.dhcp6
        );
        let _ = writeln!(s, "root: {}", self.root.display());
        let _ = match &self.log_file {
            Some(l) => writeln!(s, "log: {}", l.display()),
            None => writeln!(s, "log: (none)"),
        };
        for (arch, f) in &self.boot_files {
            let _ = writeln!(s, "boot file: arch {arch} -> {}", f.name);
        }
        for (arch, server) in &self.boot_servers {
            let _ = writeln!(s, "boot server: arch {arch} -> {server}");
        }
        if let Some(f) = &self.bootp_file {
            let addresses = if self.bootp_addresses {
                "assigned from the pool"
            } else {
                "not assigned"
            };
            let _ = writeln!(s, "bootp: file {}, addresses {addresses}", f.name);
        }
        for (arch, u) in &self.http_boot_urls {
            let _ = writeln!(s, "http boot: arch {arch} -> {u}");
        }
        if let Some(f) = &self.ipxe_script {
            let _ = writeln!(s, "ipxe script: user class iPXE -> {}", f.name);
        }
        if let Some(u) = &self.ipxe_script_url {
            let _ = writeln!(s, "ipxe script url: user class iPXE (http boot) -> {u}");
        }
        for (k, v) in &self.limits {
            let _ = writeln!(s, "limit: {k} = {v}");
        }
        s
    }

    /// The warning printed when `broadcast_listen` is on; `None` when it is off.
    #[must_use]
    pub fn broadcast_warning(&self) -> Option<String> {
        self.broadcast_listen.then(|| {
            if cfg!(target_os = "linux") {
                "*** WARNING: broadcast_listen ***\n\
                 pxeserve also listens on 255.255.255.255, which receives DHCP broadcasts from \
                 EVERY interface of this host, not only the one you bound. Replies leave only by \
                 the bound address's interface, but a client on another network is still read and \
                 logged, and in full DHCP mode can use up pool addresses."
                    .to_owned()
            } else {
                "warning: broadcast_listen has no effect on this system; it is for Linux".to_owned()
            }
        })
    }

    /// The loud warning printed when full DHCP is active; `None` in `ProxyDHCP` mode.
    #[must_use]
    pub fn dhcp_warning(&self) -> Option<String> {
        match &self.mode {
            Mode::ProxyDhcp => None,
            Mode::Dhcp { switch } => Some(full_dhcp_warning(switch)),
        }
    }
}

/// The warning text for full DHCP mode on the named switch or interface.
#[must_use]
pub fn full_dhcp_warning(switch: &str) -> String {
    format!(
        "*** WARNING: FULL DHCP MODE ***\n\
         pxeserve will hand out IP leases on `{switch}`. If another DHCP server answers on this \
         network, clients will get conflicting leases and the network may break.\n\
         You asserted that this is the only DHCP server there. Stop now if that is not true."
    )
}

/// Which transport a failed bind was for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Transport {
    /// A UDP socket.
    Udp,
    /// A TCP listener.
    Tcp,
}

/// Explain a bind failure: names the port, the address and the likely causes.
#[must_use]
pub fn bind_failure_message(
    service: &str,
    transport: Transport,
    addr: IpAddr,
    port: u16,
    err: &io::Error,
) -> String {
    let proto = match transport {
        Transport::Udp => "UDP",
        Transport::Tcp => "TCP",
    };
    let cause = match err.kind() {
        io::ErrorKind::AddrInUse => {
            "another program already uses this port (another DHCP, TFTP or HTTP service, or a \
             second copy of pxeserve); stop it or choose another port"
        }
        io::ErrorKind::PermissionDenied => {
            "permission denied: the Windows firewall or security software may be blocking it, \
             the port may be reserved by the system, or this needs an elevated prompt"
        }
        io::ErrorKind::AddrNotAvailable => {
            "that address is not assigned to any interface on this machine; check the `bind` address"
        }
        _ => {
            "likely causes: another DHCP or TFTP service holds the port, or the Windows firewall \
             blocks it"
        }
    };
    format!(
        "cannot bind {service} on {proto} {addr}:{port}: {err}\n  {cause}\n  \
         (ports can be changed with the matching --*-port option or the [ports] section)"
    )
}
