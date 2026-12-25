//! Hand-written command-line parsing for `pxeserve` (std only, no argument-parser dependency).
//!
//! Options take their value as the next argument or as `--name=value`. Command-line settings are
//! overlaid on the config file ([`crate::config::RawConfig::merge`]), so a flag wins over the file.
//! Parsing only collects text; every check on the values happens in
//! [`crate::config::RawConfig::validate`], before any socket is opened.

use std::fmt;
use std::path::PathBuf;

use crate::config::{Config, ConfigError, DHCP_ACK_TEXT, RawConfig};

/// A command-line error.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CliError {
    /// An option this program does not have.
    UnknownOption(String),
    /// An option that needs a value was last, or the value was empty.
    MissingValue(String),
    /// A flag that takes no value was given one (`--allow-wildcard=...`).
    UnexpectedValue(String),
    /// A positional argument; there are none.
    UnexpectedArgument(String),
    /// An option that may be given once was repeated.
    Repeated(String),
    /// A `KEY=VALUE` option without an `=`.
    BadPair {
        /// The option.
        option: String,
        /// The text given.
        value: String,
    },
    /// An argument that is not valid Unicode.
    NotUnicode,
}

impl fmt::Display for CliError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnknownOption(o) => write!(f, "unknown option `{o}` (see --help)"),
            Self::MissingValue(o) => write!(f, "option `{o}` needs a value"),
            Self::UnexpectedValue(o) => write!(f, "option `{o}` takes no value"),
            Self::UnexpectedArgument(a) => write!(f, "unexpected argument `{a}` (see --help)"),
            Self::Repeated(o) => write!(f, "option `{o}` was given more than once"),
            Self::BadPair { option, value } => {
                write!(f, "option `{option}`: expected KEY=VALUE, got `{value}`")
            }
            Self::NotUnicode => write!(f, "an argument is not valid Unicode"),
        }
    }
}

impl std::error::Error for CliError {}

/// What the command line asks for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    /// Print the usage text and exit successfully.
    Help,
    /// Validate the configuration and run.
    Run(Box<Invocation>),
}

/// A parsed command line that wants the server run.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Invocation {
    /// The `--config` file, when given.
    pub config_path: Option<PathBuf>,
    /// Settings from flags, overlaid on the file.
    pub overrides: RawConfig,
    /// `--print-config`: validate everything, print the result as one JSON line and exit
    /// without opening a socket.
    pub print_config: bool,
    /// `--quiet`: keep the human-readable startup text and the per-packet decision echo off
    /// standard error (errors and warnings still go there; the log file is unaffected).
    pub quiet: bool,
}

impl Invocation {
    /// Read the config file (when named), overlay the flags and validate the result.
    ///
    /// # Errors
    ///
    /// Any [`ConfigError`]; nothing has been bound when this returns.
    pub fn into_config(self) -> Result<Config, ConfigError> {
        let mut raw = match &self.config_path {
            Some(path) => RawConfig::from_file(path)?,
            None => RawConfig::default(),
        };
        raw.merge(self.overrides);
        raw.validate()
    }
}

/// The usage text.
#[must_use]
pub fn usage() -> String {
    format!(
        "\
pxeserve: lab network-boot server

usage: pxeserve [--config FILE] --bind IP [--bind IP ...] --root DIR [options]

addresses (nothing is bound unless named):
  --bind IP                     bind this interface address (repeatable)
  --allow-wildcard              permit 0.0.0.0 or :: as a bind address
  --relay IP                    answer DHCP requests relayed by this source address
                                (repeatable; default none: a request with giaddr and a DHCPv6
                                Relay-forward are dropped)
  --broadcast-listen            Linux: also hear DHCP broadcasts (from every interface; replies
                                still leave only by the bound one). Needs one IPv4 --bind
  --interface N                 IPv6 interface index (ifIndex): DHCPv6 joins ff02::1:2 on it and
                                fe80:: binds take it as scope id (see docs/running.md)

DHCP mode (default: ProxyDHCP, which never competes with a real DHCP server):
  --mode proxydhcp|dhcp         answer as the DHCP server only with `dhcp`
  --switch NAME                 the switch or interface the lab runs on (needed for dhcp)
  --i-am-the-only-dhcp-server TEXT
                                required for --mode dhcp; TEXT must be exactly
                                {DHCP_ACK_TEXT}

files:
  --root DIR                    directory to serve (must exist)
  --log-file FILE               log file (must be outside the root)
  --arch N=FILE                 boot file for client architecture N, relative to the root
  --http-boot-url N=URL         HTTP-boot URL for client architecture N
  --boot-server N=IP            boot server holding the --arch file of architecture N, when it
                                is not this server
  --bootp-file FILE             answer plain BOOTP clients with this file, relative to the root
                                (default: BOOTP is not answered)
  --bootp-addresses             give a BOOTP client with no address one from the pool, for good
                                (--mode dhcp and --bootp-file only)
  --limit KEY=VALUE             pass a limit through to the limits module

diagnostics:
  --log-packets                 log every DHCP and TFTP datagram received and sent as hex
                                (kind=packet lines), with a decoded summary (default: no
                                payload is logged)
  --pxe-vendor-option           --mode dhcp only: add option 43 (PXE_DISCOVERY_CONTROL, use the
                                boot file) to the OFFER and ACK of a PXEClient (default: off)

ports:
  --dhcp-port N (67)  --dhcp-client-port N (68)  --tftp-port N (69)
  --proxy-port N (4011)  --http-port N (80, TCP)  --dhcp6-port N (547)

other:
  --config FILE                 read key = value settings from FILE; flags override it
  --print-config                validate the configuration, print it as one JSON line on
                                standard output and exit 0 without opening any socket
  --quiet                       do not echo the startup text or packet decisions to standard
                                error (the --log-file is not affected)
  -h, --help                    print this text

standard output carries only JSON lines (events `config`, `ready`, `stopped`, `error`); see
docs/hyperward-contract.md. exit codes: 0 clean stop, 1 forced exit (second stop request),
2 usage or configuration error, 3 start failure (a socket could not be bound)
"
    )
}

const VALUE_OPTIONS: [&str; 20] = [
    "config",
    "bind",
    "relay",
    "interface",
    "mode",
    "switch",
    "i-am-the-only-dhcp-server",
    "root",
    "log-file",
    "arch",
    "http-boot-url",
    "boot-server",
    "bootp-file",
    "limit",
    "dhcp-port",
    "dhcp-client-port",
    "tftp-port",
    "proxy-port",
    "http-port",
    "dhcp6-port",
];

/// Parse the arguments after the program name.
///
/// # Errors
///
/// A [`CliError`] for any option or shape this program does not accept. Values are not checked here.
pub fn parse<I>(args: I) -> Result<Command, CliError>
where
    I: IntoIterator<Item = String>,
{
    let mut args = args.into_iter();
    let mut inv = Invocation::default();
    while let Some(arg) = args.next() {
        if arg == "-h" || arg == "--help" {
            return Ok(Command::Help);
        }
        let Some(body) = arg.strip_prefix("--") else {
            return Err(if arg.starts_with('-') && arg.len() > 1 {
                CliError::UnknownOption(arg)
            } else {
                CliError::UnexpectedArgument(arg)
            });
        };
        let (name, inline) = match body.split_once('=') {
            Some((n, v)) => (n, Some(v.to_owned())),
            None => (body, None),
        };
        let option = format!("--{name}");
        if matches!(
            name,
            "allow-wildcard"
                | "bootp-addresses"
                | "broadcast-listen"
                | "log-packets"
                | "print-config"
                | "pxe-vendor-option"
                | "quiet"
        ) {
            if inline.is_some() {
                return Err(CliError::UnexpectedValue(option));
            }
            let seen = match name {
                "allow-wildcard" => inv
                    .overrides
                    .allow_wildcard
                    .replace("true".to_owned())
                    .is_some(),
                "bootp-addresses" => inv
                    .overrides
                    .bootp_addresses
                    .replace("true".to_owned())
                    .is_some(),
                "broadcast-listen" => inv
                    .overrides
                    .broadcast_listen
                    .replace("true".to_owned())
                    .is_some(),
                "log-packets" => inv
                    .overrides
                    .log_packets
                    .replace("true".to_owned())
                    .is_some(),
                "pxe-vendor-option" => inv
                    .overrides
                    .pxe_vendor_option
                    .replace("true".to_owned())
                    .is_some(),
                "print-config" => std::mem::replace(&mut inv.print_config, true),
                _ => std::mem::replace(&mut inv.quiet, true),
            };
            if seen {
                return Err(CliError::Repeated(option));
            }
            continue;
        }
        if !VALUE_OPTIONS.contains(&name) {
            return Err(CliError::UnknownOption(option));
        }
        let value = match inline {
            Some(v) => v,
            None => args
                .next()
                .ok_or_else(|| CliError::MissingValue(option.clone()))?,
        };
        if value.is_empty() {
            return Err(CliError::MissingValue(option));
        }
        apply(&mut inv, name, &option, value)?;
    }
    Ok(Command::Run(Box::new(inv)))
}

fn single(slot: &mut Option<String>, option: &str, value: String) -> Result<(), CliError> {
    if slot.is_some() {
        return Err(CliError::Repeated(option.to_owned()));
    }
    *slot = Some(value);
    Ok(())
}

fn pair(list: &mut Vec<(String, String)>, option: &str, value: &str) -> Result<(), CliError> {
    let bad = || CliError::BadPair {
        option: option.to_owned(),
        value: value.to_owned(),
    };
    let (k, v) = value.split_once('=').ok_or_else(bad)?;
    let (k, v) = (k.trim(), v.trim());
    if k.is_empty() || v.is_empty() {
        return Err(bad());
    }
    if list.iter().any(|(key, _)| key == k) {
        return Err(CliError::Repeated(format!("{option} {k}")));
    }
    list.push((k.to_owned(), v.to_owned()));
    Ok(())
}

fn port(inv: &mut Invocation, option: &str, key: &str, value: String) -> Result<(), CliError> {
    if inv.overrides.ports.insert(key.to_owned(), value).is_some() {
        return Err(CliError::Repeated(option.to_owned()));
    }
    Ok(())
}

fn apply(inv: &mut Invocation, name: &str, option: &str, value: String) -> Result<(), CliError> {
    let o = &mut inv.overrides;
    match name {
        "config" => {
            if inv.config_path.replace(PathBuf::from(value)).is_some() {
                return Err(CliError::Repeated(option.to_owned()));
            }
            Ok(())
        }
        "bind" => {
            o.bind.push(value);
            Ok(())
        }
        "relay" => {
            o.relay.push(value);
            Ok(())
        }
        "mode" => single(&mut o.mode, option, value),
        "switch" => single(&mut o.switch, option, value),
        "interface" => single(&mut o.interface, option, value),
        "i-am-the-only-dhcp-server" => single(&mut o.dhcp_ack, option, value),
        "root" => single(&mut o.root, option, value),
        "log-file" => single(&mut o.log_file, option, value),
        "arch" => pair(&mut o.arch, option, &value),
        "http-boot-url" => pair(&mut o.http_boot, option, &value),
        "boot-server" => pair(&mut o.boot_server, option, &value),
        "bootp-file" => single(&mut o.bootp_file, option, value),
        "limit" => pair(&mut o.limits, option, &value),
        "dhcp-port" => port(inv, option, "dhcp", value),
        "dhcp-client-port" => port(inv, option, "dhcp_client", value),
        "tftp-port" => port(inv, option, "tftp", value),
        "proxy-port" => port(inv, option, "proxy", value),
        "http-port" => port(inv, option, "http", value),
        "dhcp6-port" => port(inv, option, "dhcp6", value),
        _ => Err(CliError::UnknownOption(option.to_owned())),
    }
}
