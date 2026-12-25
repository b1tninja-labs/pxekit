//! Command-line entry point for `pxeserve`.
//!
//! Parses the arguments, validates the whole configuration, prints the plan and the warning
//! for full DHCP mode, then binds and serves until told to stop.
//!
//! # Output contract
//!
//! Standard output carries JSON lines only (one object per line, an `event` key in each):
//! `config` for `--print-config`, then `ready` once every socket is bound, `stopped` after a clean
//! shutdown, and `error` when the process is about to exit non-zero. Everything meant for a
//! person (the plan, the full-DHCP warning, decision lines) goes to standard error, and
//! `--quiet` removes the plan and the decision echo. `--help` is the one exception: it prints
//! the usage text to standard output. Exit codes: 0 clean stop, 1 forced exit by a second stop
//! request on standard input, 2 usage or configuration error, 3 a socket could not be bound.
//!
//! # Stopping
//!
//! `std` has no signal API, and installing a Ctrl-C handler needs either a crate or `unsafe`
//! (the workspace forbids it), so Ctrl-C is not intercepted: the console's default action ends
//! the process at once. A clean shutdown, which flushes the log, closes the sockets and aborts
//! transfers, is requested instead by
//!
//! * a line `q`, `quit`, `stop` or `exit` on standard input (a second one exits at once), or
//! * the creation of the file named by the environment variable `PXESERVE_STOP_FILE`.
//!
//! Standard input at end of file does not stop the server. Because Ctrl-C bypasses the clean
//! path, the log is flushed every quarter second so a kill loses at most that much.

use std::fmt::Write as _;
use std::io::{BufRead, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::mpsc;
use std::time::Duration;

use pxeserve::cli::{self, CliError, Command};
use pxeserve::config::{Config, Mode};
use pxeserve::limits::{Limits, SystemClock};
use pxeserve::logging::{HexCapture, PacketLog};
use pxeserve::server::{BoundAddrs, Server};

/// `eprintln!` that ignores a write error: a caller that closes our standard error must not stop
/// the server.
macro_rules! note {
    ($($arg:tt)*) => {{
        let _ = writeln!(std::io::stderr(), $($arg)*);
    }};
}

/// A second stop request on standard input exits at once with this code.
const EXIT_FORCED: u8 = 1;
/// Bad command line, bad configuration, an unopenable log or a stale stop file.
const EXIT_USAGE: u8 = 2;
/// The server could not start: a socket could not be bound.
const EXIT_BIND: u8 = 3;

fn main() -> ExitCode {
    let mut args = Vec::new();
    for arg in std::env::args_os().skip(1) {
        if let Ok(s) = arg.into_string() {
            args.push(s);
        } else {
            return fail(EXIT_USAGE, "usage", &CliError::NotUnicode.to_string());
        }
    }
    let invocation = match cli::parse(args) {
        Ok(Command::Help) => {
            print!("{}", cli::usage());
            return ExitCode::SUCCESS;
        }
        Ok(Command::Run(inv)) => *inv,
        Err(e) => return fail(EXIT_USAGE, "usage", &e.to_string()),
    };
    let (print_config, quiet) = (invocation.print_config, invocation.quiet);
    match invocation.into_config() {
        Ok(config) if print_config => print_config_line(&config),
        Ok(config) => run(&config, quiet),
        Err(e) => fail(EXIT_USAGE, "config", &format!("configuration error: {e}")),
    }
}

/// Print one `error` event on standard output and the message on standard error.
fn fail(code: u8, kind: &str, message: &str) -> ExitCode {
    note!("pxeserve: {message}");
    emit(&format!(
        "{{\"event\":\"error\",\"kind\":{},\"message\":{},\"exit\":{code}}}",
        jstr(kind),
        jstr(message)
    ));
    ExitCode::from(code)
}

/// Write one line to standard output and flush it, so a reader on a pipe sees it at once.
fn emit(line: &str) {
    let mut out = std::io::stdout().lock();
    let _ = writeln!(out, "{line}");
    let _ = out.flush();
}

/// `--print-config`: the validated configuration as one JSON line; nothing is bound.
fn print_config_line(config: &Config) -> ExitCode {
    if let Err(e) = Limits::from_pairs(&config.limits) {
        return fail(EXIT_USAGE, "config", &format!("configuration error: {e}"));
    }
    for warning in [config.dhcp_warning(), config.broadcast_warning()]
        .into_iter()
        .flatten()
    {
        note!("{warning}");
    }
    let mut s = String::from("{\"event\":\"config\",");
    write_identity(&mut s, config);
    let _ = write!(
        s,
        ",\"ports\":{},\"allow_wildcard\":{},\"broadcast_listen\":{},\"relays\":{},\"arch\":{},\"boot_server\":{},\"bootp_file\":{},\"bootp_addresses\":{},\"log_packets\":{},\"pxe_vendor_option\":{},\"http_boot\":{},\"limits\":{},\"log_file\":{},\"stop_file\":{}}}",
        configured_ports(config),
        config.allow_wildcard,
        config.broadcast_listen,
        strings(&config.relays),
        object(
            config
                .boot_files
                .iter()
                .map(|(a, f)| (a.to_string(), jstr(&f.name)))
        ),
        object(
            config
                .boot_servers
                .iter()
                .map(|(a, s)| (a.to_string(), jstr(&s.to_string())))
        ),
        config
            .bootp_file
            .as_ref()
            .map_or_else(|| "null".to_owned(), |f| jstr(&f.name)),
        config.bootp_addresses,
        config.log_packets,
        config.pxe_vendor_option,
        object(
            config
                .http_boot_urls
                .iter()
                .map(|(a, u)| (a.to_string(), jstr(u)))
        ),
        object(config.limits.iter().map(|(k, v)| (k.clone(), jstr(v)))),
        opt_path(config.log_file.as_deref()),
        opt_path(stop_file().as_deref()),
    );
    emit(&s);
    ExitCode::SUCCESS
}

/// The keys every event that describes a configuration starts with: mode, binds, root, switch.
fn write_identity(s: &mut String, config: &Config) {
    let mode = match config.mode {
        Mode::ProxyDhcp => "proxydhcp",
        Mode::Dhcp { .. } => "dhcp",
    };
    let _ = write!(
        s,
        "\"mode\":{},\"binds\":{},\"root\":{},\"switch\":{}",
        jstr(mode),
        strings(&config.binds),
        jstr(&config.root.display().to_string()),
        config
            .switch
            .as_deref()
            .map_or_else(|| "null".to_owned(), jstr),
    );
}

fn configured_ports(config: &Config) -> String {
    let p = &config.ports;
    format!(
        "{{\"dhcp\":{},\"dhcp_client\":{},\"tftp\":{},\"proxy\":{},\"http\":{},\"dhcp6\":{}}}",
        p.dhcp, p.dhcp_client, p.tftp, p.proxy, p.http, p.dhcp6
    )
}

fn stop_file() -> Option<PathBuf> {
    std::env::var_os("PXESERVE_STOP_FILE").map(PathBuf::from)
}

/// The `ready` event: the ports actually bound (a service with no socket is `null`).
fn ready_line(config: &Config, addrs: &BoundAddrs, stop_file: Option<&Path>) -> String {
    let first = |v: &[std::net::SocketAddr]| {
        v.first()
            .map_or_else(|| "null".to_owned(), |a| a.port().to_string())
    };
    let mut s = String::from("{\"event\":\"ready\",");
    write_identity(&mut s, config);
    let _ = write!(
        s,
        ",\"ports\":{{\"dhcp\":{},\"dhcp_client\":{},\"tftp\":{},\"proxy\":{},\"http\":{},\"dhcp6\":{}}},\"bound\":{{\"dhcp\":{},\"dhcp_broadcast\":{},\"proxy\":{},\"tftp\":{},\"http\":{},\"dhcp6\":{}}},\"log_file\":{},\"stop_file\":{},\"pid\":{}}}",
        first(&addrs.dhcp),
        config.ports.dhcp_client,
        first(&addrs.tftp),
        first(&addrs.proxy),
        first(&addrs.http),
        first(&addrs.dhcp6),
        strings(&addrs.dhcp),
        strings(&addrs.dhcp_broadcast),
        strings(&addrs.proxy),
        strings(&addrs.tftp),
        strings(&addrs.http),
        strings(&addrs.dhcp6),
        opt_path(config.log_file.as_deref()),
        opt_path(stop_file),
        std::process::id(),
    );
    s
}

/// A JSON string literal. Quote, backslash and every control character are escaped, and so are
/// DEL and the two line separators U+2028 and U+2029, so a hostile path cannot end the line or
/// the string. Other text is passed through as UTF-8.
fn jstr(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 2);
    out.push('"');
    for c in text.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if u32::from(c) < 0x20 || matches!(c, '\u{7f}' | '\u{2028}' | '\u{2029}') => {
                let _ = write!(out, "\\u{:04x}", u32::from(c));
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// A path as a JSON string, or `null`. A path that is not valid Unicode is written lossily.
fn opt_path(path: Option<&Path>) -> String {
    path.map_or_else(|| "null".to_owned(), |p| jstr(&p.display().to_string()))
}

/// A JSON array of strings, one per item as it is displayed.
fn strings<T: std::fmt::Display>(items: &[T]) -> String {
    let items: Vec<String> = items.iter().map(|i| jstr(&i.to_string())).collect();
    format!("[{}]", items.join(","))
}

/// A JSON object from keys and values that are already JSON text (keys are escaped here).
fn object(pairs: impl Iterator<Item = (String, String)>) -> String {
    let items: Vec<String> = pairs.map(|(k, v)| format!("{}:{v}", jstr(&k))).collect();
    format!("{{{}}}", items.join(","))
}

fn run(config: &Config, quiet: bool) -> ExitCode {
    let limits = match Limits::from_pairs(&config.limits) {
        Ok(l) => l,
        Err(e) => return fail(EXIT_USAGE, "config", &format!("configuration error: {e}")),
    };
    let stop_file = stop_file();
    if stop_file.as_ref().is_some_and(|p| p.exists()) {
        return fail(
            EXIT_USAGE,
            "stop_file",
            "PXESERVE_STOP_FILE already exists; remove it first",
        );
    }
    let log = match open_log(config, limits.max_log_bytes) {
        Ok(l) => Arc::new(l),
        Err(e) => return fail(EXIT_USAGE, "log", &format!("cannot open the log: {e}")),
    };
    for warning in [config.dhcp_warning(), config.broadcast_warning()]
        .into_iter()
        .flatten()
    {
        note!("{warning}");
    }
    if !quiet {
        let _ = write!(std::io::stderr(), "{}", config.startup_message());
    }
    let server = match Server::start(config, Arc::clone(&log), limits) {
        Ok(s) => s,
        Err(e) => return fail(EXIT_BIND, "bind", &e.to_string()),
    };
    if !quiet {
        for note in server.notes() {
            note!("note: {note}");
        }
        let a = server.addrs();
        note!(
            "listening: dhcp {:?}, proxy {:?}, tftp {:?}, http {:?}",
            a.dhcp,
            a.proxy,
            a.tftp,
            a.http
        );
        note!(
            "stop with `quit` on standard input or by creating PXESERVE_STOP_FILE; Ctrl-C ends the process without a clean shutdown"
        );
    }
    emit(&ready_line(config, server.addrs(), stop_file.as_deref()));

    let (tx, rx) = mpsc::channel::<()>();
    spawn_stdin_watcher(tx.clone());
    let mut echoed = Echo::default();
    let reason = loop {
        if rx.recv_timeout(Duration::from_millis(250)).is_ok() {
            break "stdin";
        }
        log.flush();
        if !quiet {
            echoed.print(&log);
        }
        if stop_file.as_ref().is_some_and(|p| p.exists()) {
            break "stop_file";
        }
    };
    if !quiet {
        note!("shutting down");
    }
    let report = server.shutdown();
    if !quiet {
        echoed.print(&log);
    }
    emit(&format!(
        "{{\"event\":\"stopped\",\"reason\":{},\"joined\":{},\"detached\":{},\"elapsed_ms\":{},\"pid\":{},\"exit\":0}}",
        jstr(reason),
        report.joined,
        report.detached,
        report.elapsed.as_millis(),
        std::process::id(),
    ));
    drop(tx);
    ExitCode::SUCCESS
}

fn open_log(config: &Config, max_bytes: u64) -> std::io::Result<PacketLog> {
    let hex = if config.log_packets {
        HexCapture::On
    } else {
        HexCapture::Off
    };
    let log = PacketLog::new(Arc::new(SystemClock), hex)
        .with_max_file_bytes(max_bytes)
        .with_memory();
    match &config.log_file {
        Some(path) => log
            .with_file_outside(path, &config.root)
            .map_err(|e| std::io::Error::other(e.to_string())),
        None => Ok(log),
    }
}

/// A line on standard input asks for a stop; a second one exits at once.
fn spawn_stdin_watcher(tx: mpsc::Sender<()>) {
    let _ = std::thread::Builder::new()
        .name("pxeserve-stdin".to_owned())
        .spawn(move || {
            let mut asked = false;
            for line in std::io::stdin().lock().lines() {
                let Ok(line) = line else { break };
                if matches!(line.trim(), "q" | "quit" | "stop" | "exit") {
                    if asked {
                        std::process::exit(i32::from(EXIT_FORCED));
                    }
                    asked = true;
                    let _ = tx.send(());
                }
            }
        });
}

/// Prints decision lines to standard error once each, from the log's memory sink.
#[derive(Default)]
struct Echo {
    last: Option<String>,
}

impl Echo {
    fn print(&mut self, log: &PacketLog) {
        let lines = log.lines();
        let start = self
            .last
            .as_ref()
            .and_then(|l| lines.iter().rposition(|x| x == l))
            .map_or(0, |i| i + 1);
        for line in &lines[start..] {
            note!("{line}");
        }
        if let Some(l) = lines.last() {
            self.last = Some(l.clone());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{jstr, object};

    #[test]
    fn strings_are_escaped() {
        assert_eq!(jstr("plain"), "\"plain\"");
        assert_eq!(jstr("a\"b\\c"), "\"a\\\"b\\\\c\"");
        assert_eq!(jstr("x\n\r\ty"), "\"x\\n\\r\\ty\"");
        assert_eq!(jstr("\u{0}\u{1b}\u{7f}"), "\"\\u0000\\u001b\\u007f\"");
        assert_eq!(jstr("\u{2028}\u{2029}"), "\"\\u2028\\u2029\"");
        assert_eq!(jstr("caf\u{e9} \u{1f600}"), "\"caf\u{e9} \u{1f600}\"");
        assert!(!jstr("line1\nline2").contains('\n'));
    }

    #[test]
    fn objects_escape_keys_and_keep_values() {
        let o = object([("a\"".to_owned(), "1".to_owned())].into_iter());
        assert_eq!(o, "{\"a\\\"\":1}");
        assert_eq!(object(std::iter::empty()), "{}");
    }
}
