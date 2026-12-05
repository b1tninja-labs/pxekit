//! Structured packet-decision log for `pxeserve` (ROADMAP row `srv.log`).
//!
//! # Format
//!
//! Every packet decision is exactly one line of `key=value` pairs:
//!
//! ```text
//! ts=2026-01-02T03:04:05.678Z proto=dhcp peer="192.0.2.7:68" mac="aa:bb:cc:dd:ee:ff" xid=0x1234abcd class="PXEClient" arch="7" decision=offered reason="proxy offer"
//! ```
//!
//! Absent optional fields are written as `-`. Every client-controlled string is passed through
//! [`sanitize`]: only printable ASCII survives, everything else (CR, LF, ESC, NUL, DEL, all
//! non-ASCII) becomes a `\x..` or `\u{..}` escape, `"` and `\` are backslash-escaped, and each
//! field is capped at [`FIELD_MAX`] characters. A client can therefore never forge a second log
//! line, and a line never exceeds the configured cap (see [`PacketLog::with_max_line`]); a line
//! that would is cut and ends in `" truncated=1`.
//!
//! # Payload policy
//!
//! The ROADMAP row says no payload is logged. That stays the default: [`HexCapture::Off`]. The
//! lab operator may explicitly opt in with [`HexCapture::On`], which adds a second line per
//! captured packet (`kind=packet`) holding the raw bytes as hex (at most [`MAX_CAPTURE_BYTES`])
//! and a decoded one-line summary. Hex capture can contain credentials or file contents carried
//! in packets, so the log file must live outside the served root; use
//! [`reject_log_inside_root`] or [`PacketLog::with_file_outside`].
//!
//! # Buffering
//!
//! File output is buffered; lines reach the disk on [`PacketLog::flush`] and when the log is
//! dropped. Write failures never panic or block the server; they are counted in
//! [`PacketLog::write_errors`].

use std::collections::VecDeque;
use std::fmt::{self, Write as _};
use std::fs::{File, OpenOptions};
use std::io::{BufWriter, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{SystemTime, UNIX_EPOCH};

/// Longest sanitised field value, in output characters.
pub const FIELD_MAX: usize = 160;
/// Default cap on one decision line, in bytes.
pub const DEFAULT_MAX_LINE: usize = 1024;
/// Smallest accepted line cap.
pub const MIN_MAX_LINE: usize = 256;
/// Most raw bytes written as hex per captured packet.
pub const MAX_CAPTURE_BYTES: usize = 2048;
/// Lines kept by the in-memory sink before the oldest are dropped.
pub const MEMORY_LINES: usize = 10_000;

/// A source of wall-clock time, injected so tests never depend on the real clock.
///
/// Any `Fn() -> u64 + Send + Sync` closure is a clock too.
pub trait Clock: Send + Sync {
    /// Milliseconds since the Unix epoch.
    fn unix_millis(&self) -> u64;
}

impl<F: Fn() -> u64 + Send + Sync> Clock for F {
    fn unix_millis(&self) -> u64 {
        self()
    }
}

/// The real clock.
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn unix_millis(&self) -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
    }
}

/// A clock that only moves when told to; for tests and simulation.
#[derive(Debug, Default)]
pub struct ManualClock(AtomicU64);

impl ManualClock {
    /// A clock reading `ms` milliseconds since the epoch.
    #[must_use]
    pub fn new(ms: u64) -> Self {
        Self(AtomicU64::new(ms))
    }

    /// Set the reading.
    pub fn set(&self, ms: u64) {
        self.0.store(ms, Ordering::SeqCst);
    }

    /// Move the reading forward.
    pub fn advance(&self, ms: u64) {
        self.0.fetch_add(ms, Ordering::SeqCst);
    }
}

impl Clock for ManualClock {
    fn unix_millis(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }
}

/// Which protocol handled the packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Protocol {
    /// DHCP on port 67/68.
    Dhcp,
    /// `ProxyDHCP` on port 4011.
    ProxyDhcp,
    /// `DHCPv6` boot options on UDP 547.
    Dhcp6,
    /// TFTP.
    Tftp,
    /// HTTP.
    Http,
}

impl Protocol {
    /// The token written to the log.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Dhcp => "dhcp",
            Self::ProxyDhcp => "proxydhcp",
            Self::Dhcp6 => "dhcp6",
            Self::Tftp => "tftp",
            Self::Http => "http",
        }
    }
}

/// What the server decided to do with the packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Decision {
    /// An offer or ack was sent.
    Offered,
    /// A file or document was served.
    Served,
    /// The request was answered with a refusal or error.
    Refused,
    /// The packet was ignored silently.
    Dropped,
}

impl Decision {
    /// The token written to the log.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Offered => "offered",
            Self::Served => "served",
            Self::Refused => "refused",
            Self::Dropped => "dropped",
        }
    }
}

/// Whether raw packets are captured as hex. Off by default: the log carries no payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum HexCapture {
    /// No payload is logged.
    #[default]
    Off,
    /// Log raw bytes as hex plus a decoded summary.
    On,
}

/// Direction of a captured packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    /// Received from the peer.
    In,
    /// Sent to the peer.
    Out,
}

/// One packet decision.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Record {
    /// Protocol that handled the packet.
    pub protocol: Protocol,
    /// Peer address as text (client controlled when it comes from a name).
    pub peer: String,
    /// Client hardware address as text, if known.
    pub mac: Option<String>,
    /// DHCP transaction id, if any.
    pub xid: Option<u32>,
    /// Vendor class (option 60) or similar, if any.
    pub class: Option<String>,
    /// Client system architecture (option 93) as text, if any.
    pub arch: Option<String>,
    /// The decision.
    pub decision: Decision,
    /// Why.
    pub reason: String,
}

impl Record {
    /// A record with the mandatory fields; add the rest with the `with_*` methods.
    #[must_use]
    pub fn new(
        protocol: Protocol,
        peer: impl Into<String>,
        decision: Decision,
        reason: impl Into<String>,
    ) -> Self {
        Self {
            protocol,
            peer: peer.into(),
            mac: None,
            xid: None,
            class: None,
            arch: None,
            decision,
            reason: reason.into(),
        }
    }

    /// Set the MAC text (see [`format_mac`]).
    #[must_use]
    pub fn with_mac(mut self, mac: impl Into<String>) -> Self {
        self.mac = Some(mac.into());
        self
    }

    /// Set the transaction id.
    #[must_use]
    pub fn with_xid(mut self, xid: u32) -> Self {
        self.xid = Some(xid);
        self
    }

    /// Set the vendor class.
    #[must_use]
    pub fn with_class(mut self, class: impl Into<String>) -> Self {
        self.class = Some(class.into());
        self
    }

    /// Set the architecture text.
    #[must_use]
    pub fn with_arch(mut self, arch: impl Into<String>) -> Self {
        self.arch = Some(arch.into());
        self
    }
}

/// Format hardware-address bytes as `aa:bb:cc:dd:ee:ff`.
#[must_use]
pub fn format_mac(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 3);
    for (i, b) in bytes.iter().enumerate() {
        if i > 0 {
            out.push(':');
        }
        let _ = write!(out, "{b:02x}");
    }
    out
}

/// Escape `value` so it is safe inside a double-quoted log field: printable ASCII passes,
/// `"` and `\` are backslash-escaped, CR/LF/TAB become `\r` `\n` `\t`, every other character
/// becomes `\xNN` or `\u{N}`. Output is cut at `max` characters and ends in `...` when cut.
#[must_use]
pub fn sanitize(value: &str, max: usize) -> String {
    let mut out = String::new();
    for c in value.chars() {
        if out.len() >= max {
            out.push_str("...");
            return out;
        }
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            ' '..='~' => out.push(c),
            c if (c as u32) < 0x100 => {
                let _ = write!(out, "\\x{:02x}", c as u32);
            }
            c => {
                let _ = write!(out, "\\u{{{:x}}}", c as u32);
            }
        }
    }
    out
}

/// Format Unix milliseconds as `YYYY-MM-DDTHH:MM:SS.mmmZ` (UTC).
#[must_use]
pub fn format_timestamp(ms: u64) -> String {
    let days = ms / 86_400_000;
    let rem = ms % 86_400_000;
    let (hour, minute, second, milli) = (
        rem / 3_600_000,
        rem / 60_000 % 60,
        rem / 1000 % 60,
        rem % 1000,
    );
    // Civil-from-days (proleptic Gregorian), days counted from 1970-01-01.
    let shifted = days + 719_468;
    let era = shifted / 146_097;
    let day_of_era = shifted % 146_097;
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let mp = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = year_of_era + era * 400 + u64::from(month <= 2);
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{milli:03}Z")
}

/// Why a log path was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LogPathError {
    /// The log would be written inside the served root.
    InsideRoot {
        /// The resolved log path.
        log: PathBuf,
        /// The resolved root.
        root: PathBuf,
    },
    /// The path could not be resolved.
    Unresolvable {
        /// The path that failed.
        path: PathBuf,
        /// The underlying error text.
        reason: String,
    },
}

impl fmt::Display for LogPathError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InsideRoot { log, root } => write!(
                f,
                "log file {} is inside the served root {}; choose a path outside it",
                log.display(),
                root.display()
            ),
            Self::Unresolvable { path, reason } => {
                write!(f, "cannot resolve {}: {reason}", path.display())
            }
        }
    }
}

impl std::error::Error for LogPathError {}

fn resolve(path: &Path) -> Result<PathBuf, LogPathError> {
    let err = |e: std::io::Error| LogPathError::Unresolvable {
        path: path.to_path_buf(),
        reason: e.to_string(),
    };
    if path.exists() {
        return path.canonicalize().map_err(err);
    }
    // A log file that does not exist yet: resolve its directory and re-attach the name.
    let name = path.file_name().ok_or_else(|| LogPathError::Unresolvable {
        path: path.to_path_buf(),
        reason: "no file name".to_owned(),
    })?;
    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    Ok(parent.canonicalize().map_err(err)?.join(name))
}

/// Refuse a log path that lies inside `root` after resolving symlinks and `..`.
///
/// The log directory must exist; the file itself need not.
///
/// # Errors
///
/// [`LogPathError::InsideRoot`] when the log is under the root, and
/// [`LogPathError::Unresolvable`] when either path cannot be resolved.
pub fn reject_log_inside_root(log: &Path, root: &Path) -> Result<(), LogPathError> {
    let log_abs = resolve(log)?;
    let root_abs = resolve(root)?;
    if log_abs.starts_with(&root_abs) {
        return Err(LogPathError::InsideRoot {
            log: log_abs,
            root: root_abs,
        });
    }
    Ok(())
}

#[derive(Default)]
struct Sinks {
    file: Option<BufWriter<File>>,
    memory: Option<VecDeque<String>>,
}

/// Thread-safe packet log. Share it by reference or inside an `Arc`.
pub struct PacketLog {
    clock: Arc<dyn Clock>,
    hex: HexCapture,
    max_line: usize,
    sinks: Mutex<Sinks>,
    errors: AtomicU64,
}

impl fmt::Debug for PacketLog {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PacketLog")
            .field("hex", &self.hex)
            .field("max_line", &self.max_line)
            .finish_non_exhaustive()
    }
}

impl PacketLog {
    /// A log with no sinks yet; add them with [`with_file`](Self::with_file) and
    /// [`with_memory`](Self::with_memory).
    #[must_use]
    pub fn new(clock: Arc<dyn Clock>, hex: HexCapture) -> Self {
        Self {
            clock,
            hex,
            max_line: DEFAULT_MAX_LINE,
            sinks: Mutex::new(Sinks::default()),
            errors: AtomicU64::new(0),
        }
    }

    /// Set the cap on one decision line (clamped to at least [`MIN_MAX_LINE`]).
    #[must_use]
    pub fn with_max_line(mut self, max: usize) -> Self {
        self.max_line = max.max(MIN_MAX_LINE);
        self
    }

    /// Also keep the last [`MEMORY_LINES`] lines in memory (see [`lines`](Self::lines)).
    #[must_use]
    pub fn with_memory(self) -> Self {
        self.lock().memory = Some(VecDeque::new());
        self
    }

    /// Append to `path`, creating it if needed.
    ///
    /// # Errors
    ///
    /// Any I/O error from opening the file.
    pub fn with_file(self, path: &Path) -> std::io::Result<Self> {
        let file = OpenOptions::new().create(true).append(true).open(path)?;
        self.lock().file = Some(BufWriter::new(file));
        Ok(self)
    }

    /// Like [`with_file`](Self::with_file), but refuse a path inside `root`
    /// (see [`reject_log_inside_root`]).
    ///
    /// # Errors
    ///
    /// [`LogPathError`] for a path inside the root or one that cannot be resolved, or the
    /// I/O error from opening the file, reported as [`LogPathError::Unresolvable`].
    pub fn with_file_outside(self, path: &Path, root: &Path) -> Result<Self, LogPathError> {
        reject_log_inside_root(path, root)?;
        self.with_file(path)
            .map_err(|e| LogPathError::Unresolvable {
                path: path.to_path_buf(),
                reason: e.to_string(),
            })
    }

    /// Whether hex capture is enabled.
    #[must_use]
    pub fn hex_capture(&self) -> HexCapture {
        self.hex
    }

    fn lock(&self) -> MutexGuard<'_, Sinks> {
        self.sinks.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn emit(&self, line: &str) {
        debug_assert!(!line.contains(['\n', '\r']));
        let mut sinks = self.lock();
        if let Some(file) = sinks.file.as_mut() {
            if writeln!(file, "{line}").is_err() {
                self.errors.fetch_add(1, Ordering::Relaxed);
            }
        }
        if let Some(mem) = sinks.memory.as_mut() {
            if mem.len() >= MEMORY_LINES {
                mem.pop_front();
            }
            mem.push_back(line.to_owned());
        }
    }

    fn cap(&self, mut line: String) -> String {
        const TAIL: &str = "\" truncated=1";
        if line.len() <= self.max_line {
            return line;
        }
        // Lines are pure ASCII (every field is sanitised), so a byte cut is a char cut.
        line.truncate(self.max_line - TAIL.len());
        while line.ends_with('\\') {
            line.pop();
        }
        line.push_str(TAIL);
        line
    }

    /// Write one decision line.
    pub fn log(&self, rec: &Record) {
        let mut line = String::new();
        let _ = write!(
            line,
            "ts={} proto={} peer=\"{}\" mac={} xid={} class={} arch={} decision={} reason=\"{}\"",
            format_timestamp(self.clock.unix_millis()),
            rec.protocol.as_str(),
            sanitize(&rec.peer, FIELD_MAX),
            quoted_opt(rec.mac.as_deref()),
            rec.xid
                .map_or_else(|| "-".to_owned(), |x| format!("0x{x:08x}")),
            quoted_opt(rec.class.as_deref()),
            quoted_opt(rec.arch.as_deref()),
            rec.decision.as_str(),
            sanitize(&rec.reason, FIELD_MAX),
        );
        let line = self.cap(line);
        self.emit(&line);
    }

    /// Capture a raw packet as hex plus a decoded one-line `summary`. Does nothing unless the
    /// log was built with [`HexCapture::On`]. At most [`MAX_CAPTURE_BYTES`] are written;
    /// `len` always reports the full size.
    pub fn capture(
        &self,
        protocol: Protocol,
        peer: &str,
        direction: Direction,
        raw: &[u8],
        summary: &str,
    ) {
        if self.hex == HexCapture::Off {
            return;
        }
        let shown = &raw[..raw.len().min(MAX_CAPTURE_BYTES)];
        let mut line = String::new();
        let _ = write!(
            line,
            "ts={} kind=packet proto={} peer=\"{}\" dir={} len={} captured={} summary=\"{}\"",
            format_timestamp(self.clock.unix_millis()),
            protocol.as_str(),
            sanitize(peer, FIELD_MAX),
            match direction {
                Direction::In => "in",
                Direction::Out => "out",
            },
            raw.len(),
            shown.len(),
            sanitize(summary, FIELD_MAX),
        );
        let mut line = self.cap(line);
        line.push_str(" hex=");
        for b in shown {
            let _ = write!(line, "{b:02x}");
        }
        self.emit(&line);
    }

    /// Decision line plus, when hex capture is on, the packet line.
    pub fn log_packet(&self, rec: &Record, direction: Direction, raw: &[u8], summary: &str) {
        self.log(rec);
        self.capture(rec.protocol, &rec.peer, direction, raw, summary);
    }

    /// Push buffered file output to the operating system.
    pub fn flush(&self) {
        if let Some(file) = self.lock().file.as_mut() {
            if file.flush().is_err() {
                self.errors.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    /// Lines held by the in-memory sink, oldest first (empty without [`with_memory`](Self::with_memory)).
    #[must_use]
    pub fn lines(&self) -> Vec<String> {
        self.lock()
            .memory
            .as_ref()
            .map(|m| m.iter().cloned().collect())
            .unwrap_or_default()
    }

    /// Number of failed writes or flushes so far.
    #[must_use]
    pub fn write_errors(&self) -> u64 {
        self.errors.load(Ordering::Relaxed)
    }
}

impl Drop for PacketLog {
    fn drop(&mut self) {
        self.flush();
    }
}

fn quoted_opt(v: Option<&str>) -> String {
    v.map_or_else(
        || "-".to_owned(),
        |s| format!("\"{}\"", sanitize(s, FIELD_MAX)),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn timestamp_known_values() {
        assert_eq!(format_timestamp(0), "1970-01-01T00:00:00.000Z");
        // 2024-02-29T12:34:56.789Z
        assert_eq!(
            format_timestamp(1_709_210_096_789),
            "2024-02-29T12:34:56.789Z"
        );
        // 2000-03-01 (day after a leap-day in a 400-year year)
        assert_eq!(
            format_timestamp(951_868_800_000),
            "2000-03-01T00:00:00.000Z"
        );
    }

    #[test]
    fn sanitize_escapes_and_caps() {
        assert_eq!(
            sanitize("a\r\nb\x1b\0\"\\é", 100),
            "a\\r\\nb\\x1b\\x00\\\"\\\\\\xe9"
        );
        assert_eq!(sanitize("\u{2028}", 100), "\\u{2028}");
        let s = sanitize(&"x".repeat(1000), 10);
        assert_eq!(s, format!("{}...", "x".repeat(10)));
    }

    #[test]
    fn mac_format() {
        assert_eq!(format_mac(&[0xaa, 1, 2]), "aa:01:02");
    }
}
