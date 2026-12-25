//! Resource limits for `pxeserve` (ROADMAP rows `srv.limits` and `boot.hostile.amplify`).
//!
//! * [`Limits`]: the caps, each with a default and a builder, parsed from a `[limits]` section
//!   by [`Limits::from_pairs`].
//! * [`Gate`]: a counting cap shared across threads; [`Gate::acquire`] hands out a [`Permit`]
//!   that releases on drop and refuses once the cap is reached.
//! * [`PeerGate`]: the same per source address.
//! * [`RateLimiter`]: a token bucket per peer IP address with an injected [`Clock`] and a
//!   bounded table; when the table is full the least recently used peer is evicted, so a
//!   flood of spoofed source addresses cannot grow memory without bound.
//!
//! The clock is the one defined in [`crate::logging`].
//!
//! # `[limits]` keys
//!
//! | key | default | meaning |
//! |---|---|---|
//! | `max_tftp_transfers` | 16 | concurrent TFTP transfers |
//! | `max_http_connections` | 32 | concurrent HTTP connections |
//! | `max_http_head_bytes` | 8192 | request line plus headers, bytes |
//! | `idle_timeout_secs` | 30 | no progress for this long ends a transfer or connection; an HTTP request head that has not finished arriving this long after its first byte is answered 408 and ends the connection, however steadily it trickles in |
//! | `total_transfer_secs` | 300 | wall-clock ceiling for one transfer |
//! | `max_leases` | 1024 | DHCP leases held at once |
//! | `rate_burst` | 20 | per-peer token bucket size |
//! | `rate_per_sec` | 10 | per-peer refill, tokens per second (0 = never refills) |
//! | `rate_table_entries` | 1024 | peers tracked by the rate limiter |
//! | `unaddressed_burst` | 16 | full DHCP only: requests from clients that have no address yet, all of them together: token bucket size |
//! | `unaddressed_per_sec` | 1 | refill of that bucket, tokens per second (0 = never refills) |
//! | `max_tftp_transfers_per_ip` | 4 | concurrent TFTP transfers for one source address |
//! | `max_http_connections_per_ip` | 4 | concurrent HTTP connections for one source address |
//! | `http_connection_secs` | 600 | wall-clock ceiling for one HTTP connection, however busy |
//! | `tftp_first_ack_secs` | 5 | a TFTP transfer the peer has not acknowledged is dropped within this long, whatever `timeout` it asked for; its first packet is sent at most twice |
//! | `max_log_mib` | 32 | size of the log file in MiB before it is rotated to `<log>.1` (one previous file is kept) |
//!
//! Every numeric value must be at least 1 (except `rate_per_sec` and `unaddressed_per_sec`) and at most
//! [`Limits::MAX_VALUE`]; a limit of zero would silently disable the service.

use std::collections::HashMap;
use std::fmt;
use std::net::IpAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use crate::logging::DEFAULT_MAX_FILE_BYTES;
pub use crate::logging::{Clock, ManualClock, SystemClock};

/// The configured caps.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Limits {
    /// Concurrent TFTP transfers.
    pub max_tftp_transfers: usize,
    /// Concurrent HTTP connections.
    pub max_http_connections: usize,
    /// Largest HTTP request head (request line plus headers), in bytes.
    pub max_http_head_bytes: usize,
    /// A transfer or connection with no progress for this long is ended.
    pub idle_timeout: Duration,
    /// Wall-clock ceiling for one transfer.
    pub total_transfer_time: Duration,
    /// DHCP leases held at once.
    pub max_leases: usize,
    /// Per-peer token bucket size.
    pub rate_burst: u32,
    /// Per-peer refill in tokens per second; 0 never refills.
    pub rate_per_sec: u32,
    /// Peers tracked by the rate limiter.
    pub rate_table_entries: usize,
    /// Token bucket size for DHCP requests from clients that have no address yet, shared by all
    /// of them: their per-peer bucket is keyed by a hardware address the sender chooses. It is
    /// applied twice, to DISCOVERs and to the other requests from 0.0.0.0, so that a flood of
    /// the first does not stop a client that was offered an address from taking it.
    pub unaddressed_burst: u32,
    /// Refill of that bucket in tokens per second; 0 never refills.
    pub unaddressed_per_sec: u32,
    /// Concurrent TFTP transfers for one source address.
    pub max_tftp_transfers_per_ip: usize,
    /// Concurrent HTTP connections for one source address.
    pub max_http_connections_per_ip: usize,
    /// Wall-clock ceiling for one HTTP connection, across all its requests.
    pub http_connection_time: Duration,
    /// A TFTP transfer whose peer has acknowledged nothing is dropped within this long.
    pub tftp_first_ack_time: Duration,
    /// Size of the log file before it is rotated; apply it with
    /// [`PacketLog::with_max_file_bytes`](crate::logging::PacketLog::with_max_file_bytes).
    pub max_log_bytes: u64,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_tftp_transfers: 16,
            max_http_connections: 32,
            max_http_head_bytes: 8192,
            idle_timeout: Duration::from_secs(30),
            total_transfer_time: Duration::from_secs(300),
            max_leases: 1024,
            rate_burst: 20,
            rate_per_sec: 10,
            rate_table_entries: 1024,
            // With the 60 second offer hold, burst + 60 * rate is the most unclaimed offers a
            // DISCOVER flood can hold: 76, below the 80 addresses of the smallest derived pool.
            unaddressed_burst: 16,
            unaddressed_per_sec: 1,
            max_tftp_transfers_per_ip: 4,
            max_http_connections_per_ip: 4,
            http_connection_time: Duration::from_secs(600),
            tftp_first_ack_time: Duration::from_secs(5),
            max_log_bytes: DEFAULT_MAX_FILE_BYTES,
        }
    }
}

macro_rules! builder {
    ($(#[$m:meta])* $name:ident, $field:ident, $ty:ty) => {
        $(#[$m])*
        #[must_use]
        pub fn $name(mut self, v: $ty) -> Self {
            self.$field = v;
            self
        }
    };
}

impl Limits {
    /// Upper bound accepted for every numeric key when parsing.
    pub const MAX_VALUE: u64 = 1_000_000;

    builder!(
        /// Set [`Limits::max_tftp_transfers`].
        with_max_tftp_transfers,
        max_tftp_transfers,
        usize
    );
    builder!(
        /// Set [`Limits::max_http_connections`].
        with_max_http_connections,
        max_http_connections,
        usize
    );
    builder!(
        /// Set [`Limits::max_http_head_bytes`].
        with_max_http_head_bytes,
        max_http_head_bytes,
        usize
    );
    builder!(
        /// Set [`Limits::idle_timeout`].
        with_idle_timeout,
        idle_timeout,
        Duration
    );
    builder!(
        /// Set [`Limits::total_transfer_time`].
        with_total_transfer_time,
        total_transfer_time,
        Duration
    );
    builder!(
        /// Set [`Limits::max_leases`].
        with_max_leases,
        max_leases,
        usize
    );
    builder!(
        /// Set [`Limits::rate_burst`].
        with_rate_burst,
        rate_burst,
        u32
    );
    builder!(
        /// Set [`Limits::rate_per_sec`].
        with_rate_per_sec,
        rate_per_sec,
        u32
    );
    builder!(
        /// Set [`Limits::rate_table_entries`].
        with_rate_table_entries,
        rate_table_entries,
        usize
    );
    builder!(
        /// Set [`Limits::unaddressed_burst`].
        with_unaddressed_burst,
        unaddressed_burst,
        u32
    );
    builder!(
        /// Set [`Limits::unaddressed_per_sec`].
        with_unaddressed_per_sec,
        unaddressed_per_sec,
        u32
    );
    builder!(
        /// Set [`Limits::max_tftp_transfers_per_ip`].
        with_max_tftp_transfers_per_ip,
        max_tftp_transfers_per_ip,
        usize
    );
    builder!(
        /// Set [`Limits::max_http_connections_per_ip`].
        with_max_http_connections_per_ip,
        max_http_connections_per_ip,
        usize
    );
    builder!(
        /// Set [`Limits::http_connection_time`].
        with_http_connection_time,
        http_connection_time,
        Duration
    );
    builder!(
        /// Set [`Limits::tftp_first_ack_time`].
        with_tftp_first_ack_time,
        tftp_first_ack_time,
        Duration
    );
    builder!(
        /// Set [`Limits::max_log_bytes`].
        with_max_log_bytes,
        max_log_bytes,
        u64
    );

    /// Build from `[limits]` key/value pairs; unspecified keys keep their defaults.
    ///
    /// # Errors
    ///
    /// [`LimitsError`] naming the offending key for an unknown key, a repeated key, or a value
    /// that is not a whole number in range.
    pub fn from_pairs(pairs: &[(String, String)]) -> Result<Self, LimitsError> {
        let mut out = Self::default();
        let mut seen: Vec<&str> = Vec::new();
        for (key, value) in pairs {
            let key = key.trim();
            if seen.contains(&key) {
                return Err(LimitsError::Duplicate(key.to_owned()));
            }
            seen.push(key);
            let min = u64::from(!matches!(key, "rate_per_sec" | "unaddressed_per_sec"));
            let n = parse_number(key, value, min)?;
            // Bounded by MAX_VALUE, so every conversion below fits.
            let size = usize::try_from(n).unwrap_or(usize::MAX);
            let small = u32::try_from(n).unwrap_or(u32::MAX);
            match key {
                "max_tftp_transfers" => out.max_tftp_transfers = size,
                "max_http_connections" => out.max_http_connections = size,
                "max_http_head_bytes" => out.max_http_head_bytes = size,
                "idle_timeout_secs" => out.idle_timeout = Duration::from_secs(n),
                "total_transfer_secs" => out.total_transfer_time = Duration::from_secs(n),
                "max_leases" => out.max_leases = size,
                "rate_burst" => out.rate_burst = small,
                "rate_per_sec" => out.rate_per_sec = small,
                "rate_table_entries" => out.rate_table_entries = size,
                "unaddressed_burst" => out.unaddressed_burst = small,
                "unaddressed_per_sec" => out.unaddressed_per_sec = small,
                "max_tftp_transfers_per_ip" => out.max_tftp_transfers_per_ip = size,
                "max_http_connections_per_ip" => out.max_http_connections_per_ip = size,
                "http_connection_secs" => out.http_connection_time = Duration::from_secs(n),
                "tftp_first_ack_secs" => out.tftp_first_ack_time = Duration::from_secs(n),
                "max_log_mib" => out.max_log_bytes = n << 20,
                _ => return Err(LimitsError::UnknownKey(key.to_owned())),
            }
        }
        Ok(out)
    }
}

const KNOWN_KEYS: [&str; 16] = [
    "max_tftp_transfers",
    "max_http_connections",
    "max_http_head_bytes",
    "idle_timeout_secs",
    "total_transfer_secs",
    "max_leases",
    "rate_burst",
    "rate_per_sec",
    "rate_table_entries",
    "unaddressed_burst",
    "unaddressed_per_sec",
    "max_tftp_transfers_per_ip",
    "max_http_connections_per_ip",
    "http_connection_secs",
    "tftp_first_ack_secs",
    "max_log_mib",
];

fn parse_number(key: &str, value: &str, min: u64) -> Result<u64, LimitsError> {
    if !KNOWN_KEYS.contains(&key) {
        return Err(LimitsError::UnknownKey(key.to_owned()));
    }
    let bad = |reason: &str| LimitsError::BadValue {
        key: key.to_owned(),
        value: value.to_owned(),
        reason: reason.to_owned(),
    };
    let text = value.trim();
    if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit()) {
        return Err(bad("expected a whole number"));
    }
    let n: u64 = text.parse().map_err(|_| bad("number too large"))?;
    if n < min {
        return Err(bad("must be at least 1"));
    }
    if n > Limits::MAX_VALUE {
        return Err(bad("above the maximum of 1000000"));
    }
    Ok(n)
}

/// A `[limits]` section that could not be applied. Every variant names the key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LimitsError {
    /// The key is not a limit.
    UnknownKey(String),
    /// The key appears twice.
    Duplicate(String),
    /// The value is not acceptable for the key.
    BadValue {
        /// The key.
        key: String,
        /// The value as given.
        value: String,
        /// What is wrong with it.
        reason: String,
    },
}

impl fmt::Display for LimitsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnknownKey(k) => write!(f, "limits: unknown key `{k}`"),
            Self::Duplicate(k) => write!(f, "limits: key `{k}` given more than once"),
            Self::BadValue { key, value, reason } => {
                write!(f, "limits: `{key}` = `{value}`: {reason}")
            }
        }
    }
}

impl std::error::Error for LimitsError {}

/// A counting cap, cheap to clone and usable from any number of threads.
#[derive(Debug, Clone)]
pub struct Gate {
    inner: Arc<GateInner>,
}

#[derive(Debug)]
struct GateInner {
    cap: usize,
    in_use: AtomicUsize,
}

impl Gate {
    /// A gate admitting at most `cap` concurrent holders.
    #[must_use]
    pub fn new(cap: usize) -> Self {
        Self {
            inner: Arc::new(GateInner {
                cap,
                in_use: AtomicUsize::new(0),
            }),
        }
    }

    /// Take a slot, or `None` when the cap is reached. The slot returns on drop.
    #[must_use]
    pub fn acquire(&self) -> Option<Permit> {
        let mut cur = self.inner.in_use.load(Ordering::Acquire);
        loop {
            if cur >= self.inner.cap {
                return None;
            }
            match self.inner.in_use.compare_exchange_weak(
                cur,
                cur + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    return Some(Permit {
                        inner: Arc::clone(&self.inner),
                    });
                }
                Err(actual) => cur = actual,
            }
        }
    }

    /// Slots currently held.
    #[must_use]
    pub fn in_use(&self) -> usize {
        self.inner.in_use.load(Ordering::Acquire)
    }

    /// The cap.
    #[must_use]
    pub fn cap(&self) -> usize {
        self.inner.cap
    }
}

/// A held slot of a [`Gate`]; dropping it releases the slot.
#[derive(Debug)]
pub struct Permit {
    inner: Arc<GateInner>,
}

impl Drop for Permit {
    fn drop(&mut self) {
        self.inner.in_use.fetch_sub(1, Ordering::AcqRel);
    }
}

/// A counting cap per source address. An IPv4-mapped IPv6 address counts as its IPv4 address.
/// The table holds only addresses with a live permit, so it is no larger than the number of
/// holders.
#[derive(Debug, Clone)]
pub struct PeerGate {
    cap: usize,
    held: Arc<Mutex<HashMap<IpAddr, usize>>>,
}

impl PeerGate {
    /// A gate admitting at most `cap` concurrent holders per address.
    #[must_use]
    pub fn new(cap: usize) -> Self {
        Self {
            cap,
            held: Arc::default(),
        }
    }

    /// Take a slot for `peer`, or `None` when that address is at the cap. The slot returns on
    /// drop.
    #[must_use]
    pub fn acquire(&self, peer: IpAddr) -> Option<PeerPermit> {
        let peer = peer.to_canonical();
        let mut held = self.held.lock().unwrap_or_else(PoisonError::into_inner);
        let count = held.get(&peer).copied().unwrap_or(0);
        if count >= self.cap {
            return None;
        }
        held.insert(peer, count + 1);
        Some(PeerPermit {
            held: Arc::clone(&self.held),
            peer,
        })
    }
}

/// A held slot of a [`PeerGate`]; dropping it releases the slot.
#[derive(Debug)]
pub struct PeerPermit {
    held: Arc<Mutex<HashMap<IpAddr, usize>>>,
    peer: IpAddr,
}

impl Drop for PeerPermit {
    fn drop(&mut self) {
        let mut held = self.held.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(count) = held.get_mut(&self.peer) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                held.remove(&self.peer);
            }
        }
    }
}

const MILLI: u64 = 1000;

#[derive(Debug, Clone, Copy)]
struct Bucket {
    /// Tokens times 1000.
    tokens: u64,
    last_ms: u64,
    /// Last-touched stamp for least-recently-used eviction.
    seq: u64,
}

#[derive(Debug, Default)]
struct Table {
    map: HashMap<IpAddr, Bucket>,
    next_seq: u64,
}

/// Token-bucket rate limiter keyed by peer address, with a bounded table.
pub struct RateLimiter {
    clock: Arc<dyn Clock>,
    burst: u32,
    per_sec: u32,
    max_peers: usize,
    table: Mutex<Table>,
}

impl fmt::Debug for RateLimiter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RateLimiter")
            .field("burst", &self.burst)
            .field("per_sec", &self.per_sec)
            .field("max_peers", &self.max_peers)
            .finish_non_exhaustive()
    }
}

impl RateLimiter {
    /// A limiter allowing `burst` packets at once per peer and `per_sec` more each second,
    /// tracking at most `max_peers` peers (at least 1).
    #[must_use]
    pub fn new(clock: Arc<dyn Clock>, burst: u32, per_sec: u32, max_peers: usize) -> Self {
        Self {
            clock,
            burst,
            per_sec,
            max_peers: max_peers.max(1),
            table: Mutex::new(Table::default()),
        }
    }

    /// A limiter configured from `limits`.
    #[must_use]
    pub fn from_limits(clock: Arc<dyn Clock>, limits: &Limits) -> Self {
        Self::new(
            clock,
            limits.rate_burst,
            limits.rate_per_sec,
            limits.rate_table_entries,
        )
    }

    /// Spend one token for `peer`; `false` means the packet should be dropped.
    pub fn allow(&self, peer: IpAddr) -> bool {
        let cap = u64::from(self.burst) * MILLI;
        let mut table = self.table.lock().unwrap_or_else(PoisonError::into_inner);
        // Read under the lock, so that no caller carries an older time past a newer one.
        let now = self.clock.monotonic_millis();
        table.next_seq += 1;
        let seq = table.next_seq;
        if !table.map.contains_key(&peer) && table.map.len() >= self.max_peers {
            let oldest = table
                .map
                .iter()
                .min_by_key(|(_, b)| b.seq)
                .map(|(ip, _)| *ip);
            if let Some(ip) = oldest {
                table.map.remove(&ip);
            }
        }
        let bucket = table.map.entry(peer).or_insert(Bucket {
            tokens: cap,
            last_ms: now,
            seq,
        });
        let elapsed = now.saturating_sub(bucket.last_ms);
        // elapsed ms * tokens/s = thousandths of a token.
        let refill = elapsed.saturating_mul(u64::from(self.per_sec));
        bucket.tokens = bucket.tokens.saturating_add(refill).min(cap);
        // Also when the reading went back (a clock with only the wall time): refill goes on from
        // here instead of waiting for the old time to come round.
        bucket.last_ms = now;
        bucket.seq = seq;
        if bucket.tokens >= MILLI {
            bucket.tokens -= MILLI;
            true
        } else {
            false
        }
    }

    /// Peers currently tracked; never exceeds the configured bound.
    #[must_use]
    pub fn tracked_peers(&self) -> usize {
        self.table
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .map
            .len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_are_nonzero() {
        let l = Limits::default();
        assert!(l.max_tftp_transfers > 0 && l.max_leases > 0 && l.rate_table_entries > 0);
    }
}
