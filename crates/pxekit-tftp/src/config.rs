//! Per-session limits and defaults.

use std::time::Duration;

use crate::block::Rollover;
use crate::packet::{MAX_BLKSIZE, MAX_WINDOWSIZE};

/// Limits for one server session. The defaults follow the Ethernet example of RFC 7440
/// section 6: windowsize 8, blksize 1456, 6 retransmission attempts, 1 second timeout.
#[derive(Debug, Clone)]
pub struct ServerConfig {
    /// Largest `blksize` the server will grant (clamped to 8..=65464).
    pub max_blksize: u16,
    /// Largest `windowsize` the server will grant.
    pub max_windowsize: u16,
    /// Upper bound on `windowsize * blksize`; the window is reduced to fit. This bounds the
    /// memory one session can make the server allocate per read.
    pub max_window_bytes: usize,
    /// Retransmissions of one window before the transfer is abandoned (RFC 7440 section 6
    /// says implementations SHOULD set a maximum).
    pub max_retries: u32,
    /// Retransmission timeout when the client does not negotiate one.
    pub default_timeout: Duration,
    /// Smallest `timeout` option value accepted, in seconds.
    pub min_timeout_secs: u8,
    /// Largest `timeout` option value accepted, in seconds.
    pub max_timeout_secs: u8,
    /// Files larger than this are refused with error 3.
    pub max_file_size: u64,
    /// Block-number rollover policy.
    pub rollover: Rollover,
    /// Longest accepted file name in bytes.
    pub max_name_len: usize,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            max_blksize: 1456,
            max_windowsize: 8,
            max_window_bytes: 1 << 20,
            max_retries: 6,
            default_timeout: Duration::from_secs(1),
            min_timeout_secs: 1,
            max_timeout_secs: 60,
            max_file_size: 1 << 32,
            rollover: Rollover::Wrap,
            max_name_len: 255,
        }
    }
}

/// Settings for a fetching client.
#[derive(Debug, Clone)]
pub struct ClientConfig {
    /// File to request.
    pub filename: String,
    /// `blksize` to request; `None` sends no such option.
    pub blksize: Option<u16>,
    /// `windowsize` to request; `None` sends no such option.
    pub windowsize: Option<u16>,
    /// `timeout` (seconds) to request; `None` sends no such option.
    pub timeout_secs: Option<u8>,
    /// Send `tsize=0` to learn the file size.
    pub request_tsize: bool,
    /// Retransmission timeout (and the timeout used for dallying after the last block).
    pub timeout: Duration,
    /// Retransmissions before giving up.
    pub max_retries: u32,
    /// Abort (error 3) if the file would exceed this many bytes.
    pub max_file_size: u64,
    /// Block-number rollover policy.
    pub rollover: Rollover,
}

impl ClientConfig {
    /// Plain RFC 1350 request for `filename` with no options.
    #[must_use]
    pub fn new(filename: impl Into<String>) -> Self {
        Self {
            filename: filename.into(),
            blksize: None,
            windowsize: None,
            timeout_secs: None,
            request_tsize: false,
            timeout: Duration::from_secs(1),
            max_retries: 6,
            max_file_size: 1 << 32,
            rollover: Rollover::Wrap,
        }
    }
}

pub(crate) fn clamp_blksize(v: u16) -> u16 {
    v.clamp(crate::packet::MIN_BLKSIZE, MAX_BLKSIZE)
}

pub(crate) fn clamp_windowsize(v: u16) -> u16 {
    v.clamp(1, MAX_WINDOWSIZE)
}
