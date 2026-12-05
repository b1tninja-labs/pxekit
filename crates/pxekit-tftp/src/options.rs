//! Server-side option negotiation (RFC 2347) for a read request.

use std::time::Duration;

use crate::config::{ServerConfig, clamp_blksize, clamp_windowsize};
use crate::packet::{DEFAULT_BLKSIZE, MAX_TIMEOUT_SECS, MIN_BLKSIZE, Options};

/// Result of negotiation: the parameters the transfer will use and the OACK to send.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Negotiated {
    /// Data bytes per block.
    pub blksize: u16,
    /// Blocks per window (1 means lock-step RFC 1350 behaviour; RFC 7440 section 4).
    pub windowsize: u16,
    /// Retransmission timeout.
    pub timeout: Duration,
    /// Options to acknowledge. Empty means no OACK: the transfer starts with DATA 1
    /// (RFC 2347, "DATA - acknowledge of Read Request, but not the options").
    pub oack: Options,
}

/// Parse an option value that must be plain ASCII decimal digits.
pub(crate) fn parse_decimal(s: &str) -> Option<u64> {
    if s.is_empty() || s.len() > 20 || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse().ok()
}

/// Negotiate the options of a read request against `cfg` for a file of `file_size` bytes.
///
/// Policy where the RFCs leave a choice (RFC 2347: options that are unsupported "should be
/// omitted from the OACK"; for invalid values "the specification for that option will
/// indicate"):
/// - `blksize` (RFC 2348): not a number or below 8 is omitted; above the server maximum, or
///   above 65464, is answered with the smaller value ("must be less than or equal to the value
///   specified by the client").
/// - `windowsize` (RFC 7440 section 3): 0 or non-numeric is omitted; larger values are
///   reduced to the server limit, and to what fits `max_window_bytes`.
/// - `timeout` (RFC 2349): the value "must match the value specified by the client", so a
///   value outside 1..=255 or outside the server's range is omitted, never altered.
/// - `tsize` (RFC 2349): any numeric request value is answered with the real size.
/// - anything else is omitted.
#[must_use]
pub fn negotiate_read(cfg: &ServerConfig, req: &Options, file_size: u64) -> Negotiated {
    let mut blk: Option<u16> = None;
    let mut win: Option<u16> = None;
    let mut tmo: Option<u8> = None;
    for (name, value) in req.iter() {
        let Some(v) = parse_decimal(value) else {
            continue;
        };
        match name {
            "blksize" if blk.is_none() && v >= u64::from(MIN_BLKSIZE) => {
                let cap = clamp_blksize(cfg.max_blksize);
                blk = Some(u16::try_from(v.min(u64::from(cap))).unwrap_or(cap));
            }
            "windowsize" if win.is_none() && v >= 1 => {
                let cap = clamp_windowsize(cfg.max_windowsize);
                win = Some(u16::try_from(v.min(u64::from(cap))).unwrap_or(cap));
            }
            "timeout" if tmo.is_none() && (1..=u64::from(MAX_TIMEOUT_SECS)).contains(&v) => {
                if let Ok(t) = u8::try_from(v)
                    && (cfg.min_timeout_secs..=cfg.max_timeout_secs).contains(&t)
                {
                    tmo = Some(t);
                }
            }
            _ => {}
        }
    }
    let blksize = blk.unwrap_or(DEFAULT_BLKSIZE);
    let fit = (cfg.max_window_bytes / usize::from(blksize)).clamp(1, usize::from(u16::MAX));
    let win = win.map(|w| w.min(u16::try_from(fit).unwrap_or(u16::MAX)));

    let mut oack = Options::new();
    for (name, value) in req.iter() {
        // The decoder rejects a repeated option, but a caller can build the list by hand:
        // answer each option once (RFC 2347: "an option may only be specified once").
        if parse_decimal(value).is_none() || oack.get(name).is_some() {
            continue;
        }
        match name {
            "blksize" => {
                if let Some(b) = blk {
                    oack.push("blksize", b.to_string());
                }
            }
            "windowsize" => {
                if let Some(w) = win {
                    oack.push("windowsize", w.to_string());
                }
            }
            "timeout" => {
                if let Some(t) = tmo {
                    oack.push("timeout", t.to_string());
                }
            }
            "tsize" => oack.push("tsize", file_size.to_string()),
            _ => {}
        }
    }
    Negotiated {
        blksize,
        windowsize: win.unwrap_or(1),
        timeout: tmo.map_or(cfg.default_timeout, |t| Duration::from_secs(u64::from(t))),
        oack,
    }
}
