//! Error types shared by the codecs and the servers.

use std::fmt;

/// A received packet could not be decoded. Decoding never panics: every
/// hostile input ends up as one of these.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DecodeError {
    /// The buffer ended before the named structure was complete.
    Truncated(&'static str),
    /// The BOOTP `op` field was neither 1 nor 2.
    BadOp(u8),
    /// `hlen` exceeds the 16 octets of `chaddr`.
    BadHlen(u8),
    /// An option declared more data than the buffer holds.
    OptionTruncated(u32),
    /// Option 52 held a value other than 1, 2 or 3.
    BadOverload(u8),
    /// A fixed-size value had the wrong length.
    BadLength {
        /// Name of the value.
        what: &'static str,
        /// Length found.
        len: usize,
    },
    /// A value was well-sized but not valid.
    InvalidValue(&'static str),
    /// A message type this crate does not decode (`DHCPv6` relay messages).
    Unsupported(u8),
}

impl fmt::Display for DecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Truncated(w) => write!(f, "truncated {w}"),
            Self::BadOp(v) => write!(f, "bad op {v}"),
            Self::BadHlen(v) => write!(f, "bad hlen {v}"),
            Self::OptionTruncated(c) => write!(f, "option {c} runs past the buffer"),
            Self::BadOverload(v) => write!(f, "bad option overload value {v}"),
            Self::BadLength { what, len } => write!(f, "{what} has bad length {len}"),
            Self::InvalidValue(w) => write!(f, "invalid {w}"),
            Self::Unsupported(t) => write!(f, "unsupported message type {t}"),
        }
    }
}

impl std::error::Error for DecodeError {}

/// A message could not be encoded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EncodeError {
    /// The options do not fit in the allowed message size.
    TooLarge,
    /// A field exceeds its fixed size (for example `file` over 127 octets).
    FieldTooLong(&'static str),
    /// A value cannot be represented (for example a sub-option over 255
    /// octets, or a `DHCPv6` option over 65535).
    ValueTooLong(&'static str),
}

impl fmt::Display for EncodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooLarge => write!(f, "options do not fit in the message"),
            Self::FieldTooLong(w) => write!(f, "{w} is too long"),
            Self::ValueTooLong(w) => write!(f, "{w} value is too long"),
        }
    }
}

impl std::error::Error for EncodeError {}

/// A server configuration was rejected.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigError(pub &'static str);

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "invalid configuration: {}", self.0)
    }
}

impl std::error::Error for ConfigError {}
