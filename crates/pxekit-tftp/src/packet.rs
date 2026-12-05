//! TFTP packet codec.
//!
//! Formats: RFC 1350 section 5 and Appendix I (RRQ, WRQ, DATA, ACK, ERROR), RFC 2347
//! (OACK, options appended to RRQ/WRQ, "an option may only be specified once", request
//! packets are at most 512 octets).

use std::fmt;

/// RFC 1350 section 5: opcode 1.
pub const OP_RRQ: u16 = 1;
/// RFC 1350 section 5: opcode 2.
pub const OP_WRQ: u16 = 2;
/// RFC 1350 section 5: opcode 3.
pub const OP_DATA: u16 = 3;
/// RFC 1350 section 5: opcode 4.
pub const OP_ACK: u16 = 4;
/// RFC 1350 section 5: opcode 5.
pub const OP_ERROR: u16 = 5;
/// RFC 2347 (Packet Formats): "The opcode field contains a 6, for Option Acknowledgment."
pub const OP_OACK: u16 = 6;

/// RFC 2347 (Packet Formats): "The maximum size of a request packet is 512 octets."
pub const MAX_REQUEST_LEN: usize = 512;
/// RFC 1350 section 5: the data field of a plain DATA packet is "from zero to 512 bytes".
pub const DEFAULT_BLKSIZE: u16 = 512;
/// RFC 2348 (Blocksize Option Specification): valid values are "8" to "65464" inclusive.
pub const MIN_BLKSIZE: u16 = 8;
/// RFC 2348 (Blocksize Option Specification): valid values are "8" to "65464" inclusive.
pub const MAX_BLKSIZE: u16 = 65464;
/// RFC 7440 section 3: "The valid values range MUST be between 1 and 65535 blocks".
pub const MAX_WINDOWSIZE: u16 = 65535;
/// RFC 2349 (Timeout Interval Option): valid values are "1" to "255" seconds inclusive.
pub const MAX_TIMEOUT_SECS: u8 = 255;

/// Transfer mode (RFC 1350 section 5, discussion of Figure 5-1). Matching is case
/// insensitive (for example `NETASCII`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Mode {
    /// 8-bit ASCII with CR LF line ends.
    Netascii,
    /// Raw 8-bit bytes.
    Octet,
    /// Obsolete mail mode.
    Mail,
}

impl Mode {
    fn parse(bytes: &[u8]) -> Option<Self> {
        if bytes.eq_ignore_ascii_case(b"octet") {
            Some(Self::Octet)
        } else if bytes.eq_ignore_ascii_case(b"netascii") {
            Some(Self::Netascii)
        } else if bytes.eq_ignore_ascii_case(b"mail") {
            Some(Self::Mail)
        } else {
            None
        }
    }

    /// The canonical lower-case wire string.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Netascii => "netascii",
            Self::Octet => "octet",
            Self::Mail => "mail",
        }
    }
}

/// Error codes: RFC 1350 Appendix I (0..=7) plus RFC 2347 (8, option negotiation).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ErrorCode {
    /// 0: Not defined, see error message.
    NotDefined,
    /// 1: File not found.
    FileNotFound,
    /// 2: Access violation.
    AccessViolation,
    /// 3: Disk full or allocation exceeded.
    DiskFull,
    /// 4: Illegal TFTP operation.
    IllegalOperation,
    /// 5: Unknown transfer ID.
    UnknownTid,
    /// 6: File already exists.
    FileExists,
    /// 7: No such user.
    NoSuchUser,
    /// 8: Terminate transfer due to option negotiation (RFC 2347).
    OptionNegotiation,
    /// Any other value seen on the wire.
    Other(u16),
}

impl ErrorCode {
    /// Wire value.
    #[must_use]
    pub fn to_u16(self) -> u16 {
        match self {
            Self::NotDefined => 0,
            Self::FileNotFound => 1,
            Self::AccessViolation => 2,
            Self::DiskFull => 3,
            Self::IllegalOperation => 4,
            Self::UnknownTid => 5,
            Self::FileExists => 6,
            Self::NoSuchUser => 7,
            Self::OptionNegotiation => 8,
            Self::Other(v) => v,
        }
    }

    /// Parse a wire value.
    #[must_use]
    pub fn from_u16(v: u16) -> Self {
        match v {
            0 => Self::NotDefined,
            1 => Self::FileNotFound,
            2 => Self::AccessViolation,
            3 => Self::DiskFull,
            4 => Self::IllegalOperation,
            5 => Self::UnknownTid,
            6 => Self::FileExists,
            7 => Self::NoSuchUser,
            8 => Self::OptionNegotiation,
            v => Self::Other(v),
        }
    }
}

/// Ordered option list. Names are stored lower-case because RFC 2347 makes option names
/// and values case insensitive ("in case-insensitive ASCII").
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Options(Vec<(String, String)>);

impl Options {
    /// Empty list.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Append a pair (name lower-cased). Does not check for duplicates; the decoder does.
    pub fn push(&mut self, name: &str, value: impl Into<String>) {
        self.0.push((name.to_ascii_lowercase(), value.into()));
    }

    /// Value of the option `name` (case insensitive).
    #[must_use]
    pub fn get(&self, name: &str) -> Option<&str> {
        self.0
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    /// Pairs in wire order.
    pub fn iter(&self) -> impl Iterator<Item = (&str, &str)> {
        self.0.iter().map(|(n, v)| (n.as_str(), v.as_str()))
    }

    /// Number of options.
    #[must_use]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// True when there are no options.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

/// The body of an RRQ or WRQ.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    /// File name as sent (not yet sandboxed).
    pub filename: String,
    /// Transfer mode.
    pub mode: Mode,
    /// Options appended per RFC 2347.
    pub options: Options,
}

/// A decoded TFTP packet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Packet {
    /// Read request.
    Rrq(Request),
    /// Write request.
    Wrq(Request),
    /// Data block.
    Data {
        /// Block number as on the wire.
        block: u16,
        /// Payload.
        data: Vec<u8>,
    },
    /// Acknowledgment.
    Ack {
        /// Block number as on the wire.
        block: u16,
    },
    /// Error.
    Error {
        /// Error code.
        code: ErrorCode,
        /// Human readable message.
        message: String,
    },
    /// Option acknowledgment (RFC 2347).
    Oack(Options),
}

/// Why a datagram could not be decoded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DecodeError {
    /// Fewer than 2 bytes, or a fixed-size field is cut short.
    Truncated,
    /// Opcode not in 1..=6.
    UnknownOpcode(u16),
    /// Mode string is not netascii, octet or mail.
    UnknownMode,
    /// A string field has no terminating NUL.
    MissingTerminator,
    /// A string field is not valid UTF-8.
    InvalidUtf8,
    /// An option name was empty.
    EmptyOptionName,
    /// RFC 2347: "an option may only be specified once".
    DuplicateOption(String),
    /// Request longer than 512 octets (RFC 2347).
    RequestTooLong,
    /// ACK with a length other than 4.
    BadAckLength,
}

impl fmt::Display for DecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Truncated => f.write_str("packet truncated"),
            Self::UnknownOpcode(o) => write!(f, "unknown opcode {o}"),
            Self::UnknownMode => f.write_str("unknown transfer mode"),
            Self::MissingTerminator => f.write_str("string not NUL terminated"),
            Self::InvalidUtf8 => f.write_str("string is not valid UTF-8"),
            Self::EmptyOptionName => f.write_str("empty option name"),
            Self::DuplicateOption(n) => write!(f, "option {n} specified twice"),
            Self::RequestTooLong => f.write_str("request longer than 512 octets"),
            Self::BadAckLength => f.write_str("ACK is not 4 octets"),
        }
    }
}

impl std::error::Error for DecodeError {}

impl DecodeError {
    /// The ERROR packet a server should answer a malformed datagram with
    /// (RFC 1350 Appendix I code 4, "Illegal TFTP operation").
    #[must_use]
    pub fn to_error_packet(&self) -> Packet {
        Packet::error(ErrorCode::IllegalOperation, self.to_string())
    }
}

/// Why a packet could not be encoded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EncodeError {
    /// A string field contains a NUL byte and would be mis-framed.
    EmbeddedNul,
    /// The encoded request would exceed 512 octets (RFC 2347).
    RequestTooLong,
}

impl fmt::Display for EncodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmbeddedNul => f.write_str("string contains NUL"),
            Self::RequestTooLong => f.write_str("request longer than 512 octets"),
        }
    }
}

impl std::error::Error for EncodeError {}

/// Cursor over a datagram.
struct Reader<'a> {
    buf: &'a [u8],
}

impl<'a> Reader<'a> {
    fn cstr(&mut self) -> Result<&'a [u8], DecodeError> {
        let end = self
            .buf
            .iter()
            .position(|&b| b == 0)
            .ok_or(DecodeError::MissingTerminator)?;
        let (s, rest) = self.buf.split_at(end);
        self.buf = &rest[1..];
        Ok(s)
    }

    fn string(&mut self) -> Result<String, DecodeError> {
        std::str::from_utf8(self.cstr()?)
            .map(str::to_owned)
            .map_err(|_| DecodeError::InvalidUtf8)
    }
}

fn decode_options(r: &mut Reader<'_>) -> Result<Options, DecodeError> {
    let mut opts = Options::new();
    while !r.buf.is_empty() {
        let name = r.string()?;
        if name.is_empty() {
            return Err(DecodeError::EmptyOptionName);
        }
        let value = r.string()?;
        if opts.get(&name).is_some() {
            return Err(DecodeError::DuplicateOption(name.to_ascii_lowercase()));
        }
        opts.push(&name, value);
    }
    Ok(opts)
}

fn put_str(out: &mut Vec<u8>, s: &str) -> Result<(), EncodeError> {
    if s.as_bytes().contains(&0) {
        return Err(EncodeError::EmbeddedNul);
    }
    out.extend_from_slice(s.as_bytes());
    out.push(0);
    Ok(())
}

impl Packet {
    /// Convenience constructor for an ERROR packet.
    #[must_use]
    pub fn error(code: ErrorCode, message: impl Into<String>) -> Self {
        Self::Error {
            code,
            message: message.into(),
        }
    }

    /// Decode one datagram.
    ///
    /// Leniencies, deliberate: an ERROR message without its NUL is accepted (some stacks omit
    /// it) and a non-UTF-8 ERROR message is converted lossily, because an ERROR is a courtesy
    /// (RFC 1350 section 7) and refusing to read it would hide the real failure.
    ///
    /// # Errors
    /// See [`DecodeError`].
    pub fn decode(buf: &[u8]) -> Result<Self, DecodeError> {
        let [hi, lo, rest @ ..] = buf else {
            return Err(DecodeError::Truncated);
        };
        let opcode = u16::from_be_bytes([*hi, *lo]);
        match opcode {
            OP_RRQ | OP_WRQ => {
                if buf.len() > MAX_REQUEST_LEN {
                    return Err(DecodeError::RequestTooLong);
                }
                let mut r = Reader { buf: rest };
                let filename = r.string()?;
                let mode = Mode::parse(r.cstr()?).ok_or(DecodeError::UnknownMode)?;
                let options = decode_options(&mut r)?;
                let req = Request {
                    filename,
                    mode,
                    options,
                };
                Ok(if opcode == OP_RRQ {
                    Self::Rrq(req)
                } else {
                    Self::Wrq(req)
                })
            }
            OP_DATA => {
                let [b0, b1, data @ ..] = rest else {
                    return Err(DecodeError::Truncated);
                };
                Ok(Self::Data {
                    block: u16::from_be_bytes([*b0, *b1]),
                    data: data.to_vec(),
                })
            }
            OP_ACK => match rest {
                [b0, b1] => Ok(Self::Ack {
                    block: u16::from_be_bytes([*b0, *b1]),
                }),
                [_] | [] => Err(DecodeError::Truncated),
                _ => Err(DecodeError::BadAckLength),
            },
            OP_ERROR => {
                let [c0, c1, msg @ ..] = rest else {
                    return Err(DecodeError::Truncated);
                };
                let end = msg.iter().position(|&b| b == 0).unwrap_or(msg.len());
                Ok(Self::Error {
                    code: ErrorCode::from_u16(u16::from_be_bytes([*c0, *c1])),
                    message: String::from_utf8_lossy(&msg[..end]).into_owned(),
                })
            }
            OP_OACK => {
                let mut r = Reader { buf: rest };
                Ok(Self::Oack(decode_options(&mut r)?))
            }
            other => Err(DecodeError::UnknownOpcode(other)),
        }
    }

    /// Encode to a datagram payload.
    ///
    /// # Errors
    /// See [`EncodeError`].
    pub fn encode(&self) -> Result<Vec<u8>, EncodeError> {
        let mut out = Vec::new();
        match self {
            Self::Rrq(req) | Self::Wrq(req) => {
                let op = if matches!(self, Self::Rrq(_)) {
                    OP_RRQ
                } else {
                    OP_WRQ
                };
                out.extend_from_slice(&op.to_be_bytes());
                put_str(&mut out, &req.filename)?;
                put_str(&mut out, req.mode.as_str())?;
                for (n, v) in req.options.iter() {
                    put_str(&mut out, n)?;
                    put_str(&mut out, v)?;
                }
                if out.len() > MAX_REQUEST_LEN {
                    return Err(EncodeError::RequestTooLong);
                }
            }
            Self::Data { block, data } => {
                out.extend_from_slice(&OP_DATA.to_be_bytes());
                out.extend_from_slice(&block.to_be_bytes());
                out.extend_from_slice(data);
            }
            Self::Ack { block } => {
                out.extend_from_slice(&OP_ACK.to_be_bytes());
                out.extend_from_slice(&block.to_be_bytes());
            }
            Self::Error { code, message } => {
                out.extend_from_slice(&OP_ERROR.to_be_bytes());
                out.extend_from_slice(&code.to_u16().to_be_bytes());
                put_str(&mut out, message)?;
            }
            Self::Oack(opts) => {
                out.extend_from_slice(&OP_OACK.to_be_bytes());
                for (n, v) in opts.iter() {
                    put_str(&mut out, n)?;
                    put_str(&mut out, v)?;
                }
            }
        }
        Ok(out)
    }
}
