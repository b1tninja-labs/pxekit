use std::fmt;

/// What was wrong. Shared by the parser and the writer.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ErrorKind {
    /// Input larger than [`crate::limits::MAX_INPUT_BYTES`].
    InputTooLarge,
    /// Input is not UTF-8.
    NotUtf8,
    /// A line longer than [`crate::limits::MAX_LINE_LEN`].
    LineTooLong,
    /// The first line is not `pxekit-fixture v1`.
    BadMagic,
    /// A header or packet key that the format does not define.
    UnknownKey(String),
    /// A key given twice.
    DuplicateKey(&'static str),
    /// A required key is absent.
    MissingKey(&'static str),
    /// A key line without a value, or a value that is empty, too long or has control characters.
    BadValue(&'static str),
    /// A line that is neither a key line, a hex line, a comment nor blank where one is needed.
    Malformed,
    /// A key that may not appear after packet data began.
    KeyAfterData,
    /// Hex data before the packet header is complete.
    DataBeforeHeader,
    /// A hex line with a wrong offset.
    BadOffset {
        /// The offset the format requires here.
        expected: usize,
    },
    /// A hex line with a bad byte or too many bytes.
    BadHex,
    /// More than [`crate::limits::MAX_PACKET_LEN`] bytes in a packet.
    PacketTooLong,
    /// More than [`crate::limits::MAX_PACKETS`] packets.
    TooManyPackets,
    /// The `len:` line disagrees with the bytes present.
    LengthMismatch {
        /// Declared length.
        declared: usize,
        /// Bytes found.
        actual: usize,
    },
    /// A packet with no data.
    EmptyPacket,
    /// A fixture with no packets.
    NoPackets,
    /// Packet times go backwards.
    TimeBackwards,
    /// A real fixture lacks a field that makes it a record of a capture.
    RealFixtureIncomplete(&'static str),
    /// A synthetic fixture claims a capture or host field it cannot have.
    SyntheticFixtureLabelled(&'static str),
    /// An emulated fixture lacks a field that makes it a record of a capture.
    EmulatedFixtureIncomplete(&'static str),
    /// An emulated fixture claims a Hyper-V label it cannot have.
    EmulatedFixtureLabelled(&'static str),
}

impl fmt::Display for ErrorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InputTooLarge => write!(f, "input exceeds the size limit"),
            Self::NotUtf8 => write!(f, "input is not UTF-8"),
            Self::LineTooLong => write!(f, "line exceeds the length limit"),
            Self::BadMagic => write!(f, "first line must be `pxekit-fixture v1`"),
            Self::UnknownKey(k) => write!(f, "unknown key `{k}`"),
            Self::DuplicateKey(k) => write!(f, "key `{k}` given twice"),
            Self::MissingKey(k) => write!(f, "required key `{k}` is missing"),
            Self::BadValue(k) => write!(f, "bad value for `{k}`"),
            Self::Malformed => write!(f, "malformed line"),
            Self::KeyAfterData => write!(f, "key after packet data"),
            Self::DataBeforeHeader => write!(f, "packet data before the packet header is complete"),
            Self::BadOffset { expected } => write!(f, "bad hex offset, expected {expected:04x}"),
            Self::BadHex => write!(f, "bad hex line"),
            Self::PacketTooLong => write!(f, "packet exceeds the length limit"),
            Self::TooManyPackets => write!(f, "too many packets"),
            Self::LengthMismatch { declared, actual } => {
                write!(f, "len says {declared} but {actual} bytes are present")
            }
            Self::EmptyPacket => write!(f, "packet has no data"),
            Self::NoPackets => write!(f, "fixture has no packets"),
            Self::TimeBackwards => write!(f, "packet time goes backwards"),
            Self::RealFixtureIncomplete(k) => {
                write!(f, "a real fixture must state `{k}`")
            }
            Self::EmulatedFixtureIncomplete(k) => write!(f, "an emulated fixture must state `{k}`"),
            Self::EmulatedFixtureLabelled(k) => {
                write!(
                    f,
                    "an emulated fixture must not state `{k}` (a Hyper-V label)"
                )
            }
            Self::SyntheticFixtureLabelled(k) => {
                write!(f, "a synthetic fixture must not state `{k}`")
            }
        }
    }
}

/// A parse failure with the 1-based line it was found on (0 when it concerns the whole input).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParseError {
    /// 1-based line number, or 0.
    pub line: usize,
    /// What went wrong.
    pub kind: ErrorKind,
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.line == 0 {
            write!(f, "{}", self.kind)
        } else {
            write!(f, "line {}: {}", self.line, self.kind)
        }
    }
}

impl std::error::Error for ParseError {}

/// A fixture that cannot be written because it would not parse back.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WriteError(pub ErrorKind);

impl fmt::Display for WriteError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "cannot write fixture: {}", self.0)
    }
}

impl std::error::Error for WriteError {}
