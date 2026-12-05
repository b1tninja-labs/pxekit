//! The pxekit fixture format: a plain-text, diff-friendly record of one packet exchange.
//!
//! The format is specified in `docs/fixtures.md`. This crate only parses and writes it: it
//! opens no files, sockets or clocks, and it depends on nothing but `std`. Every limit that
//! bounds hostile input is a public constant in [`limits`].

pub mod capture;
mod error;
mod model;
mod text;

pub use error::{ErrorKind, ParseError, WriteError};
pub use model::{Direction, Fixture, Meta, NicType, Packet, Proto, Provenance};
pub use text::{parse, write};

/// Hard caps applied by [`parse`] and [`write()`].
pub mod limits {
    /// Largest accepted input, in bytes.
    pub const MAX_INPUT_BYTES: usize = 4 * 1024 * 1024;
    /// Most packets in one exchange.
    pub const MAX_PACKETS: usize = 1024;
    /// Largest packet payload (the UDP maximum).
    pub const MAX_PACKET_LEN: usize = 65_535;
    /// Longest line, in bytes.
    pub const MAX_LINE_LEN: usize = 512;
    /// Longest header value, in bytes.
    pub const MAX_VALUE_LEN: usize = 256;
    /// Most `source:` lines.
    pub const MAX_SOURCES: usize = 32;
    /// Bytes per hex line the writer emits; the parser accepts 1 to this many.
    pub const BYTES_PER_LINE: usize = 16;
}
