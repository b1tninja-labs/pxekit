//! Block-number arithmetic.
//!
//! RFC 1350 section 5 fixes the block number at 2 bytes and says only that numbers "begin
//! with one and increase by one for each new block". None of RFC 1350, 2347, 2348, 2349 or
//! 7440 says what follows block 65535 (a search of RFC 7440 for roll/wrap finds nothing),
//! so the behaviour here is an implementation-practice choice, selected by
//! [`Rollover`]. Sessions count blocks as 64-bit "logical" numbers starting at 1 and put
//! `logical mod 65536` on the wire.

/// What to do when a transfer needs more than 65535 blocks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Rollover {
    /// The block after 65535 is 0 on the wire, then 1, 2, ... (a practice choice: no RFC read for this crate says so, and it has not been checked against other implementations).
    #[default]
    Wrap,
    /// Refuse: a sender rejects such a transfer up front, a receiver aborts at block 65536.
    Refuse,
}

/// Largest logical block number that fits on the wire without wrapping.
pub const MAX_UNWRAPPED_BLOCK: u64 = 65535;

/// Wire value of a logical block number.
#[must_use]
pub fn to_wire(logical: u64) -> u16 {
    u16::try_from(logical % 65536).unwrap_or_default()
}

/// Smallest logical number `>= reference` whose wire value is `wire`.
#[must_use]
pub fn unwrap_forward(reference: u64, wire: u16) -> u64 {
    let r = reference % 65536;
    reference + ((u64::from(wire) + 65536 - r) % 65536)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wire_wraps_to_zero() {
        assert_eq!(to_wire(65535), 65535);
        assert_eq!(to_wire(65536), 0);
        assert_eq!(to_wire(65537), 1);
    }

    #[test]
    fn unwrap_forward_cases() {
        assert_eq!(unwrap_forward(0, 0), 0);
        assert_eq!(unwrap_forward(5, 5), 5);
        assert_eq!(unwrap_forward(5, 6), 6);
        assert_eq!(unwrap_forward(5, 4), 5 + 65535);
        assert_eq!(unwrap_forward(65535, 0), 65536);
        assert_eq!(unwrap_forward(65536, 0), 65536);
        assert_eq!(unwrap_forward(65536, 1), 65537);
    }
}
