//! The User Class option (`DHCPv4` option 77, RFC 3004 section 4).
//!
//! RFC 3004 defines the value as one or more instances of `UC_Len` (non-zero) followed by that many
//! opaque octets, with the instances filling the option exactly. iPXE does not send that form: its
//! own documentation (ipxe.org, web-read, summarised and not checked against iPXE source) says it
//! sends the plain string `iPXE` and calls this a long-standing bug in iPXE and ISC dhcpd. So the
//! decoder reads the RFC form when the whole value parses as length-prefixed instances and
//! otherwise treats the whole value as one class, which is what makes both `\x04iPXE` and `iPXE`
//! yield the class `iPXE`. The fallback is a compatibility rule, not an RFC rule, and a class
//! string is a hint anyone can send, not a credential.

use crate::error::DecodeError;

/// The user class string iPXE announces by default (ipxe.org, web-read, unverified here).
pub const IPXE_CLASS: &[u8] = b"iPXE";
/// Most instances kept from one option; further instances are ignored.
pub const MAX_CLASSES: usize = 16;
/// Longest option 77 value accepted. A single `DHCPv4` option value is at most 255 octets.
pub const MAX_VALUE_LEN: usize = 255;

/// How the option value was laid out.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Layout {
    /// RFC 3004 section 4: length-prefixed instances filling the option.
    Rfc3004,
    /// The whole value taken as one class, as iPXE sends it.
    Plain,
}

/// The decoded user classes of one request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserClasses {
    /// Which layout the value had.
    pub layout: Layout,
    /// The classes, in order, at most [`MAX_CLASSES`], none empty.
    pub classes: Vec<Vec<u8>>,
}

impl UserClasses {
    /// Decode the value of option 77.
    ///
    /// # Errors
    /// [`DecodeError::BadLength`] for an empty value or one longer than [`MAX_VALUE_LEN`].
    pub fn parse(v: &[u8]) -> Result<Self, DecodeError> {
        if v.is_empty() || v.len() > MAX_VALUE_LEN {
            return Err(DecodeError::BadLength {
                what: "user class",
                len: v.len(),
            });
        }
        Ok(match Self::strict(v) {
            Some(classes) => Self {
                layout: Layout::Rfc3004,
                classes,
            },
            None => Self {
                layout: Layout::Plain,
                classes: vec![v.to_vec()],
            },
        })
    }

    /// The RFC 3004 reading: every instance non-zero and the instances end exactly at the end of
    /// the value. `None` when the value is not laid out that way.
    fn strict(v: &[u8]) -> Option<Vec<Vec<u8>>> {
        let mut classes = Vec::new();
        let mut rest = v;
        while let Some((&len, tail)) = rest.split_first() {
            let len = usize::from(len);
            if len == 0 || tail.len() < len {
                return None;
            }
            let (class, after) = tail.split_at(len);
            if classes.len() < MAX_CLASSES {
                classes.push(class.to_vec());
            }
            rest = after;
        }
        Some(classes)
    }

    /// Whether any class equals `class` exactly (byte for byte, case-sensitive).
    #[must_use]
    pub fn contains(&self, class: &[u8]) -> bool {
        self.classes.iter().any(|c| c == class)
    }

    /// Whether the client announced itself as iPXE.
    #[must_use]
    pub fn is_ipxe(&self) -> bool {
        self.contains(IPXE_CLASS)
    }

    /// Encode as RFC 3004 instances. Empty classes and classes over 255 octets are skipped.
    #[must_use]
    pub fn encode_rfc3004(classes: &[&[u8]]) -> Vec<u8> {
        let mut out = Vec::new();
        for c in classes {
            if let (Ok(len), false) = (u8::try_from(c.len()), c.is_empty()) {
                out.push(len);
                out.extend_from_slice(c);
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc_form_single_and_multiple() {
        let one = UserClasses::parse(b"\x04iPXE").unwrap();
        assert_eq!(one.layout, Layout::Rfc3004);
        assert!(one.is_ipxe());
        let two = UserClasses::parse(b"\x03abc\x04iPXE").unwrap();
        assert_eq!(two.classes, vec![b"abc".to_vec(), b"iPXE".to_vec()]);
        assert!(two.is_ipxe());
        assert_eq!(
            UserClasses::encode_rfc3004(&[b"abc", b"iPXE"]),
            b"\x03abc\x04iPXE"
        );
    }

    #[test]
    fn plain_string_as_ipxe_sends_it() {
        let u = UserClasses::parse(b"iPXE").unwrap();
        assert_eq!(u.layout, Layout::Plain);
        assert!(u.is_ipxe());
    }

    #[test]
    fn match_is_exact_and_case_sensitive() {
        for v in [
            &b"ipxe"[..],
            b"IPXE",
            b"iPXE ",
            b"\x05iPXE\0",
            b"\x03PXE",
            b"gPXE",
        ] {
            assert!(!UserClasses::parse(v).unwrap().is_ipxe(), "{v:?}");
        }
    }

    #[test]
    fn empty_and_oversize_are_errors() {
        assert!(UserClasses::parse(b"").is_err());
        assert!(UserClasses::parse(&[b'a'; 256]).is_err());
    }

    #[test]
    fn zero_length_instance_is_not_rfc_form() {
        // RFC 3004: UC_Len MUST be non-zero, so this falls back to a plain string.
        let u = UserClasses::parse(b"\x00\x04iPXE").unwrap();
        assert_eq!(u.layout, Layout::Plain);
        assert!(!u.is_ipxe());
    }

    #[test]
    fn instances_are_capped() {
        let v: Vec<u8> = (0..100).flat_map(|_| [1u8, b'x']).collect();
        let u = UserClasses::parse(&v).unwrap();
        assert_eq!(u.classes.len(), MAX_CLASSES);
    }

    #[test]
    fn every_prefix_of_a_good_value_decodes_without_panic() {
        let v = b"\x03abc\x04iPXE\x01z";
        for n in 0..=v.len() {
            let r = UserClasses::parse(&v[..n]);
            if n == 0 {
                assert!(r.is_err());
                continue;
            }
            let u = r.unwrap();
            assert!(u.classes.len() <= MAX_CLASSES && u.classes.iter().all(|c| !c.is_empty()));
            // A cut inside an instance is no longer the RFC layout.
            if n < v.len() && n != 4 && n != 9 {
                assert_eq!(u.layout, Layout::Plain, "prefix {n}");
            }
        }
    }

    #[test]
    fn every_bit_flip_decodes_without_panic() {
        let v = b"\x03abc\x04iPXE";
        for i in 0..v.len() * 8 {
            let mut w = v.to_vec();
            w[i / 8] ^= 1 << (i % 8);
            let u = UserClasses::parse(&w).unwrap();
            assert!(u.classes.iter().all(|c| !c.is_empty()));
        }
        // Flipping a length bit of the second instance breaks the RFC layout and the class is lost.
        let mut w = v.to_vec();
        w[4] ^= 0x01;
        assert!(!UserClasses::parse(&w).unwrap().is_ipxe());
    }
}
