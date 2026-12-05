//! The `DHCPv6` Vendor Class option (option 16) as network-boot clients use it.
//!
//! Layout: RFC 9915 section 21.16 (read through the `rfc_*` tools, 2026-12-05): a 4-octet
//! `enterprise-number`, then `vendor-class-data` made of items, each a 2-octet `vendor-class-len` and that
//! many octets of `opaque-data`. "Servers and clients MUST NOT include more than one instance of
//! `OPTION_VENDOR_CLASS` with the same Enterprise Number"; a receiver that meets several instances takes
//! the first one that carries a boot class.
//!
//! The boot class strings travel as one item each: UEFI 2.11 24.3.18.1 shows the item
//! `PXEClient:Arch:00006:UNDI:003016` under enterprise number 343, and 24.7.9.1.1 and 24.7.9.1.2 show
//! `HTTPClient:Arch:XXXX:UNDI:YYYZZZ` in the request and the bare `HTTPClient` in the reply, with no
//! enterprise number stated. 24.3.18.3 adds that a proxy must reply with the bare `PXEClient` even when
//! the client did not ask for the option, and that the client accepts it.
//!
//! Because the specification states no enterprise number for `HTTPClient`, a server here never invents
//! one: [`reply_item`] answers under the enterprise number the client used. [`UEFI_EXAMPLE_ENTERPRISE`]
//! is only the number UEFI prints in its `PXEClient` example, for building test clients.
//!
//! The example in 24.3.18.1 labels `Arch:00006` "EFI-X64"; the IANA registry says 6 is x86 UEFI and 7 is
//! x64 UEFI, so the example's comment, not the registry, is off.

use dhcpkit::error::{DecodeError, EncodeError};

use super::Message;
use crate::pxe::{ClientKind, VendorClass};

/// `OPTION_VENDOR_CLASS` (RFC 9915 section 21.16; UEFI 2.11 24.7.9.1.1 names it option 16).
pub const OPTION_VENDOR_CLASS: u16 = 16;

/// The enterprise number UEFI 2.11 24.3.18.1 prints in its `PXEClient` example. A lab choice for any
/// other use; see the module text.
pub const UEFI_EXAMPLE_ENTERPRISE: u32 = 343;

/// A decoded Vendor Class option.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VendorClassOption {
    /// The vendor's enterprise number.
    pub enterprise: u32,
    /// The `opaque-data` of each item, in order.
    pub items: Vec<Vec<u8>>,
}

impl VendorClassOption {
    /// Decode the value of option 16.
    ///
    /// # Errors
    /// [`DecodeError::BadLength`] under 4 octets; [`DecodeError::Truncated`] when an item's length runs
    /// past the option or a length field is cut short.
    pub fn decode(v: &[u8]) -> Result<Self, DecodeError> {
        let (num, mut rest) = v.split_first_chunk::<4>().ok_or(DecodeError::BadLength {
            what: "vendor class option",
            len: v.len(),
        })?;
        let mut items = Vec::new();
        while !rest.is_empty() {
            let (len, tail) = rest
                .split_first_chunk::<2>()
                .ok_or(DecodeError::Truncated("vendor-class-len"))?;
            let n = usize::from(u16::from_be_bytes(*len));
            let data = tail
                .get(..n)
                .ok_or(DecodeError::Truncated("vendor-class-data"))?;
            items.push(data.to_vec());
            rest = &tail[n..];
        }
        Ok(Self {
            enterprise: u32::from_be_bytes(*num),
            items,
        })
    }

    /// Encode to the value of option 16.
    ///
    /// # Errors
    /// [`EncodeError::ValueTooLong`] when an item is over 65535 octets or the option would be.
    pub fn encode(&self) -> Result<Vec<u8>, EncodeError> {
        let mut out = self.enterprise.to_be_bytes().to_vec();
        for item in &self.items {
            let n = u16::try_from(item.len())
                .map_err(|_| EncodeError::ValueTooLong("vendor-class-data item"))?;
            out.extend_from_slice(&n.to_be_bytes());
            out.extend_from_slice(item);
        }
        if out.len() > usize::from(u16::MAX) {
            return Err(EncodeError::ValueTooLong("vendor class option"));
        }
        Ok(out)
    }
}

/// The boot class a message carries: the enterprise number and the parsed class string of the first
/// item, in the first instance of option 16, that begins `PXEClient` or `HTTPClient`. Instances that do
/// not decode are skipped, as are items that are not boot classes.
#[must_use]
pub fn boot_class(msg: &Message) -> Option<(u32, VendorClass)> {
    msg.options
        .iter()
        .filter(|o| o.code == OPTION_VENDOR_CLASS)
        .filter_map(|o| VendorClassOption::decode(&o.data).ok())
        .find_map(|opt| {
            opt.items
                .iter()
                .find_map(|i| VendorClass::parse(i))
                .map(|vc| (opt.enterprise, vc))
        })
}

/// The first boot class item itself (raw bytes) with its option-61 counterpart, for
/// [`crate::classify::classify`]: option 16's item plays the part of `DHCPv4` option 60.
#[must_use]
pub fn boot_class_item(msg: &Message) -> Option<Vec<u8>> {
    msg.options
        .iter()
        .filter(|o| o.code == OPTION_VENDOR_CLASS)
        .filter_map(|o| VendorClassOption::decode(&o.data).ok())
        .find_map(|opt| {
            opt.items
                .into_iter()
                .find(|i| VendorClass::parse(i).is_some())
        })
}

/// The reply option 16 for a client that sent the boot class `kind` under `enterprise`: the bare class
/// word (`PXEClient` or `HTTPClient`) as the single item, under the client's own enterprise number.
///
/// # Errors
/// Never in practice (the item is at most 10 octets); the `Result` is the encoder's.
pub fn reply_item(enterprise: u32, kind: ClientKind) -> Result<Vec<u8>, EncodeError> {
    VendorClassOption {
        enterprise,
        items: vec![kind.class_str().as_bytes().to_vec()],
    }
    .encode()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pxe::Arch;
    use dhcpkit::v6::MessageType;

    fn msg_with(value: Vec<u8>) -> Message {
        let mut m = Message::new(MessageType::Solicit, [1, 2, 3]);
        m.set(OPTION_VENDOR_CLASS, value);
        m
    }

    fn item(s: &str) -> VendorClassOption {
        VendorClassOption {
            enterprise: UEFI_EXAMPLE_ENTERPRISE,
            items: vec![s.as_bytes().to_vec()],
        }
    }

    #[test]
    fn uefi_24_3_18_1_example_layout() {
        // 343, then one item "PXEClient:Arch:00006:UNDI:003016" (32 octets).
        let s = "PXEClient:Arch:00006:UNDI:003016";
        let bytes = item(s).encode().unwrap();
        let mut want = vec![0, 0, 1, 0x57, 0, 32];
        want.extend_from_slice(s.as_bytes());
        assert_eq!(bytes, want);
        assert_eq!(VendorClassOption::decode(&bytes).unwrap(), item(s));
        let (ent, vc) = boot_class(&msg_with(bytes)).unwrap();
        assert_eq!(ent, 343);
        assert_eq!(vc.kind, ClientKind::Pxe);
        assert_eq!(vc.arch, Some(Arch(6)));
        assert_eq!(vc.undi, Some((3, 16)));
    }

    #[test]
    fn http_client_string_from_24_7_9_1_1() {
        let bytes = item("HTTPClient:Arch:00016:UNDI:003000").encode().unwrap();
        let (_, vc) = boot_class(&msg_with(bytes)).unwrap();
        assert_eq!(vc.kind, ClientKind::Http);
        assert_eq!(vc.arch, Some(Arch(16)));
    }

    #[test]
    fn reply_uses_the_clients_enterprise_number_and_the_bare_word() {
        for (kind, word) in [
            (ClientKind::Pxe, "PXEClient"),
            (ClientKind::Http, "HTTPClient"),
        ] {
            for ent in [0, 343, 311, u32::MAX] {
                let v = reply_item(ent, kind).unwrap();
                let d = VendorClassOption::decode(&v).unwrap();
                assert_eq!(d.enterprise, ent);
                assert_eq!(d.items, vec![word.as_bytes().to_vec()]);
                // The bare word is itself a class `boot_class` recognises.
                assert_eq!(boot_class(&msg_with(v)).unwrap().1.kind, kind);
            }
        }
    }

    #[test]
    fn decode_refusals() {
        for bad in [&[][..], &[0, 0, 1][..]] {
            assert!(matches!(
                VendorClassOption::decode(bad),
                Err(DecodeError::BadLength { .. })
            ));
        }
        // Enterprise number alone is a legal, empty option.
        assert_eq!(
            VendorClassOption::decode(&[0, 0, 0, 1]).unwrap().items,
            Vec::<Vec<u8>>::new()
        );
        // Length cut short, item running past the end.
        assert!(VendorClassOption::decode(&[0, 0, 0, 1, 0]).is_err());
        assert!(VendorClassOption::decode(&[0, 0, 0, 1, 0, 3, b'a', b'b']).is_err());
        // A zero-length item is allowed by the format.
        assert_eq!(
            VendorClassOption::decode(&[0, 0, 0, 1, 0, 0])
                .unwrap()
                .items,
            vec![Vec::<u8>::new()]
        );
    }

    #[test]
    fn first_boot_class_wins_across_instances_and_items() {
        let mut m = Message::new(MessageType::Solicit, [0; 3]);
        // Instance 1: undecodable. Instance 2: a non-boot item then a boot item. Instance 3: another.
        m.options
            .push(dhcpkit::v6::Opt::new(OPTION_VENDOR_CLASS, vec![1, 2]));
        let two = VendorClassOption {
            enterprise: 7,
            items: vec![b"MSFT 5.0".to_vec(), b"HTTPClient".to_vec()],
        };
        m.options.push(dhcpkit::v6::Opt::new(
            OPTION_VENDOR_CLASS,
            two.encode().unwrap(),
        ));
        m.options.push(dhcpkit::v6::Opt::new(
            OPTION_VENDOR_CLASS,
            item("PXEClient").encode().unwrap(),
        ));
        let (ent, vc) = boot_class(&m).unwrap();
        assert_eq!((ent, vc.kind), (7, ClientKind::Http));
        assert_eq!(boot_class_item(&m).unwrap(), b"HTTPClient");
    }

    #[test]
    fn not_a_boot_class() {
        for s in ["MSFT 5.0", "pxeclient", "PXEClient2", "", "xPXEClient"] {
            assert!(
                boot_class(&msg_with(item(s).encode().unwrap())).is_none(),
                "{s}"
            );
        }
        assert!(boot_class(&Message::new(MessageType::Solicit, [0; 3])).is_none());
    }

    #[test]
    fn every_prefix_length_and_bit_flip_is_decided() {
        let seed = item("HTTPClient:Arch:00016:UNDI:003000").encode().unwrap();
        for n in 0..=seed.len() {
            let _ = VendorClassOption::decode(&seed[..n]);
        }
        for i in 0..seed.len() {
            for bit in 0..8 {
                let mut b = seed.clone();
                b[i] ^= 1 << bit;
                let m = msg_with(b.clone());
                if let (Ok(d), Some(_)) = (VendorClassOption::decode(&b), boot_class(&m)) {
                    // Whatever was found must have come out of the bytes: re-encoding round-trips.
                    assert_eq!(d.encode().unwrap(), b);
                }
            }
        }
        // Every value of the first item's length field.
        for len in 0..=u16::MAX {
            let mut b = seed.clone();
            b[4..6].copy_from_slice(&len.to_be_bytes());
            let d = VendorClassOption::decode(&b);
            assert_eq!(d.is_ok(), usize::from(len) == seed.len() - 6, "{len}");
        }
    }
}
