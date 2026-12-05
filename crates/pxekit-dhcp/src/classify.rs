//! Classifying a boot client from its vendor class identifier and its architecture option.
//!
//! Inputs are the raw values of `DHCPv4` options 60 and 93, or of `DHCPv6` options 16 (one vendor-class
//! item) and 61. Nothing here fails: a hostile or garbled value ends as [`Class::NotPxe`], or as a class
//! with a [`Disagreement`] recorded, never as an error or a panic.
//!
//! Sources:
//!
//! - the class strings: Intel PXE 2.1 Table 2-1 (`PXEClient:Arch:xxxxx:UNDI:yyyzzz`) and UEFI 2.11
//!   24.7.4.1.1 (`HTTPClient:Arch:XXXX:UNDI:YYYZZZ`), parsed by [`VendorClass::parse`];
//! - the architecture values: the IANA "Processor Architecture Types" registry (read 2026-12-05), which
//!   agrees with RFC 4578 erratum 4624 (7 is x64 UEFI) and lists the "boot from http" values
//!   (`Arch::is_http_boot`); UEFI 24.7.4.1.1 names 0x0F and 0x10 for HTTP Boot;
//! - RFC 4578 2.1: option 93 is a list, "MUST be an even number greater than zero", most preferred first.
//!
//! When option 60 and option 93 disagree, the architecture option wins: it is the one field a firmware
//! sets from the boot path it is actually using, while the class string is a prefix a server matches.
//! The disagreement is returned in [`Classified::disagreements`] so a caller can log it.

use crate::pxe::{Arch, ClientKind, VendorClass, parse_arch_list};

/// What kind of boot client sent a request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Class {
    /// A PXE client booting through BIOS: architecture 0 (IANA "x86 BIOS"), or a `PXEClient` that sent no
    /// architecture at all (the server crate treats that as architecture 0).
    Bios,
    /// A PXE client booting through UEFI over TFTP: an architecture whose IANA description is UEFI, EBC
    /// or Itanium and which is not a "boot from http" type.
    Efi,
    /// A client booting over HTTP: an architecture the IANA registry lists as "boot from http" (0x0F,
    /// 0x10, and the others, including `pc/at bios boot from http`, 0x14, which is HTTP boot but not
    /// EFI), or an `HTTPClient` that sent no architecture.
    HttpEfi,
    /// A `PXEClient` whose architecture is neither BIOS nor UEFI per the registry: the deprecated
    /// NEC/PC98, DEC Alpha, Arc and Lean Client, PowerPC, U-Boot, s390, Raspberry Pi and any number the
    /// registry does not list. Not one of the four classes the ROADMAP row names; it keeps such a client
    /// from being called BIOS or EFI by guesswork.
    Other,
    /// No class identifier beginning `PXEClient` or `HTTPClient` as a whole first field: not a boot
    /// client, whatever else it sends.
    NotPxe,
}

impl Class {
    /// The class of an architecture type, per the IANA registry (read 2026-12-05).
    #[must_use]
    pub fn of_arch(a: Arch) -> Self {
        if a.is_http_boot() {
            return Self::HttpEfi;
        }
        match a.0 {
            0 => Self::Bios,
            // 2 Itanium, 6 x86 UEFI, 7 x64 UEFI, 8 EFI Xscale, 9 EBC, 10 and 11 ARM UEFI, 0x19 RISC-V 32-bit
            // UEFI, 0x1B RISC-V 64, 0x1D RISC-V 128, 0x21 and 0x22 MIPS UEFI, 0x23 and 0x24 Sunway UEFI,
            // 0x25 LoongArch 32 UEFI, 0x27 LoongArch 64 UEFI.
            2 | 6..=11 | 0x19 | 0x1B | 0x1D | 0x21..=0x25 | 0x27 => Self::Efi,
            _ => Self::Other,
        }
    }
}

/// A way the two options disagree, or an input that was ignored.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Disagreement {
    /// The class string says `PXEClient` and option 93 names a "boot from http" type.
    PxeStringWithHttpArch,
    /// The class string says `HTTPClient` and option 93 names a type the registry does not list as
    /// "boot from http".
    HttpStringWithNonHttpArch,
    /// The `Arch` field inside the class string differs from the first value of option 93.
    StringArchDiffers {
        /// The value inside the class string.
        string: Arch,
        /// The first value of the option.
        option: Arch,
    },
    /// Option 93 is present but not an even, non-zero length; it was ignored (RFC 4578 2.1).
    MalformedArchOption,
}

/// The result of [`classify`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Classified {
    /// The class.
    pub class: Class,
    /// The family the reply should speak: [`ClientKind::Http`] for [`Class::HttpEfi`], otherwise
    /// [`ClientKind::Pxe`]; `None` for [`Class::NotPxe`].
    pub kind: Option<ClientKind>,
    /// The architecture that decided the class: the first value of option 93, or else the `Arch` field
    /// of the class string.
    pub arch: Option<Arch>,
    /// Every architecture the client offered, most preferred first (the option when it was valid,
    /// otherwise the class string's field).
    pub archs: Vec<Arch>,
    /// The parsed class string, if it was one.
    pub vendor: Option<VendorClass>,
    /// Disagreements and ignored inputs, in the order found.
    pub disagreements: Vec<Disagreement>,
}

/// Classify a client from the raw values of the vendor class identifier and the architecture option.
#[must_use]
pub fn classify(vendor_class: Option<&[u8]>, arch_option: Option<&[u8]>) -> Classified {
    let vendor = vendor_class.and_then(VendorClass::parse);
    let mut disagreements = Vec::new();
    let mut archs = Vec::new();
    match arch_option.map(parse_arch_list) {
        Some(Ok(list)) => archs = list,
        Some(Err(_)) => disagreements.push(Disagreement::MalformedArchOption),
        None => {}
    }
    let Some(v) = vendor else {
        return Classified {
            class: Class::NotPxe,
            kind: None,
            arch: archs.first().copied(),
            archs,
            vendor: None,
            disagreements,
        };
    };
    if archs.is_empty() {
        archs.extend(v.arch);
    }
    let arch = archs.first().copied();
    let class = match (arch, v.kind) {
        (Some(a), _) => Class::of_arch(a),
        (None, ClientKind::Pxe) => Class::Bios,
        (None, ClientKind::Http) => Class::HttpEfi,
    };
    match (v.kind, class) {
        (ClientKind::Pxe, Class::HttpEfi) if arch.is_some() => {
            disagreements.push(Disagreement::PxeStringWithHttpArch);
        }
        (ClientKind::Http, c) if c != Class::HttpEfi => {
            disagreements.push(Disagreement::HttpStringWithNonHttpArch);
        }
        _ => {}
    }
    if let (Some(string), Some(option)) = (v.arch, arch_option.and_then(first_arch)) {
        if string != option {
            disagreements.push(Disagreement::StringArchDiffers { string, option });
        }
    }
    Classified {
        class,
        kind: Some(if class == Class::HttpEfi {
            ClientKind::Http
        } else {
            ClientKind::Pxe
        }),
        arch,
        archs,
        vendor: Some(v),
        disagreements,
    }
}

fn first_arch(v: &[u8]) -> Option<Arch> {
    parse_arch_list(v).ok()?.first().copied()
}

#[cfg(test)]
#[allow(clippy::assert_is_empty)]
mod tests {
    use super::*;

    fn cls(v: &str, a: Option<&[u8]>) -> Classified {
        classify(Some(v.as_bytes()), a)
    }

    #[test]
    fn registry_values_map_to_classes() {
        // Every value of the IANA registry up to 0x29 (read 2026-12-05) with its class. The description
        // is the registry's own text.
        let table: &[(u16, &str, Class)] = &[
            (0x00, "x86 BIOS", Class::Bios),
            (0x01, "NEC/PC98 (DEPRECATED)", Class::Other),
            (0x02, "Itanium", Class::Efi),
            (0x03, "DEC Alpha (DEPRECATED)", Class::Other),
            (0x04, "Arc x86 (DEPRECATED)", Class::Other),
            (0x05, "Intel Lean Client (DEPRECATED)", Class::Other),
            (0x06, "x86 UEFI", Class::Efi),
            (0x07, "x64 UEFI", Class::Efi),
            (0x08, "EFI Xscale (DEPRECATED)", Class::Efi),
            (0x09, "EBC", Class::Efi),
            (0x0A, "ARM 32-bit UEFI", Class::Efi),
            (0x0B, "ARM 64-bit UEFI", Class::Efi),
            (0x0C, "PowerPC Open Firmware", Class::Other),
            (0x0D, "PowerPC ePAPR", Class::Other),
            (0x0E, "POWER OPAL v3", Class::Other),
            (0x0F, "x86 uefi boot from http", Class::HttpEfi),
            (0x10, "x64 uefi boot from http", Class::HttpEfi),
            (0x11, "ebc boot from http", Class::HttpEfi),
            (0x12, "arm uefi 32 boot from http", Class::HttpEfi),
            (0x13, "arm uefi 64 boot from http", Class::HttpEfi),
            (0x14, "pc/at bios boot from http", Class::HttpEfi),
            (0x15, "arm 32 uboot", Class::Other),
            (0x16, "arm 64 uboot", Class::Other),
            (0x17, "arm uboot 32 boot from http", Class::HttpEfi),
            (0x18, "arm uboot 64 boot from http", Class::HttpEfi),
            (0x19, "RISC-V 32-bit UEFI", Class::Efi),
            (0x1A, "RISC-V 32-bit UEFI boot from http", Class::HttpEfi),
            (0x1B, "RISC-V 64-bit UEFI", Class::Efi),
            (0x1C, "RISC-V 64-bit UEFI boot from http", Class::HttpEfi),
            (0x1D, "RISC-V 128-bit UEFI", Class::Efi),
            (0x1E, "RISC-V 128-bit UEFI boot from http", Class::HttpEfi),
            (0x1F, "s390 Basic", Class::Other),
            (0x20, "s390 Extended", Class::Other),
            (0x21, "MIPS 32-bit UEFI", Class::Efi),
            (0x22, "MIPS 64-bit UEFI", Class::Efi),
            (0x23, "Sunway 32-bit UEFI", Class::Efi),
            (0x24, "Sunway 64-bit UEFI", Class::Efi),
            (0x25, "LoongArch 32-bit UEFI", Class::Efi),
            (0x26, "LoongArch 32-bit UEFI boot from http", Class::HttpEfi),
            (0x27, "LoongArch 64-bit UEFI", Class::Efi),
            (0x28, "LoongArch 64-bit UEFI boot from http", Class::HttpEfi),
            (0x29, "arm rpiboot", Class::Other),
        ];
        for &(n, name, want) in table {
            assert_eq!(Class::of_arch(Arch(n)), want, "{n:#x} {name}");
            // The words of the registry agree with the class: "boot from http" is HttpEfi.
            assert_eq!(
                name.contains("boot from http"),
                want == Class::HttpEfi,
                "{n:#x} {name}"
            );
        }
        // Past the registry's named values: reserved or unregistered numbers are Other.
        for n in [0x2A, 0xFF, 0x100, 0xFFFF] {
            assert_eq!(Class::of_arch(Arch(n)), Class::Other, "{n:#x}");
        }
    }

    #[test]
    fn erratum_4624_seven_is_x64_uefi_not_ebc() {
        // RFC 4578 prints 7 as "EFI BC" and 9 as "EFI x86-64"; erratum 4624 and the IANA registry swap them.
        assert_eq!(Class::of_arch(Arch(7)), Class::Efi);
        let c = cls("PXEClient:Arch:00007:UNDI:003016", Some(&[0, 7]));
        assert_eq!(c.class, Class::Efi);
        assert_eq!(c.arch, Some(Arch::EFI_X86_64));
    }

    #[test]
    fn uefi_http_boot_values_are_http() {
        // UEFI 2.11 24.7.4.1.1: option 93 is 0x0F (x86 UEFI HTTP Boot) or 0x10 (x64 UEFI HTTP Boot).
        for a in [0x0Fu16, 0x10] {
            let c = cls(
                &format!("HTTPClient:Arch:{a:05}:UNDI:003000"),
                Some(&a.to_be_bytes()),
            );
            assert_eq!(c.class, Class::HttpEfi, "{a:#x}");
            assert_eq!(c.kind, Some(ClientKind::Http));
            assert!(c.disagreements.is_empty());
        }
        // UEFI prints four placeholders (XXXX): a four-digit field is read the same.
        let c = cls("HTTPClient:Arch:0016:UNDI:003000", Some(&[0, 0x10]));
        assert_eq!(c.class, Class::HttpEfi);
        assert!(c.disagreements.is_empty());
    }

    #[test]
    fn bios_and_efi_pxe() {
        let c = cls("PXEClient:Arch:00000:UNDI:002001", Some(&[0, 0]));
        assert_eq!((c.class, c.kind), (Class::Bios, Some(ClientKind::Pxe)));
        let c = cls("PXEClient:Arch:00007:UNDI:003016", Some(&[0, 7]));
        assert_eq!((c.class, c.kind), (Class::Efi, Some(ClientKind::Pxe)));
        assert!(c.disagreements.is_empty());
        assert_eq!(c.vendor.unwrap().undi, Some((3, 16)));
    }

    #[test]
    fn missing_architecture_falls_back_to_the_string_then_to_the_kind() {
        let c = cls("PXEClient:Arch:00007:UNDI:003016", None);
        assert_eq!(c.class, Class::Efi);
        assert_eq!(c.archs, vec![Arch(7)]);
        let c = cls("PXEClient", None);
        assert_eq!((c.class, c.arch), (Class::Bios, None));
        assert!(c.archs.is_empty());
        let c = cls("HTTPClient", None);
        assert_eq!((c.class, c.arch), (Class::HttpEfi, None));
        assert!(c.disagreements.is_empty());
    }

    #[test]
    fn architecture_option_wins_and_the_disagreement_is_reported() {
        // PXEClient string, option 93 says x64 UEFI HTTP Boot: HttpEfi, reported.
        let c = cls("PXEClient:Arch:00007:UNDI:003016", Some(&[0, 0x10]));
        assert_eq!(c.class, Class::HttpEfi);
        assert_eq!(c.kind, Some(ClientKind::Http));
        assert_eq!(
            c.disagreements,
            vec![
                Disagreement::PxeStringWithHttpArch,
                Disagreement::StringArchDiffers {
                    string: Arch(7),
                    option: Arch(0x10)
                }
            ]
        );
        // HTTPClient string, option 93 says plain x64 UEFI: Efi, reported.
        let c = cls("HTTPClient:Arch:00016:UNDI:003000", Some(&[0, 7]));
        assert_eq!(c.class, Class::Efi);
        assert_eq!(c.kind, Some(ClientKind::Pxe));
        assert!(
            c.disagreements
                .contains(&Disagreement::HttpStringWithNonHttpArch)
        );
        // Same class, only the string's number differs.
        let c = cls("PXEClient:Arch:00006:UNDI:003016", Some(&[0, 7]));
        assert_eq!(c.class, Class::Efi);
        assert_eq!(
            c.disagreements,
            vec![Disagreement::StringArchDiffers {
                string: Arch(6),
                option: Arch(7)
            }]
        );
    }

    #[test]
    fn the_first_listed_architecture_decides() {
        // RFC 4578 2.1: most preferred first.
        let c = cls("PXEClient:Arch:00007:UNDI:003016", Some(&[0, 7, 0, 0]));
        assert_eq!(c.class, Class::Efi);
        assert_eq!(c.archs, vec![Arch(7), Arch(0)]);
        let c = cls("PXEClient:Arch:00000:UNDI:003016", Some(&[0, 0, 0, 7]));
        assert_eq!(c.class, Class::Bios);
    }

    #[test]
    fn malformed_architecture_option_is_ignored_and_reported() {
        for bad in [&[][..], &[0][..], &[0, 7, 0][..]] {
            let c = cls("PXEClient:Arch:00007:UNDI:003016", Some(bad));
            assert_eq!(c.class, Class::Efi, "falls back to the string: {bad:?}");
            assert!(c.disagreements.contains(&Disagreement::MalformedArchOption));
        }
        let c = cls("PXEClient", Some(&[0]));
        assert_eq!(c.class, Class::Bios);
        assert_eq!(c.disagreements, vec![Disagreement::MalformedArchOption]);
    }

    #[test]
    fn not_pxe() {
        for v in [
            &b""[..],
            b"MSFT 5.0",
            b"pxeclient",
            b"PXEClient2",
            b"PXEClients:Arch:00000",
            b"HTTPClient2",
            b"XPXEClient",
            b" PXEClient",
            b"PXEServer",
            b"\xff\xfe",
        ] {
            let c = classify(Some(v), Some(&[0, 7]));
            assert_eq!(c.class, Class::NotPxe, "{v:?}");
            assert_eq!(c.kind, None);
            assert!(c.vendor.is_none());
        }
        // Option 93 alone does not make a PXE client (RFC 4578: the class string is what marks one).
        assert_eq!(classify(None, Some(&[0, 7])).class, Class::NotPxe);
        assert_eq!(classify(None, None).class, Class::NotPxe);
    }

    #[test]
    fn arch_field_overflow_and_garbage_in_the_string_do_not_fool_it() {
        // 65536 does not fit 16 bits: the field is dropped, and with no option 93 the client is Bios.
        let c = cls("PXEClient:Arch:65536:UNDI:003016", None);
        assert_eq!((c.class, c.arch), (Class::Bios, None));
        // A non-digit in the field is dropped too.
        let c = cls("PXEClient:Arch:0000x:UNDI:003016", Some(&[0, 7]));
        assert_eq!(c.class, Class::Efi);
        assert!(c.disagreements.is_empty());
        // Extra and empty fields are tolerated.
        let c = cls("PXEClient::::Arch", Some(&[0, 7]));
        assert_eq!(c.class, Class::Efi);
    }

    #[test]
    fn every_prefix_and_bit_flip_gets_a_class() {
        let seed = b"HTTPClient:Arch:00016:UNDI:003000";
        let opt = [0u8, 0x10];
        for n in 0..=seed.len() {
            let _ = classify(Some(&seed[..n]), Some(&opt));
        }
        for i in 0..seed.len() {
            for bit in 0..8 {
                let mut b = *seed;
                b[i] ^= 1 << bit;
                let c = classify(Some(&b), Some(&opt));
                // Flipping the first byte (or one that spoils the class word) can only lose the class.
                if i < "HTTPClient".len() {
                    assert_eq!(c.class, Class::NotPxe, "byte {i} bit {bit}");
                }
            }
        }
        for i in 0..opt.len() {
            for bit in 0..8 {
                let mut o = opt;
                o[i] ^= 1 << bit;
                let c = classify(Some(seed), Some(&o));
                assert_ne!(c.class, Class::NotPxe);
            }
        }
    }
}
