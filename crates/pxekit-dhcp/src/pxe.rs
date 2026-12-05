//! PXE and UEFI HTTP Boot specific options.
//!
//! Sourced from RFC 4578 (options 93, 94, 97) and RFC 2132 section 8.4
//! (option 43 framing). The sub-option numbers inside option 43, and the
//! `PXEClient:Arch:xxxxx:UNDI:yyyzzz` string grammar, come from the Intel PXE
//! specification 2.1, which is not an RFC and could not be checked against a
//! primary source here; see the crate README.

use std::fmt::Write;
use std::net::Ipv4Addr;

use crate::error::{DecodeError, EncodeError};
use crate::v4::Options;
use crate::v4::options::parse_area;

/// A client system architecture type (RFC 4578 section 2.1).
///
/// Only the values RFC 4578 lists (0 to 9) have names here. Verified against
/// RFC 4578 errata 4624: UEFI firmware reports x86-64 as 7, and the RFC text's
/// 7 ("EFI BC") and 9 ("EFI x86-64") are swapped. Values above 9 are in the
/// IANA registry, which was not reachable; use [`Arch`] with a raw number.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Arch(pub u16);

impl Arch {
    /// Intel x86PC (BIOS), 0.
    pub const INTEL_X86PC: Self = Self(0);
    /// NEC/PC98, 1.
    pub const NEC_PC98: Self = Self(1);
    /// EFI Itanium, 2.
    pub const EFI_ITANIUM: Self = Self(2);
    /// DEC Alpha, 3.
    pub const DEC_ALPHA: Self = Self(3);
    /// Arc x86, 4.
    pub const ARC_X86: Self = Self(4);
    /// Intel Lean Client, 5.
    pub const INTEL_LEAN_CLIENT: Self = Self(5);
    /// EFI IA32, 6.
    pub const EFI_IA32: Self = Self(6);
    /// EFI x86-64 as used by real firmware (errata 4624), 7.
    pub const EFI_X86_64: Self = Self(7);
    /// EFI Xscale, 8.
    pub const EFI_XSCALE: Self = Self(8);
    /// 9: "EFI x86-64" in the RFC 4578 text, "EFI BC" per errata 4624. Some
    /// firmware still sends it for x86-64, so default tables map it too.
    pub const EFI_BC: Self = Self(9);
}

/// Parse the value of option 93 (or `DHCPv6` option 61): a non-empty even
/// number of octets, a list of 16-bit types, most preferred first.
///
/// # Errors
/// [`DecodeError::BadLength`] when the length is zero or odd.
pub fn parse_arch_list(v: &[u8]) -> Result<Vec<Arch>, DecodeError> {
    if v.is_empty() || v.len() % 2 != 0 {
        return Err(DecodeError::BadLength {
            what: "client architecture",
            len: v.len(),
        });
    }
    Ok(v.chunks_exact(2)
        .map(|c| Arch(u16::from_be_bytes([c[0], c[1]])))
        .collect())
}

/// Encode a list of architecture types.
#[must_use]
pub fn encode_arch_list(list: &[Arch]) -> Vec<u8> {
    list.iter().flat_map(|a| a.0.to_be_bytes()).collect()
}

/// Client Network Interface Identifier, option 94 (RFC 4578 section 2.2),
/// also `DHCPv6` `OPTION_NII` (RFC 5970 section 3.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ndi {
    /// Interface type; 1 is UNDI.
    pub kind: u8,
    /// Major revision.
    pub major: u8,
    /// Minor revision.
    pub minor: u8,
}

impl Ndi {
    /// Parse the three-octet value.
    ///
    /// # Errors
    /// [`DecodeError::BadLength`] unless exactly three octets.
    pub fn parse(v: &[u8]) -> Result<Self, DecodeError> {
        match v {
            [kind, major, minor] => Ok(Self {
                kind: *kind,
                major: *major,
                minor: *minor,
            }),
            _ => Err(DecodeError::BadLength {
                what: "client NDI",
                len: v.len(),
            }),
        }
    }

    /// The three-octet encoding.
    #[must_use]
    pub fn to_bytes(self) -> [u8; 3] {
        [self.kind, self.major, self.minor]
    }
}

/// Client Machine Identifier, option 97 (RFC 4578 section 2.3): type 0 and a
/// 16-octet GUID. The GUID is kept as raw octets in wire order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClientUuid(pub [u8; 16]);

impl ClientUuid {
    /// Parse the 17-octet value.
    ///
    /// # Errors
    /// [`DecodeError::BadLength`] unless 17 octets, [`DecodeError::InvalidValue`]
    /// unless the type octet is 0.
    pub fn parse(v: &[u8]) -> Result<Self, DecodeError> {
        if v.len() != 17 {
            return Err(DecodeError::BadLength {
                what: "client machine identifier",
                len: v.len(),
            });
        }
        if v[0] != 0 {
            return Err(DecodeError::InvalidValue("client machine identifier type"));
        }
        let mut g = [0u8; 16];
        g.copy_from_slice(&v[1..]);
        Ok(Self(g))
    }

    /// The 17-octet encoding.
    #[must_use]
    pub fn to_bytes(self) -> [u8; 17] {
        let mut b = [0u8; 17];
        b[1..].copy_from_slice(&self.0);
        b
    }
}

/// Which family of boot client sent a request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClientKind {
    /// `PXEClient`: classic PXE, boot file fetched over TFTP.
    Pxe,
    /// `HTTPClient`: UEFI HTTP Boot, boot file named by a URL.
    Http,
}

impl ClientKind {
    /// The class string a server echoes back in option 60.
    #[must_use]
    pub fn class_str(self) -> &'static str {
        match self {
            Self::Pxe => "PXEClient",
            Self::Http => "HTTPClient",
        }
    }
}

/// A parsed option 60 value of the form
/// `PXEClient:Arch:xxxxx:UNDI:yyyzzz` or `HTTPClient:Arch:xxxxx:UNDI:yyyzzz`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VendorClass {
    /// PXE or HTTP boot.
    pub kind: ClientKind,
    /// Architecture from the `Arch` field (five decimal digits), if present.
    pub arch: Option<Arch>,
    /// UNDI `(major, minor)` from `yyyzzz`, if present.
    pub undi: Option<(u16, u16)>,
}

fn digits(b: &[u8], exactly: usize) -> Option<u32> {
    if b.len() != exactly || !b.iter().all(u8::is_ascii_digit) {
        return None;
    }
    let mut n = 0u32;
    for d in b {
        n = n.checked_mul(10)?.checked_add(u32::from(d - b'0'))?;
    }
    Some(n)
}

impl VendorClass {
    /// Parse an option 60 value. `None` unless it begins with `PXEClient` or
    /// `HTTPClient` as a whole first field; malformed `Arch` / `UNDI`
    /// fields are tolerated and left `None`.
    #[must_use]
    pub fn parse(v: &[u8]) -> Option<Self> {
        let mut fields = v.split(|&b| b == b':');
        let kind = match fields.next()? {
            b"PXEClient" => ClientKind::Pxe,
            b"HTTPClient" => ClientKind::Http,
            _ => return None,
        };
        let mut out = Self {
            kind,
            arch: None,
            undi: None,
        };
        while let Some(key) = fields.next() {
            let Some(val) = fields.next() else { break };
            match key {
                b"Arch" => {
                    out.arch = digits(val, 5).and_then(|n| u16::try_from(n).ok()).map(Arch);
                }
                b"UNDI" => {
                    out.undi = digits(val, 6).and_then(|n| {
                        Some((u16::try_from(n / 1000).ok()?, u16::try_from(n % 1000).ok()?))
                    });
                }
                _ => {}
            }
        }
        Some(out)
    }

    /// Render the full string a client would send.
    #[must_use]
    pub fn to_client_string(&self) -> String {
        let mut s = self.kind.class_str().to_owned();
        if let Some(a) = self.arch {
            let _ = write!(s, ":Arch:{:05}", a.0);
        }
        if let Some((maj, min)) = self.undi {
            let _ = write!(s, ":UNDI:{maj:03}{min:03}");
        }
        s
    }
}

/// Sub-option codes inside option 43 (Intel PXE spec 2.1; unverified).
pub mod sub {
    /// `PXE_DISCOVERY_CONTROL`.
    pub const DISCOVERY_CONTROL: u8 = 6;
    /// `PXE_DISCOVERY_MCAST_ADDR`.
    pub const DISCOVERY_MCAST_ADDR: u8 = 7;
    /// `PXE_BOOT_SERVERS`.
    pub const BOOT_SERVERS: u8 = 8;
    /// `PXE_BOOT_MENU`.
    pub const BOOT_MENU: u8 = 9;
    /// `PXE_MENU_PROMPT`.
    pub const MENU_PROMPT: u8 = 10;
    /// `PXE_MCAST_ADDRS_ALLOC` (kept raw).
    pub const MCAST_ADDRS_ALLOC: u8 = 11;
    /// `PXE_CREDENTIAL_TYPES`.
    pub const CREDENTIAL_TYPES: u8 = 12;
    /// `PXE_BOOT_ITEM`.
    pub const BOOT_ITEM: u8 = 71;
}

/// Bits of `PXE_DISCOVERY_CONTROL` (Intel PXE spec 2.1; unverified).
pub mod discovery {
    /// Disable broadcast discovery.
    pub const NO_BROADCAST: u8 = 1;
    /// Disable multicast discovery.
    pub const NO_MULTICAST: u8 = 2;
    /// Only accept servers listed in `PXE_BOOT_SERVERS`.
    pub const ONLY_LISTED_SERVERS: u8 = 4;
    /// Skip discovery and download the boot file named in the reply.
    pub const USE_BOOTFILE: u8 = 8;
}

/// One `PXE_BOOT_SERVERS` entry: a boot server type and its addresses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BootServer {
    /// Boot server type.
    pub kind: u16,
    /// Server addresses.
    pub addrs: Vec<Ipv4Addr>,
}

/// One `PXE_BOOT_MENU` entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MenuItem {
    /// Boot server type this entry selects.
    pub kind: u16,
    /// Description shown to the user.
    pub desc: Vec<u8>,
}

/// `PXE_MENU_PROMPT`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MenuPrompt {
    /// Seconds before the default is taken; 255 waits forever.
    pub timeout: u8,
    /// Prompt text.
    pub prompt: Vec<u8>,
}

/// `PXE_BOOT_ITEM`: the selected boot server type and layer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BootItem {
    /// Boot server type.
    pub kind: u16,
    /// Boot layer.
    pub layer: u16,
}

/// Decoded contents of option 43 as used by PXE.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PxeVendorOptions {
    /// `PXE_DISCOVERY_CONTROL` bits.
    pub discovery_control: Option<u8>,
    /// `PXE_DISCOVERY_MCAST_ADDR`.
    pub mcast_addr: Option<Ipv4Addr>,
    /// `PXE_BOOT_SERVERS`.
    pub boot_servers: Vec<BootServer>,
    /// `PXE_BOOT_MENU`.
    pub boot_menu: Vec<MenuItem>,
    /// `PXE_MENU_PROMPT`.
    pub menu_prompt: Option<MenuPrompt>,
    /// `PXE_CREDENTIAL_TYPES`.
    pub credential_types: Vec<u32>,
    /// `PXE_BOOT_ITEM`.
    pub boot_item: Option<BootItem>,
    /// Sub-options not interpreted here (including `PXE_MCAST_ADDRS_ALLOC`).
    pub other: Vec<(u8, Vec<u8>)>,
}

fn bad(what: &'static str, len: usize) -> DecodeError {
    DecodeError::BadLength { what, len }
}

impl PxeVendorOptions {
    /// Decode the value of option 43. Repeated sub-options are concatenated
    /// as for top-level options.
    ///
    /// # Errors
    /// A [`DecodeError`] for truncated or mis-sized sub-options.
    pub fn decode(v: &[u8]) -> Result<Self, DecodeError> {
        let mut raw = Options::new();
        parse_area(v, &mut raw)?;
        let mut o = Self::default();
        for (c, d) in raw.iter() {
            match c {
                sub::DISCOVERY_CONTROL => {
                    let [b] = *d else {
                        return Err(bad("PXE_DISCOVERY_CONTROL", d.len()));
                    };
                    o.discovery_control = Some(b);
                }
                sub::DISCOVERY_MCAST_ADDR => {
                    let a: [u8; 4] = d
                        .try_into()
                        .map_err(|_| bad("PXE_DISCOVERY_MCAST_ADDR", d.len()))?;
                    o.mcast_addr = Some(Ipv4Addr::from(a));
                }
                sub::BOOT_SERVERS => {
                    let mut i = 0;
                    while i < d.len() {
                        let hdr = d
                            .get(i..i + 3)
                            .ok_or(DecodeError::Truncated("PXE_BOOT_SERVERS"))?;
                        let kind = u16::from_be_bytes([hdr[0], hdr[1]]);
                        let n = usize::from(hdr[2]);
                        i += 3;
                        let body = d
                            .get(i..i + 4 * n)
                            .ok_or(DecodeError::Truncated("PXE_BOOT_SERVERS"))?;
                        i += 4 * n;
                        let addrs = body
                            .chunks_exact(4)
                            .map(|a| Ipv4Addr::new(a[0], a[1], a[2], a[3]))
                            .collect();
                        o.boot_servers.push(BootServer { kind, addrs });
                    }
                }
                sub::BOOT_MENU => {
                    let mut i = 0;
                    while i < d.len() {
                        let hdr = d
                            .get(i..i + 3)
                            .ok_or(DecodeError::Truncated("PXE_BOOT_MENU"))?;
                        let kind = u16::from_be_bytes([hdr[0], hdr[1]]);
                        let n = usize::from(hdr[2]);
                        i += 3;
                        let desc = d
                            .get(i..i + n)
                            .ok_or(DecodeError::Truncated("PXE_BOOT_MENU"))?
                            .to_vec();
                        i += n;
                        o.boot_menu.push(MenuItem { kind, desc });
                    }
                }
                sub::MENU_PROMPT => {
                    let (&timeout, prompt) = d
                        .split_first()
                        .ok_or(DecodeError::Truncated("PXE_MENU_PROMPT"))?;
                    o.menu_prompt = Some(MenuPrompt {
                        timeout,
                        prompt: prompt.to_vec(),
                    });
                }
                sub::CREDENTIAL_TYPES => {
                    if d.len() % 4 != 0 {
                        return Err(bad("PXE_CREDENTIAL_TYPES", d.len()));
                    }
                    o.credential_types = d
                        .chunks_exact(4)
                        .map(|c| u32::from_be_bytes([c[0], c[1], c[2], c[3]]))
                        .collect();
                }
                sub::BOOT_ITEM => {
                    let [k0, k1, l0, l1] = *d else {
                        return Err(bad("PXE_BOOT_ITEM", d.len()));
                    };
                    o.boot_item = Some(BootItem {
                        kind: u16::from_be_bytes([k0, k1]),
                        layer: u16::from_be_bytes([l0, l1]),
                    });
                }
                other => o.other.push((other, d.to_vec())),
            }
        }
        Ok(o)
    }

    /// Encode to the value of option 43, ending with END. Sub-options are
    /// limited to 255 octets each.
    ///
    /// # Errors
    /// [`EncodeError::ValueTooLong`] if a sub-option would exceed 255 octets.
    pub fn encode(&self) -> Result<Vec<u8>, EncodeError> {
        let mut out = Vec::new();
        let mut put = |c: u8, d: &[u8]| -> Result<(), EncodeError> {
            let len =
                u8::try_from(d.len()).map_err(|_| EncodeError::ValueTooLong("PXE sub-option"))?;
            out.push(c);
            out.push(len);
            out.extend_from_slice(d);
            Ok(())
        };
        if let Some(b) = self.discovery_control {
            put(sub::DISCOVERY_CONTROL, &[b])?;
        }
        if let Some(a) = self.mcast_addr {
            put(sub::DISCOVERY_MCAST_ADDR, &a.octets())?;
        }
        if !self.boot_servers.is_empty() {
            let mut d = Vec::new();
            for s in &self.boot_servers {
                let n = u8::try_from(s.addrs.len())
                    .map_err(|_| EncodeError::ValueTooLong("PXE_BOOT_SERVERS"))?;
                d.extend_from_slice(&s.kind.to_be_bytes());
                d.push(n);
                d.extend(s.addrs.iter().flat_map(std::net::Ipv4Addr::octets));
            }
            put(sub::BOOT_SERVERS, &d)?;
        }
        if !self.boot_menu.is_empty() {
            let mut d = Vec::new();
            for m in &self.boot_menu {
                let n = u8::try_from(m.desc.len())
                    .map_err(|_| EncodeError::ValueTooLong("PXE_BOOT_MENU"))?;
                d.extend_from_slice(&m.kind.to_be_bytes());
                d.push(n);
                d.extend_from_slice(&m.desc);
            }
            put(sub::BOOT_MENU, &d)?;
        }
        if let Some(p) = &self.menu_prompt {
            let mut d = vec![p.timeout];
            d.extend_from_slice(&p.prompt);
            put(sub::MENU_PROMPT, &d)?;
        }
        if !self.credential_types.is_empty() {
            let d: Vec<u8> = self
                .credential_types
                .iter()
                .flat_map(|c| c.to_be_bytes())
                .collect();
            put(sub::CREDENTIAL_TYPES, &d)?;
        }
        if let Some(b) = self.boot_item {
            let mut d = b.kind.to_be_bytes().to_vec();
            d.extend_from_slice(&b.layer.to_be_bytes());
            put(sub::BOOT_ITEM, &d)?;
        }
        for (c, d) in &self.other {
            put(*c, d)?;
        }
        out.push(255);
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn arch_list_rfc4578_values() {
        // RFC 4578 section 2.1: option 93, even length > 0.
        assert_eq!(
            parse_arch_list(&[0, 7, 0, 0]).unwrap(),
            vec![Arch::EFI_X86_64, Arch::INTEL_X86PC]
        );
        assert!(parse_arch_list(&[]).is_err());
        assert!(parse_arch_list(&[0]).is_err());
        assert!(parse_arch_list(&[0, 7, 0]).is_err());
        // Names from the RFC 4578 table, with 7/9 per errata 4624.
        let table = [
            (Arch::INTEL_X86PC, 0u16),
            (Arch::NEC_PC98, 1),
            (Arch::EFI_ITANIUM, 2),
            (Arch::DEC_ALPHA, 3),
            (Arch::ARC_X86, 4),
            (Arch::INTEL_LEAN_CLIENT, 5),
            (Arch::EFI_IA32, 6),
            (Arch::EFI_X86_64, 7),
            (Arch::EFI_XSCALE, 8),
            (Arch::EFI_BC, 9),
        ];
        for (a, n) in table {
            assert_eq!(a.0, n);
        }
        let l = [Arch(7), Arch(0)];
        assert_eq!(parse_arch_list(&encode_arch_list(&l)).unwrap(), l);
    }

    #[test]
    fn ndi_rfc4578_example() {
        // RFC 4578 section 2.2: UNDI revision 2.11 is type 1, M=2, m=11.
        let n = Ndi::parse(&[1, 2, 11]).unwrap();
        assert_eq!((n.kind, n.major, n.minor), (1, 2, 0x0B));
        assert_eq!(n.to_bytes(), [1, 2, 11]);
        for len in [0usize, 1, 2, 4] {
            assert!(Ndi::parse(&vec![0; len]).is_err());
        }
    }

    #[test]
    fn uuid_rfc4578_type_zero_guid() {
        // RFC 4578 section 2.3: type 0 then a 16-octet GUID, length 17.
        let mut v = vec![0u8];
        v.extend(0u8..16);
        let u = ClientUuid::parse(&v).unwrap();
        assert_eq!(u.0[15], 15);
        assert_eq!(u.to_bytes().to_vec(), v);
        v[0] = 1;
        assert!(ClientUuid::parse(&v).is_err());
        assert!(ClientUuid::parse(&v[..16]).is_err());
        assert!(ClientUuid::parse(&[]).is_err());
    }

    #[test]
    fn vendor_class_pxe_and_http() {
        let v = VendorClass::parse(b"PXEClient:Arch:00007:UNDI:003016").unwrap();
        assert_eq!(v.kind, ClientKind::Pxe);
        assert_eq!(v.arch, Some(Arch(7)));
        assert_eq!(v.undi, Some((3, 16)));
        assert_eq!(v.to_client_string(), "PXEClient:Arch:00007:UNDI:003016");
        let h = VendorClass::parse(b"HTTPClient:Arch:00016:UNDI:003001").unwrap();
        assert_eq!(h.kind, ClientKind::Http);
        assert_eq!(h.arch, Some(Arch(16)));
        let bare = VendorClass::parse(b"PXEClient").unwrap();
        assert_eq!((bare.arch, bare.undi), (None, None));
    }

    #[test]
    fn vendor_class_rejects_and_tolerates() {
        assert!(VendorClass::parse(b"").is_none());
        assert!(VendorClass::parse(b"MSFT 5.0").is_none());
        assert!(VendorClass::parse(b"PXEClientX:Arch:00000").is_none());
        assert!(VendorClass::parse(b"pxeclient").is_none());
        // Malformed or overflowing fields become None rather than errors.
        let v = VendorClass::parse(b"PXEClient:Arch:99999:UNDI:00x016").unwrap();
        assert_eq!(v.arch, None); // 99999 > u16::MAX
        assert_eq!(v.undi, None);
        let v = VendorClass::parse(b"PXEClient:Arch:7:UNDI").unwrap();
        assert_eq!((v.arch, v.undi), (None, None));
        let v = VendorClass::parse(b"PXEClient:Arch:00000:Extra:1:UNDI:002001").unwrap();
        assert_eq!((v.arch, v.undi), (Some(Arch(0)), Some((2, 1))));
    }

    #[test]
    fn pxe_vendor_options_hand_built() {
        // Hand-built per the Intel PXE 2.1 layout (unverified source):
        // discovery control = 8; boot servers type 1 -> 192.168.0.9;
        // menu entry type 1 "Linux"; prompt timeout 10 "F8"; END.
        let bytes = [
            6, 1, 8, //
            8, 7, 0, 1, 1, 192, 168, 0, 9, //
            9, 8, 0, 1, 5, b'L', b'i', b'n', b'u', b'x', //
            10, 3, 10, b'F', b'8', //
            255,
        ];
        let o = PxeVendorOptions::decode(&bytes).unwrap();
        assert_eq!(o.discovery_control, Some(discovery::USE_BOOTFILE));
        assert_eq!(
            o.boot_servers,
            vec![BootServer {
                kind: 1,
                addrs: vec![Ipv4Addr::new(192, 168, 0, 9)]
            }]
        );
        assert_eq!(o.boot_menu[0].desc, b"Linux");
        assert_eq!(o.menu_prompt.as_ref().unwrap().timeout, 10);
        assert_eq!(o.encode().unwrap(), bytes);
    }

    #[test]
    fn pxe_vendor_options_round_trip_all() {
        let o = PxeVendorOptions {
            discovery_control: Some(3),
            mcast_addr: Some(Ipv4Addr::new(224, 0, 1, 2)),
            boot_servers: vec![
                BootServer {
                    kind: 0x8001,
                    addrs: vec![Ipv4Addr::new(1, 2, 3, 4), Ipv4Addr::new(5, 6, 7, 8)],
                },
                BootServer {
                    kind: 2,
                    addrs: vec![],
                },
            ],
            boot_menu: vec![
                MenuItem {
                    kind: 1,
                    desc: b"a".to_vec(),
                },
                MenuItem {
                    kind: 2,
                    desc: vec![],
                },
            ],
            menu_prompt: Some(MenuPrompt {
                timeout: 255,
                prompt: b"Press F8".to_vec(),
            }),
            credential_types: vec![1, 0xDEAD_BEEF],
            boot_item: Some(BootItem { kind: 3, layer: 4 }),
            other: vec![(11, vec![1, 2, 3])],
        };
        assert_eq!(PxeVendorOptions::decode(&o.encode().unwrap()).unwrap(), o);
    }

    #[test]
    fn pxe_vendor_options_bad_sizes() {
        for bad in [
            &[6u8, 0][..],
            &[6, 2, 1, 2],
            &[7, 3, 1, 2, 3],
            &[8, 2, 0, 1],          // header short
            &[8, 3, 0, 1, 1],       // claims 1 address, none present
            &[9, 4, 0, 1, 5, b'a'], // desc runs off
            &[10, 0],
            &[12, 3, 0, 0, 0],
            &[71, 3, 0, 0, 0],
            &[6, 5, 1], // option runs off
        ] {
            assert!(PxeVendorOptions::decode(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn pxe_vendor_options_every_truncation_is_safe() {
        let o = PxeVendorOptions {
            discovery_control: Some(8),
            boot_servers: vec![BootServer {
                kind: 1,
                addrs: vec![Ipv4Addr::new(1, 1, 1, 1)],
            }],
            boot_menu: vec![MenuItem {
                kind: 1,
                desc: b"x".to_vec(),
            }],
            menu_prompt: Some(MenuPrompt {
                timeout: 1,
                prompt: b"p".to_vec(),
            }),
            ..Default::default()
        };
        let full = o.encode().unwrap();
        for cut in 0..full.len() {
            let _ = PxeVendorOptions::decode(&full[..cut]);
        }
    }

    #[test]
    fn encode_rejects_oversize_sub_option() {
        let o = PxeVendorOptions {
            menu_prompt: Some(MenuPrompt {
                timeout: 0,
                prompt: vec![b'x'; 255],
            }),
            ..Default::default()
        };
        assert!(o.encode().is_err());
    }
}
