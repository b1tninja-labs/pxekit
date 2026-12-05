//! Hostile-input tests for the PXE parsers: option 43 sub-options and the
//! option 60, 93, 94 and 97 values (ROADMAP `boot.hostile.*`, `pxe.*`).

mod common;

use std::net::Ipv4Addr;

use common::*;
use pxekit_dhcp::error::{DecodeError, EncodeError};
use pxekit_dhcp::pxe::{
    Arch, BootItem, BootServer, ClientKind, ClientUuid, MenuItem, MenuPrompt, Ndi,
    PxeVendorOptions, VendorClass, encode_arch_list, parse_arch_list, sub,
};

fn full_vendor() -> PxeVendorOptions {
    PxeVendorOptions {
        discovery_control: Some(3),
        mcast_addr: Some(Ipv4Addr::new(224, 0, 1, 2)),
        boot_servers: vec![
            BootServer {
                kind: 1,
                addrs: vec![SERVER_IP, SERVER_IP],
            },
            BootServer {
                kind: 2,
                addrs: vec![],
            },
        ],
        boot_menu: vec![MenuItem {
            kind: 1,
            desc: b"abc".to_vec(),
        }],
        menu_prompt: Some(MenuPrompt {
            timeout: 2,
            prompt: b"go".to_vec(),
        }),
        credential_types: vec![1, 2],
        boot_item: Some(BootItem { kind: 1, layer: 2 }),
        other: vec![
            (11, vec![1; 8]),
            (1, vec![1; 4]),
            (2, vec![1; 2]),
            (4, vec![1]),
        ],
    }
}

fn check43(v: &[u8]) {
    match PxeVendorOptions::decode(v) {
        Ok(o) => {
            // Bounded: no collection is larger than the input could hold.
            assert!(o.boot_servers.len() <= v.len() / 3 + 1);
            assert!(o.boot_menu.len() <= v.len() / 4 + 1);
            assert!(o.credential_types.len() <= v.len() / 4 + 1);
            let addrs: usize = o.boot_servers.iter().map(|s| s.addrs.len()).sum();
            assert!(addrs * 4 <= v.len());
            let other: usize = o.other.iter().map(|(_, d)| d.len()).sum();
            assert!(other <= v.len());
            if let Ok(enc) = o.encode() {
                assert_eq!(PxeVendorOptions::decode(&enc).as_ref(), Ok(&o));
            }
        }
        Err(e) => {
            assert!(
                matches!(
                    e,
                    DecodeError::Truncated(_)
                        | DecodeError::OptionTruncated(_)
                        | DecodeError::BadLength { .. }
                        | DecodeError::InvalidValue(_)
                ),
                "{e:?}"
            );
            let _ = e.to_string();
        }
    }
}

#[test]
fn option_43_every_prefix_is_safe_and_mid_sub_option_cuts_are_errors() {
    let enc = full_vendor().encode().unwrap();
    assert!(PxeVendorOptions::decode(&enc).is_ok());
    for cut in 0..=enc.len() {
        check43(&enc[..cut]);
    }
    // Without END, a cut at a sub-option boundary is a shorter reading.
    let two = [6u8, 1, 3, 71, 4, 0, 1, 0, 0];
    let mut boundary_ok = 0;
    for cut in 0..=two.len() {
        let r = PxeVendorOptions::decode(&two[..cut]);
        if matches!(cut, 0 | 3 | 9) {
            assert!(r.is_ok(), "cut {cut}");
            boundary_ok += 1;
        } else {
            assert!(r.is_err(), "cut {cut}");
        }
    }
    assert_eq!(boundary_ok, 3);
}

#[test]
fn option_43_every_single_bit_flip_is_safe() {
    for_each_bit_flip(&full_vendor().encode().unwrap(), check43);
}

#[test]
fn option_43_every_value_of_every_sub_option_length_is_safe() {
    let enc = full_vendor().encode().unwrap();
    let mut i = 0;
    let mut offs = Vec::new();
    while enc[i] != 255 {
        offs.push(i + 1);
        i += 2 + usize::from(enc[i + 1]);
    }
    assert!(offs.len() >= 10);
    for off in offs {
        for lie in 0..=255u8 {
            let mut b = enc.clone();
            b[off] = lie;
            check43(&b);
        }
    }
}

#[test]
fn option_43_inner_length_lies_inside_boot_servers_and_menu() {
    // BOOT_SERVERS: type(2) count(1) then count addresses. Every count value
    // against a body that holds exactly one address.
    for n in 0..=255u8 {
        let mut body = vec![0, 1, n];
        body.extend_from_slice(&[10, 0, 0, 1]);
        let mut v = vec![sub::BOOT_SERVERS, u8::try_from(body.len()).unwrap()];
        v.extend_from_slice(&body);
        let r = PxeVendorOptions::decode(&v);
        match n {
            1 => assert_eq!(r.unwrap().boot_servers[0].addrs.len(), 1),
            _ => assert_eq!(
                r.unwrap_err(),
                DecodeError::Truncated("PXE_BOOT_SERVERS"),
                "count {n}"
            ),
        }
    }
    // BOOT_MENU: every desclen against a three octet description.
    for n in 0..=255u8 {
        let mut body = vec![0, 1, n];
        body.extend_from_slice(b"abc");
        let mut v = vec![sub::BOOT_MENU, u8::try_from(body.len()).unwrap()];
        v.extend_from_slice(&body);
        let r = PxeVendorOptions::decode(&v);
        match n {
            0 => assert_eq!(
                r.unwrap_err(),
                DecodeError::InvalidValue("PXE_BOOT_MENU description")
            ),
            3 => assert_eq!(r.unwrap().boot_menu[0].desc, b"abc"),
            _ => assert!(r.is_err(), "desclen {n}"),
        }
    }
    // Trailing partial header after a good entry.
    for extra in 1..3 {
        let mut body = vec![0, 1, 1, b'a'];
        body.extend(std::iter::repeat_n(0u8, extra));
        let mut v = vec![sub::BOOT_MENU, u8::try_from(body.len()).unwrap()];
        v.extend_from_slice(&body);
        assert!(PxeVendorOptions::decode(&v).is_err());
    }
}

#[test]
fn option_43_fixed_size_sub_options_reject_every_wrong_length() {
    let fixed: [(u8, usize); 9] = [
        (sub::MTFTP_IP, 4),
        (sub::MTFTP_CPORT, 2),
        (sub::MTFTP_SPORT, 2),
        (sub::MTFTP_TMOUT, 1),
        (sub::MTFTP_DELAY, 1),
        (sub::DISCOVERY_CONTROL, 1),
        (sub::DISCOVERY_MCAST_ADDR, 4),
        (sub::BOOT_ITEM, 4),
        (sub::MCAST_ADDRS_ALLOC, 8),
    ];
    for (code, want) in fixed {
        for len in 0..=255usize {
            let mut v = vec![code, u8::try_from(len).unwrap()];
            v.extend(std::iter::repeat_n(0u8, len));
            let r = PxeVendorOptions::decode(&v);
            assert_eq!(r.is_ok(), len == want, "sub-option {code} len {len}");
        }
    }
    // Credential types: multiples of four only.
    for len in 0..=255usize {
        let mut v = vec![sub::CREDENTIAL_TYPES, u8::try_from(len).unwrap()];
        v.extend(std::iter::repeat_n(0u8, len));
        assert_eq!(
            PxeVendorOptions::decode(&v).is_ok(),
            len % 4 == 0,
            "len {len}"
        );
    }
    // Menu prompt needs at least the timeout octet.
    assert!(PxeVendorOptions::decode(&[sub::MENU_PROMPT, 0]).is_err());
    assert!(PxeVendorOptions::decode(&[sub::MENU_PROMPT, 1, 255]).is_ok());
}

#[test]
fn option_43_repeated_and_unknown_sub_options_are_bounded() {
    // The same sub-option repeated is concatenated (RFC 3396 style) and so
    // changes its length: two PXE_BOOT_ITEM pieces are eight octets.
    let v = [71u8, 4, 0, 1, 0, 0, 71, 4, 0, 1, 0, 0, 255];
    assert!(PxeVendorOptions::decode(&v).is_err());
    // Credential types split across pieces still land on a multiple of four.
    let v = [12u8, 2, 0, 0, 12, 2, 0, 7, 255];
    assert_eq!(
        PxeVendorOptions::decode(&v).unwrap().credential_types,
        vec![7]
    );
    // 200 unknown sub-options of 255 octets: bounded by the input.
    let mut v = Vec::new();
    for c in 100..200u8 {
        v.extend_from_slice(&[c, 255]);
        v.extend(std::iter::repeat_n(c, 255));
    }
    v.push(255);
    let o = PxeVendorOptions::decode(&v).unwrap();
    assert_eq!(o.other.len(), 100);
    assert!(o.other.iter().map(|(_, d)| d.len()).sum::<usize>() <= v.len());
    // 64 KiB of PAD and a lone END.
    let mut v = vec![0u8; 65_000];
    v.push(255);
    assert_eq!(
        PxeVendorOptions::decode(&v).unwrap(),
        PxeVendorOptions::default()
    );
    // A nested option 43 inside option 43 is an unknown sub-option, never
    // parsed again, so a depth bomb costs nothing extra.
    let mut inner = vec![255u8];
    for _ in 0..200 {
        let mut next = vec![43u8, u8::try_from(inner.len()).unwrap_or(255)];
        next.extend_from_slice(&inner[..inner.len().min(255)]);
        next.push(255);
        inner = next;
        inner.truncate(255);
    }
    check43(&inner);
}

#[test]
fn option_43_encode_refuses_what_does_not_fit() {
    let big = PxeVendorOptions {
        boot_menu: vec![MenuItem {
            kind: 1,
            desc: vec![b'x'; 256],
        }],
        ..Default::default()
    };
    assert!(big.encode().is_err());
    let many = PxeVendorOptions {
        boot_servers: vec![BootServer {
            kind: 1,
            addrs: vec![SERVER_IP; 256],
        }],
        ..Default::default()
    };
    assert_eq!(
        many.encode().unwrap_err(),
        EncodeError::ValueTooLong("PXE_BOOT_SERVERS")
    );
    // 255 addresses is 1020 octets: more than one sub-option can carry.
    let many = PxeVendorOptions {
        boot_servers: vec![BootServer {
            kind: 1,
            addrs: vec![SERVER_IP; 255],
        }],
        ..Default::default()
    };
    assert!(many.encode().is_err());
    let one = PxeVendorOptions {
        boot_servers: vec![BootServer {
            kind: 1,
            addrs: vec![SERVER_IP; 62],
        }],
        ..Default::default()
    };
    assert!(one.encode().is_ok(), "3 + 62*4 = 251 octets fits");
    let one = PxeVendorOptions {
        boot_servers: vec![BootServer {
            kind: 1,
            addrs: vec![SERVER_IP; 63],
        }],
        ..Default::default()
    };
    assert!(one.encode().is_ok(), "3 + 63*4 = 255 fits exactly");
    let one = PxeVendorOptions {
        boot_servers: vec![BootServer {
            kind: 1,
            addrs: vec![SERVER_IP; 64],
        }],
        ..Default::default()
    };
    assert!(one.encode().is_err(), "3 + 64*4 = 259 does not");
    for reserved in 1..=255u8 {
        let r = PxeVendorOptions {
            discovery_control: Some(reserved),
            ..Default::default()
        }
        .encode();
        assert_eq!(r.is_ok(), reserved & 0xF0 == 0, "control {reserved:#x}");
    }
    let empty_desc = PxeVendorOptions {
        boot_menu: vec![MenuItem {
            kind: 1,
            desc: vec![],
        }],
        ..Default::default()
    };
    assert!(empty_desc.encode().is_err());
}

#[test]
fn arch_ndi_uuid_values_of_every_length_are_typed_errors() {
    for len in 0..=600usize {
        let v = vec![0u8; len];
        let a = parse_arch_list(&v);
        assert_eq!(a.is_ok(), len != 0 && len % 2 == 0, "arch {len}");
        if let Ok(l) = a {
            assert_eq!(l.len(), len / 2);
            assert_eq!(encode_arch_list(&l), v);
        }
        assert_eq!(Ndi::parse(&v).is_ok(), len == 3, "ndi {len}");
        assert_eq!(ClientUuid::parse(&v).is_ok(), len == 17, "uuid {len}");
    }
    for t in 0..=255u8 {
        let mut v = vec![t; 17];
        v[1..].fill(0xEE);
        let r = ClientUuid::parse(&v);
        assert_eq!(r.is_ok(), t == 0, "uuid type {t}");
        if t != 0 {
            assert_eq!(
                r.unwrap_err(),
                DecodeError::InvalidValue("client machine identifier type")
            );
        }
    }
    // Largest option 93 a datagram can carry.
    let big = vec![0u8; 65_000];
    assert_eq!(parse_arch_list(&big).unwrap().len(), 32_500);
}

fn check60(v: &[u8]) {
    if let Some(vc) = VendorClass::parse(v) {
        let s = vc.to_client_string();
        assert_eq!(VendorClass::parse(s.as_bytes()), Some(vc));
        assert!(s.len() <= 33, "32 for PXEClient, 33 for HTTPClient");
    }
}

#[test]
fn option_60_prefixes_flips_and_long_inputs_are_safe() {
    let seeds: [&[u8]; 4] = [
        b"PXEClient:Arch:00007:UNDI:003016",
        b"HTTPClient:Arch:00016:UNDI:003001",
        b"PXEClient",
        b"HTTPClient:Arch:0016:UNDI:003001",
    ];
    for seed in seeds {
        for cut in 0..=seed.len() {
            check60(&seed[..cut]);
        }
        for_each_bit_flip(seed, check60);
    }
    // Whole-first-field rule: any trailing octet breaks the class.
    for c in 0..=255u8 {
        let mut v = b"PXEClient".to_vec();
        v.push(c);
        let r = VendorClass::parse(&v);
        assert_eq!(r.is_some(), c == b':', "trailing {c}");
        // ...except a colon, which starts the next field.
        let mut v = b"PXEClient:".to_vec();
        v.push(c);
        assert_eq!(
            VendorClass::parse(&v).map(|x| x.kind),
            Some(ClientKind::Pxe)
        );
    }
    // 64 KiB of colons and of overlong digit runs: no allocation beyond the
    // split iterator, no overflow in the digit accumulator.
    let mut v = b"PXEClient".to_vec();
    v.extend(std::iter::repeat_n(b':', 65_000));
    assert!(VendorClass::parse(&v).is_some());
    let mut v = b"PXEClient:Arch:".to_vec();
    v.extend(std::iter::repeat_n(b'9', 65_000));
    assert_eq!(VendorClass::parse(&v).unwrap().arch, None);
    let mut v = b"PXEClient:UNDI:".to_vec();
    v.extend(std::iter::repeat_n(b'9', 65_000));
    assert_eq!(VendorClass::parse(&v).unwrap().undi, None);
    // Digit-width boundaries: five digits for PXE, four or five for HTTP.
    for (class, digits, ok) in [
        ("PXEClient", "0000", false),
        ("PXEClient", "00007", true),
        ("PXEClient", "000007", false),
        ("HTTPClient", "000", false),
        ("HTTPClient", "0016", true),
        ("HTTPClient", "00016", true),
        ("HTTPClient", "000016", false),
    ] {
        let v = VendorClass::parse(format!("{class}:Arch:{digits}").as_bytes()).unwrap();
        assert_eq!(v.arch.is_some(), ok, "{class} {digits}");
    }
    // UNDI: six digits; 256 in either half is out of range, 255 is not.
    for (digits, want) in [
        ("255255", Some((255, 255))),
        ("256000", None),
        ("000256", None),
        ("00001", None),
        ("0000001", None),
        ("000000", Some((0, 0))),
    ] {
        let v = VendorClass::parse(format!("PXEClient:UNDI:{digits}").as_bytes()).unwrap();
        assert_eq!(v.undi, want, "{digits}");
    }
    // Arch 65535 fits, 65536 does not.
    let a = VendorClass::parse(b"PXEClient:Arch:65535").unwrap().arch;
    assert_eq!(a, Some(Arch(65_535)));
    assert_eq!(
        VendorClass::parse(b"PXEClient:Arch:65536").unwrap().arch,
        None
    );
}

#[test]
fn seeded_corruption_of_every_pxe_parser() {
    let seed = full_vendor().encode().unwrap();
    let mut rng = Xorshift64(0xD1B5_4A32_D192_ED03);
    for _ in 0..5000 {
        let mut b = seed.clone();
        for _ in 0..=rng.below(8) {
            let i = rng.below(b.len());
            b[i] = [0, 1, 4, 255, rng.byte()][rng.below(5)];
        }
        check43(&b);
        check60(&b);
        let _ = parse_arch_list(&b);
        let _ = Ndi::parse(&b);
        let _ = ClientUuid::parse(&b);
    }
}
