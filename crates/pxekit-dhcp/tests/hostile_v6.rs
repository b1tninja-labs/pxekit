//! Hostile-input tests for the `DHCPv6` codec and server (ROADMAP
//! `boot.hostile.*`, `dhcp6.*`).

#![allow(clippy::assert_is_empty)]

mod common;

use std::net::{Ipv6Addr, SocketAddrV6};

use common::*;
use pxekit_dhcp::error::DecodeError;
use pxekit_dhcp::pxe::Arch;
use pxekit_dhcp::v6::MessageArchExt;
use pxekit_dhcp::v6::{
    self, IaAddr, IaNa, Message, MessageType, Opt, StatusCode, code, parse_bootfile_params,
};

const DUID: [u8; 6] = [0, 3, 0, 1, 2, 3];

fn server() -> v6::Server {
    v6::Server::new(v6::ServerConfig {
        server_duid: DUID.to_vec(),
        boot: v6::V6BootTable {
            rules: vec![(vec![Arch(7)], "tftp://h/f".into())],
            default_url: Some("tftp://h/d".into()),
        },
        params: vec!["a".into(), "bc".into()],
        preference: Some(1),
    })
    .unwrap()
}

fn src() -> SocketAddrV6 {
    SocketAddrV6::new(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1), 546, 0, 2)
}

fn ia_na(iaid: u32) -> Opt {
    Opt::new(
        code::IA_NA,
        IaNa {
            iaid,
            t1: 0,
            t2: 0,
            options: vec![Opt::new(
                code::IAADDR,
                IaAddr {
                    addr: Ipv6Addr::LOCALHOST,
                    preferred: 1,
                    valid: 2,
                    options: vec![Opt::new(
                        code::STATUS_CODE,
                        StatusCode::encode(&StatusCode {
                            status: 0,
                            message: "ok".into(),
                        }),
                    )],
                }
                .encode()
                .unwrap(),
            )],
        }
        .encode()
        .unwrap(),
    )
}

fn seeds() -> Vec<Vec<u8>> {
    let mut a = Message::new(MessageType::Solicit, [1, 2, 3]);
    a.set(code::CLIENTID, [1, 2, 3, 4]);
    a.set_oro(&[59, 60, 61]);
    a.set_client_arch(&[Arch(7)]);
    a.set(code::NII, [1, 3, 16]);
    a.options.push(ia_na(5));
    let mut b = Message::new(MessageType::Request, [4, 5, 6]);
    b.set(code::CLIENTID, [1, 2, 3, 4]);
    b.set(code::SERVERID, DUID);
    b.set_oro(&[59, 60]);
    b.options.push(ia_na(6));
    let mut c = Message::new(MessageType::InformationRequest, [7, 8, 9]);
    c.set_oro(&[59, 60]);
    c.set(code::ELAPSED_TIME, [0, 0]);
    vec![
        a.encode().unwrap(),
        b.encode().unwrap(),
        c.encode().unwrap(),
    ]
}

/// Properties of every decode result.
fn check_decode(data: &[u8]) {
    match Message::decode(data) {
        Ok(m) => {
            // Bounded allocation: one option costs at least four octets.
            assert!(m.options.len() <= data.len() / 4);
            let total: usize = m.options.iter().map(|o| o.data.len()).sum();
            assert!(
                total + 4 * m.options.len() + 4 == data.len(),
                "exact framing"
            );
            assert_eq!(m.encode().as_deref(), Ok(data), "canonical re-encode");
            let _ = m.oro();
            let _ = m.client_arch();
            let _ = m.nii();
            for ia in m.ia_nas() {
                for a in ia.addresses() {
                    let _ = a.encode();
                }
            }
            if let Some(p) = m.get(code::BOOTFILE_PARAM) {
                let _ = parse_bootfile_params(p);
            }
        }
        Err(e) => {
            assert!(
                matches!(
                    e,
                    DecodeError::Truncated(_)
                        | DecodeError::OptionTruncated(_)
                        | DecodeError::Unsupported(_)
                ),
                "untyped {e:?}"
            );
            let _ = e.to_string();
        }
    }
}

fn serve(s: &v6::Server, data: &[u8]) {
    for d in s.handle(data, src()) {
        Message::decode(&d.payload).expect("server emitted a bad packet");
        assert!(
            d.payload.len() <= 65_507,
            "reply cannot be sent as one datagram"
        );
        assert_eq!(d.dst.port(), 546);
    }
}

#[test]
fn every_prefix_of_every_seed() {
    let s = server();
    for seed in seeds() {
        for cut in 0..=seed.len() {
            check_decode(&seed[..cut]);
            serve(&s, &seed[..cut]);
        }
        assert!(Message::decode(&seed).is_ok());
        // Under four octets is a truncated header, always.
        for cut in 0..4 {
            assert!(matches!(
                Message::decode(&seed[..cut]),
                Err(DecodeError::Truncated(_))
            ));
        }
    }
}

#[test]
fn every_single_bit_flip_of_every_seed() {
    let s = server();
    for seed in seeds() {
        for_each_bit_flip(&seed, |b| {
            check_decode(b);
            serve(&s, b);
        });
    }
}

#[test]
fn every_message_type_octet() {
    let s = server();
    for t in 0..=255u8 {
        let b = [t, 1, 2, 3];
        let r = Message::decode(&b);
        assert_eq!(r.is_ok(), (1..=11).contains(&t), "type {t}");
        if !(1..=11).contains(&t) {
            assert_eq!(r.unwrap_err(), DecodeError::Unsupported(t));
        }
        serve(&s, &b);
    }
}

#[test]
fn every_value_of_the_first_option_length_field() {
    let s = server();
    for seed in seeds() {
        // The first option's length octets are at 6..8.
        for lie in 0..=u16::MAX {
            let mut b = seed.clone();
            b[6..8].copy_from_slice(&lie.to_be_bytes());
            check_decode(&b);
            if lie % 251 == 0 {
                serve(&s, &b);
            }
        }
    }
}

#[test]
fn length_lies_in_every_option_and_nested_option() {
    let s = server();
    let seed = &seeds()[0];
    // Walk top-level options and lie about each (all 256 low values and the
    // boundary values of the high octet).
    let mut i = 4;
    let mut offs = Vec::new();
    while i < seed.len() {
        offs.push(i + 2);
        i += 4 + usize::from(u16::from_be_bytes([seed[i + 2], seed[i + 3]]));
    }
    for off in offs {
        for lie in (0..=255u16).chain([256, 0x7FFF, 0x8000, 0xFFFE, 0xFFFF]) {
            let mut b = seed.clone();
            b[off..off + 2].copy_from_slice(&lie.to_be_bytes());
            check_decode(&b);
            serve(&s, &b);
        }
    }
    // Nested: lie inside the IA_NA value and the IAADDR value.
    let ia = IaNa::decode(Message::decode(seed).unwrap().get(code::IA_NA).unwrap()).unwrap();
    let nested = ia.encode().unwrap();
    for off in [12 + 2, 12 + 4 + 24 + 2] {
        for lie in 0..=u16::MAX {
            let mut b = nested.clone();
            b[off..off + 2].copy_from_slice(&lie.to_be_bytes());
            if let Ok(r) = IaNa::decode(&b) {
                for a in r.addresses() {
                    assert!(a.options.len() <= b.len() / 4);
                }
            }
        }
    }
}

#[test]
fn zero_length_and_maximum_length_options() {
    // Zero-length options of every code.
    let mut b = vec![1, 0, 0, 0];
    for c in 0..=u16::MAX {
        b.extend_from_slice(&c.to_be_bytes());
        b.extend_from_slice(&[0, 0]);
    }
    let m = Message::decode(&b).unwrap();
    assert_eq!(m.options.len(), 65_536);
    assert_eq!(m.encode().unwrap(), b);
    // A 65535 octet option inside a datagram of the maximum size (65507).
    let mut b = vec![1, 0, 0, 0, 0, 1, 0xFF, 0xFF];
    b.extend(std::iter::repeat_n(7u8, 65_535));
    let m = Message::decode(&b).unwrap();
    assert_eq!(m.options[0].data.len(), 65_535);
    assert_eq!(m.encode().unwrap(), b);
    // One octet short of that.
    assert!(matches!(
        Message::decode(&b[..b.len() - 1]),
        Err(DecodeError::OptionTruncated(1))
    ));
    // Encoding an option of 65536 octets is refused.
    let mut m = Message::new(MessageType::Solicit, [0; 3]);
    m.set(1, vec![0u8; 65_536]);
    assert!(m.encode().is_err());
    m.set(1, vec![0u8; 65_535]);
    assert!(m.encode().is_ok());
    // The server answers none of it.
    serve(&server(), &b);
}

#[test]
fn broken_relay_messages_and_a_relay_depth_bomb_are_refused_in_constant_time() {
    // RELAY-FORW (12): type, hop-count, link-address, peer-address, then a
    // Relay Message option (9) that wraps the next one.
    let mut inner = {
        let mut m = Message::new(MessageType::Solicit, [1, 2, 3]);
        m.set(code::CLIENTID, [1]);
        m.encode().unwrap()
    };
    for depth in 0..20_000u32 {
        let mut w = vec![12u8, u8::try_from(depth % 32).unwrap()];
        w.extend_from_slice(&[0u8; 32]);
        let Ok(len) = u16::try_from(inner.len()) else {
            break;
        };
        w.extend_from_slice(&[0, 9]);
        w.extend_from_slice(&len.to_be_bytes());
        w.extend_from_slice(&inner);
        inner = w;
    }
    assert!(inner.len() > 60_000, "bomb is large: {}", inner.len());
    assert_eq!(
        Message::decode(&inner).unwrap_err(),
        DecodeError::Unsupported(12)
    );
    assert!(server().handle(&inner, src()).is_empty());
    // RELAY-REPL too, and every prefix of the head.
    for t in [12u8, 13] {
        for cut in 4..40 {
            let mut b = vec![t];
            b.resize(cut, 0);
            assert_eq!(
                Message::decode(&b).unwrap_err(),
                DecodeError::Unsupported(t)
            );
            assert!(server().handle(&b, src()).is_empty());
        }
    }
}

#[test]
fn deeply_nested_ia_options_do_not_recurse() {
    // IA_NA whose option is an IA_NA whose option is ... 5000 deep, built
    // inside-out. The codec reads one level at a time, so this is linear.
    let mut v = vec![0u8; 12];
    for _ in 0..5_000u32 {
        let Ok(len) = u16::try_from(v.len()) else {
            break;
        };
        let mut w = vec![0u8; 12];
        w.extend_from_slice(&code::IA_NA.to_be_bytes());
        w.extend_from_slice(&len.to_be_bytes());
        w.extend_from_slice(&v);
        v = w;
    }
    let ia = IaNa::decode(&v).unwrap();
    assert_eq!(ia.options.len(), 1);
    assert!(ia.addresses().is_empty());
    // The same inside IAADDR.
    let mut a = vec![0u8; 24];
    a.extend_from_slice(&code::IAADDR.to_be_bytes());
    a.extend_from_slice(&[0, 24]);
    a.extend_from_slice(&[0u8; 24]);
    assert_eq!(IaAddr::decode(&a).unwrap().options.len(), 1);
}

#[test]
fn ia_status_and_bootfile_param_parsers_at_every_length() {
    for len in 0..=40usize {
        let v = vec![0u8; len];
        assert_eq!(
            IaNa::decode(&v).is_ok(),
            len >= 12 && (len - 12) % 4 == 0,
            "ia_na {len}"
        );
        assert_eq!(
            IaAddr::decode(&v).is_ok(),
            len >= 24 && (len - 24) % 4 == 0,
            "iaaddr {len}"
        );
        assert_eq!(StatusCode::decode(&v).is_ok(), len >= 2, "status {len}");
    }
    // Parameter lengths that lie.
    for lie in 0..=u16::MAX {
        let mut v = lie.to_be_bytes().to_vec();
        v.extend_from_slice(b"abc");
        let r = parse_bootfile_params(&v);
        assert_eq!(r.is_ok(), lie == 3, "lie {lie}");
    }
    assert!(parse_bootfile_params(&[0]).is_err());
    assert_eq!(parse_bootfile_params(&[]).unwrap(), Vec::<Vec<u8>>::new());
    // Thirty thousand empty parameters are 60 KB in, 30 000 empty vectors out.
    let v = vec![0u8; 60_000];
    assert_eq!(parse_bootfile_params(&v).unwrap().len(), 30_000);
    // Status messages that are not UTF-8 are replaced, never panic.
    let s = StatusCode::decode(&[0, 1, 0xFF, 0xFE, 0xC0]).unwrap();
    assert_eq!(s.status, 1);
    assert!(s.message.contains('\u{FFFD}'));
    // ORO and architecture lists of odd and zero length.
    let mut m = Message::new(MessageType::Solicit, [0; 3]);
    for len in 0..=9usize {
        m.set(code::ORO, vec![0u8; len]);
        assert_eq!(m.oro().is_some(), len % 2 == 0);
        m.set(code::CLIENT_ARCH_TYPE, vec![0u8; len]);
        assert_eq!(m.client_arch().is_ok(), len != 0 && len % 2 == 0);
        m.set(code::NII, vec![0u8; len]);
        assert_eq!(m.nii().is_ok(), len == 3);
    }
}

#[test]
fn seeded_corruption_of_messages_and_server() {
    let s = server();
    let seeds = seeds();
    let mut rng = Xorshift64(0x2545_F491_4F6C_DD1D);
    for _ in 0..6000 {
        let mut b = seeds[rng.below(seeds.len())].clone();
        for _ in 0..=rng.below(10) {
            let i = rng.below(b.len());
            b[i] = [0, 1, 255, rng.byte()][rng.below(4)];
        }
        if rng.below(4) == 0 {
            let n = rng.below(b.len() + 1);
            b.truncate(n);
        }
        check_decode(&b);
        serve(&s, &b);
    }
}

#[test]
fn validation_rules_of_the_server_hold_for_every_message_type() {
    let s = server();
    for t in 0..=255u8 {
        for with_cid in [false, true] {
            for sid in [None, Some(DUID.to_vec()), Some(vec![9, 9])] {
                let mut b = vec![t, 1, 2, 3];
                if with_cid {
                    b.extend_from_slice(&[0, 1, 0, 1, 7]);
                }
                if let Some(sid) = &sid {
                    b.extend_from_slice(&[0, 2, 0, u8::try_from(sid.len()).unwrap()]);
                    b.extend_from_slice(sid);
                }
                let out = s.handle(&b, src());
                let ours = sid.as_deref() == Some(&DUID[..]);
                let expect = match t {
                    1 => with_cid && sid.is_none(),
                    3 => with_cid && ours,
                    11 => sid.is_none() || ours,
                    _ => false,
                };
                assert_eq!(
                    !out.is_empty(),
                    expect,
                    "type {t} cid {with_cid} sid {sid:?}"
                );
            }
        }
    }
}
