//! Hostile-input tests for the `DHCPv4` codec and the v4 server handlers
//! (ROADMAP `boot.hostile.truncate`, `boot.hostile.alloc`, `boot.hostile.fuzz`).
//!
//! Everything here is deterministic: exhaustive prefixes, exhaustive
//! single-bit flips, every value of a length field, and a seeded xorshift.

#![allow(clippy::assert_is_empty)]

mod common;

use std::net::{Ipv4Addr, SocketAddrV4};

use common::*;
use pxekit_dhcp::error::{DecodeError, EncodeError};
use pxekit_dhcp::pxe::{BootItem, PxeVendorOptions};
use pxekit_dhcp::v4::{
    self, FIXED_LEN, HEADER_LEN, Message, MessageType, Options, ProxyConfig, Received, code,
};

/// Valid inputs: plain, with a vendor blob, with overload, with a split long
/// option, and a BOOTP-only (no cookie) packet.
fn seeds() -> Vec<(&'static str, Vec<u8>)> {
    let plain = pxe_client(MessageType::Discover, 1, 7)
        .encode(1472)
        .unwrap();
    let mut m = pxe_client(MessageType::Request, 2, 0);
    m.options.set_ipv4(code::SERVER_ID, SERVER_IP);
    m.options
        .set_ipv4(code::REQUESTED_IP, Ipv4Addr::new(192, 168, 1, 100));
    let vo = PxeVendorOptions {
        boot_item: Some(BootItem { kind: 1, layer: 0 }),
        discovery_control: Some(3),
        ..Default::default()
    };
    m.options.set(code::VENDOR_SPECIFIC, vo.encode().unwrap());
    let with_vendor = m.encode(1472).unwrap();
    let mut o = pxe_client(MessageType::Inform, 3, 9);
    o.options.set(code::DOMAIN_NAME, vec![b'd'; 100]);
    o.options.set(code::HOST_NAME, vec![b'h'; 40]);
    let overloaded = o.encode(300).unwrap();
    assert!(
        overloaded[44] != 0 || overloaded[108] != 0,
        "seed overloads"
    );
    let mut l = pxe_client(MessageType::Request, 4, 7);
    l.options.set(code::PARAM_REQUEST_LIST, vec![3u8; 600]);
    let long = l.encode(1472).unwrap();
    let mut bootp = pxe_client(MessageType::Discover, 5, 0)
        .encode(1472)
        .unwrap();
    bootp.truncate(HEADER_LEN);
    vec![
        ("plain", plain),
        ("vendor", with_vendor),
        ("overloaded", overloaded),
        ("long", long),
        ("bootp", bootp),
    ]
}

/// The properties every decode result must have, whatever the input.
fn check_decode(data: &[u8]) -> Result<Message, DecodeError> {
    match Message::decode(data) {
        Ok(m) => {
            // Bounded allocation: nothing decoded is bigger than the input.
            let total: usize = m.options.iter().map(|(_, v)| v.len()).sum();
            assert!(
                total <= data.len(),
                "options {total} > input {}",
                data.len()
            );
            assert!(m.options.len() <= 255);
            assert!(m.sname.len() <= 64 && m.file.len() <= 128);
            assert!(m.hw_addr().len() <= 16);
            assert!(m.options.get(code::PAD).is_none() && m.options.get(code::END).is_none());
            assert!(!m.options.contains(code::OVERLOAD), "52 is consumed");
            let _ = m.client_key();
            let _ = m.message_type();
            let _ = m.reply_skeleton();
            Ok(m)
        }
        Err(e) => {
            assert!(
                matches!(
                    e,
                    DecodeError::Truncated(_)
                        | DecodeError::BadOp(_)
                        | DecodeError::BadHlen(_)
                        | DecodeError::OptionTruncated(_)
                        | DecodeError::BadOverload(_)
                        | DecodeError::BadLength { .. }
                ),
                "untyped error {e:?}"
            );
            // Display never panics either.
            let _ = e.to_string();
            Err(e)
        }
    }
}

fn servers() -> Vec<v4::Server> {
    vec![
        full_server(100, 103),
        proxy_server(ProxyConfig {
            answer_http: true,
            menu: None,
        }),
        proxy_server(ProxyConfig {
            answer_http: true,
            menu: Some(v4::MenuConfig {
                boot_server_type: 1,
                menu_text: "m".into(),
                prompt: "p".into(),
                timeout: 1,
            }),
        }),
    ]
}

/// Feed `data` to every server on every port and check the replies.
fn serve(servers: &mut [v4::Server], data: &[u8]) {
    for s in servers.iter_mut() {
        for port in [67u16, 4011, 1] {
            for d in s.handle(&Received {
                data,
                src: SocketAddrV4::new(Ipv4Addr::new(10, 0, 0, 9), 68),
                local_port: port,
                now: 5,
            }) {
                assert!(d.payload.len() <= 1472, "reply over max_reply_len");
                assert!(d.payload.len() >= 300);
                Message::decode(&d.payload).expect("server emitted an undecodable packet");
            }
        }
    }
}

#[test]
fn every_prefix_of_every_seed_is_an_error_or_a_shorter_reading() {
    let mut servers = servers();
    for (name, seed) in seeds() {
        let full = check_decode(&seed);
        for cut in 0..=seed.len() {
            let r = check_decode(&seed[..cut]);
            if cut < HEADER_LEN {
                assert!(
                    matches!(r, Err(DecodeError::Truncated(_))),
                    "{name} cut {cut}"
                );
            }
            serve(&mut servers, &seed[..cut]);
        }
        assert!(full.is_ok(), "{name} decodes whole");
    }
}

#[test]
fn every_single_bit_flip_of_every_seed_is_safe() {
    let mut servers = servers();
    for (_, seed) in seeds() {
        for_each_bit_flip(&seed, |b| {
            let _ = check_decode(b);
            serve(&mut servers, b);
        });
    }
}

#[test]
fn seeded_multi_byte_corruption_is_safe() {
    let mut servers = servers();
    let seeds = seeds();
    let mut rng = Xorshift64(0x9E37_79B9_7F4A_7C15);
    for _ in 0..4000 {
        let mut b = seeds[rng.below(seeds.len())].1.clone();
        for _ in 0..=rng.below(12) {
            let i = rng.below(b.len());
            b[i] = [0, 1, 52, 255, rng.byte()][rng.below(5)];
        }
        let _ = check_decode(&b);
        serve(&mut servers, &b);
    }
}

/// Offsets of each option's length octet in the option area of `buf`.
fn option_len_offsets(buf: &[u8]) -> Vec<usize> {
    let mut at = Vec::new();
    let mut i = FIXED_LEN;
    while i < buf.len() {
        match buf[i] {
            0 => i += 1,
            255 => break,
            _ => {
                at.push(i + 1);
                i += 2 + usize::from(buf[i + 1]);
            }
        }
    }
    at
}

#[test]
fn every_value_of_every_option_length_field_is_safe() {
    let mut servers = servers();
    for (name, seed) in seeds() {
        for off in option_len_offsets(&seed) {
            for lie in 0..=255u8 {
                let mut b = seed.clone();
                b[off] = lie;
                let r = check_decode(&b);
                if let Err(e) = r {
                    // A lie that overruns is reported as an option error or
                    // as the follow-on of a mis-framed option (a bad value).
                    assert!(
                        matches!(
                            e,
                            DecodeError::OptionTruncated(_)
                                | DecodeError::BadOverload(_)
                                | DecodeError::BadLength { .. }
                        ),
                        "{name} off {off} lie {lie}: {e:?}"
                    );
                }
                serve(&mut servers, &b);
            }
        }
    }
}

#[test]
fn option_that_claims_more_than_remains_is_option_truncated() {
    for claimed in 1..=255u8 {
        // One octet of data present, `claimed` (>1) promised.
        let b = raw_v4(&[12, claimed, b'a']);
        let r = Message::decode(&b);
        if claimed == 1 {
            assert_eq!(r.unwrap().options.get(12), Some(&b"a"[..]));
        } else {
            assert_eq!(r.unwrap_err(), DecodeError::OptionTruncated(12));
        }
    }
    // Code at the very end with no length octet.
    assert_eq!(
        Message::decode(&raw_v4(&[12])).unwrap_err(),
        DecodeError::OptionTruncated(12)
    );
}

#[test]
fn header_boundaries_and_every_op_and_hlen() {
    let base = raw_v4(&[]);
    assert!(matches!(
        Message::decode(&base[..HEADER_LEN - 1]),
        Err(DecodeError::Truncated(_))
    ));
    let m = Message::decode(&base[..HEADER_LEN]).unwrap();
    assert!(!m.has_cookie && m.options.is_empty());
    for len in HEADER_LEN..FIXED_LEN {
        let m = Message::decode(&base[..len]).unwrap();
        assert!(!m.has_cookie, "partial cookie at {len}");
    }
    let m = Message::decode(&base).unwrap();
    assert!(m.has_cookie && m.options.is_empty());
    for op in 0..=255u8 {
        let mut b = base.clone();
        b[0] = op;
        assert_eq!(Message::decode(&b).is_ok(), op == 1 || op == 2, "op {op}");
    }
    for hlen in 0..=255u8 {
        let mut b = base.clone();
        b[2] = hlen;
        match Message::decode(&b) {
            Ok(m) => assert!(hlen <= 16 && m.hw_addr().len() == usize::from(hlen)),
            Err(e) => assert!(hlen > 16 && e == DecodeError::BadHlen(hlen)),
        }
    }
    // Every cookie byte matters.
    for i in 236..240 {
        let mut b = base.clone();
        b[i] ^= 1;
        b.extend_from_slice(&[53, 1, 1, 255]);
        let m = Message::decode(&b).unwrap();
        assert!(!m.has_cookie && m.options.is_empty(), "cookie byte {i}");
    }
}

#[test]
fn overload_value_and_length_lies() {
    for v in 0..=255u8 {
        let mut b = raw_v4(&[52, 1, v, 255]);
        // File and sname hold a valid option each.
        b[44..48].copy_from_slice(&[12, 1, b's', 255]);
        b[108..112].copy_from_slice(&[15, 1, b'f', 255]);
        let r = Message::decode(&b);
        match v {
            1..=3 => {
                let m = r.unwrap();
                assert_eq!(m.options.get(15).is_some(), v & 1 != 0, "file, v={v}");
                assert_eq!(m.options.get(12).is_some(), v & 2 != 0, "sname, v={v}");
                assert_eq!(m.file.is_empty(), v & 1 != 0);
                assert_eq!(m.sname.is_empty(), v & 2 != 0);
                assert!(!m.options.contains(52));
            }
            _ => assert_eq!(r.unwrap_err(), DecodeError::BadOverload(v)),
        }
    }
    for len in [0usize, 2, 3, 10, 255] {
        let mut opt = vec![52, u8::try_from(len).unwrap()];
        opt.extend(std::iter::repeat_n(1u8, len));
        opt.push(255);
        let r = Message::decode(&raw_v4(&opt));
        assert_eq!(
            r.unwrap_err(),
            DecodeError::BadLength {
                what: "option overload",
                len
            }
        );
    }
    // Two option 52 pieces concatenate to two octets, which is a length lie.
    assert!(matches!(
        Message::decode(&raw_v4(&[52, 1, 1, 52, 1, 1, 255])),
        Err(DecodeError::BadLength { len: 2, .. })
    ));
}

#[test]
fn overload_loops_do_not_recurse() {
    // file and sname both claim overload again; the decoder reads each area
    // exactly once and ends.
    let mut b = raw_v4(&[52, 1, 3, 255]);
    b[44..48].copy_from_slice(&[52, 1, 3, 255]);
    b[108..112].copy_from_slice(&[52, 1, 3, 255]);
    let m = Message::decode(&b).unwrap();
    assert!(m.options.is_empty());
    // A truncated option inside an overloaded area is an error, not a panic.
    let mut b = raw_v4(&[52, 1, 1, 255]);
    b[108..111].copy_from_slice(&[12, 9, b'x']);
    // The rest of file is zero, so the data is NUL padded, not short: length
    // 9 reads 1 octet and 8 pad zeros.
    assert!(Message::decode(&b).is_ok());
    let mut b = raw_v4(&[52, 1, 1, 255]);
    b[108 + 126..236].copy_from_slice(&[12, 9]);
    assert_eq!(
        Message::decode(&b).unwrap_err(),
        DecodeError::OptionTruncated(12)
    );
    // Every overload area filled with a saturating option stream.
    let mut b = raw_v4(&[52, 1, 3, 255]);
    for area in [44..108, 108..236] {
        let mut i = area.start;
        while i + 2 <= area.end {
            b[i] = 12;
            b[i + 1] = 0;
            i += 2;
        }
    }
    let m = Message::decode(&b).unwrap();
    assert_eq!(m.options.get(12), Some(&b""[..]));
    assert_eq!(m.options.len(), 1);
}

#[test]
fn long_and_concatenated_options_are_bounded_by_the_input() {
    // 250 pieces of 255 octets of one code: concatenated, never more than
    // the datagram carried.
    let mut opts = Vec::new();
    for _ in 0..250 {
        opts.extend_from_slice(&[61, 255]);
        opts.extend(std::iter::repeat_n(7u8, 255));
    }
    opts.push(255);
    let b = raw_v4(&opts);
    assert!(b.len() < 65_507);
    let m = check_decode(&b).unwrap();
    assert_eq!(m.options.get(61).unwrap().len(), 250 * 255);
    assert_eq!(m.options.len(), 1);
    // Pad flood and a million-ish repeated zero-length options.
    let mut opts = vec![0u8; 60_000];
    opts.extend_from_slice(&[53, 1, 1, 255]);
    let m = check_decode(&raw_v4(&opts)).unwrap();
    assert_eq!(m.message_type(), Some(MessageType::Discover));
    let mut opts = Vec::new();
    for _ in 0..30_000 {
        opts.extend_from_slice(&[12, 0]);
    }
    let m = check_decode(&raw_v4(&opts)).unwrap();
    assert_eq!(m.options.get(12), Some(&b""[..]));
    assert_eq!(m.options.len(), 1);
    // Zero-length and maximum-length (255) single options.
    let m = check_decode(&raw_v4(&[12, 0, 255])).unwrap();
    assert_eq!(m.options.get(12), Some(&b""[..]));
    let mut opts = vec![12, 255];
    opts.extend(std::iter::repeat_n(b'x', 255));
    let m = check_decode(&raw_v4(&opts)).unwrap();
    assert_eq!(m.options.get(12).unwrap().len(), 255);
    // Nothing after END is read.
    let m = check_decode(&raw_v4(&[255, 12, 200, 1])).unwrap();
    assert!(m.options.is_empty());
    // A full-size datagram of option 43 pieces survives the PXE decoder.
    let mut opts = Vec::new();
    for _ in 0..200 {
        opts.extend_from_slice(&[43, 255]);
        opts.extend(std::iter::repeat_n(0u8, 255));
    }
    let m = check_decode(&raw_v4(&opts)).unwrap();
    let _ = PxeVendorOptions::decode(m.options.get(43).unwrap());
}

#[test]
fn encode_refuses_oversize_without_panicking() {
    let mut m = Message::new(v4::Op::Reply);
    m.sname = vec![b'a'; 64];
    assert_eq!(
        m.encode(1472).unwrap_err(),
        EncodeError::FieldTooLong("sname")
    );
    m.sname = vec![b'a'; 63];
    assert!(m.encode(1472).is_ok());
    m.file = vec![b'a'; 128];
    assert_eq!(
        m.encode(1472).unwrap_err(),
        EncodeError::FieldTooLong("file")
    );
    m.file = vec![b'a'; 127];
    assert!(m.encode(1472).is_ok());
    for max in [0usize, 1, 239, 240, 299, 300, 301, 576, 1472, 65_535] {
        let mut m = Message::new(v4::Op::Reply);
        m.options.set(12, vec![b'x'; 5000]);
        m.options.set(15, vec![b'y'; 5000]);
        let r = m.encode(max);
        match r {
            Ok(p) => assert!(p.len() <= max.max(300), "max {max}"),
            Err(e) => assert_eq!(e, EncodeError::TooLarge, "max {max}"),
        }
    }
    // An effectively unbounded cap still produces a decodable packet.
    let mut m = Message::new(v4::Op::Reply);
    m.options.set(12, vec![b'x'; 100_000]);
    let p = m.encode(usize::MAX).unwrap();
    assert_eq!(Message::decode(&p).unwrap().options, m.options);
    // PAD and END are not storable.
    let mut o = Options::new();
    o.set(code::PAD, [1]);
    o.set(code::END, [1]);
    assert!(o.is_empty());
}

#[test]
fn big_but_legal_requests_do_not_grow_server_state() {
    let mut s = full_server(100, 103);
    // Distinct clients far past the pool: four offers, then silence.
    let mut offers = 0;
    for n in 0..2000u32 {
        let mut m = client(MessageType::Discover, 1);
        m.chaddr[2..6].copy_from_slice(&n.to_be_bytes());
        if !send_at(&mut s, &m, from(0), 67, 0).is_empty() {
            offers += 1;
        }
    }
    assert_eq!(offers, 4, "pool of four hands out four offers");
}

#[test]
fn oversize_client_identifier_is_refused() {
    // Option 61 may be concatenated (RFC 3396) to 64 KiB; the lease table
    // keeps the identifier twice, so it must be capped before it is stored.
    let mut s = full_server(100, 103);
    let mut m = client(MessageType::Discover, 1);
    m.options.set(code::CLIENT_ID, vec![9u8; 255]);
    assert_eq!(
        send(&mut s, &m).len(),
        1,
        "255 octets is the one-octet maximum"
    );
    for len in [256usize, 1000, 60_000] {
        let mut m = client(MessageType::Discover, 2);
        m.options.set(code::CLIENT_ID, vec![9u8; len]);
        let bytes = m.encode(70_000).unwrap();
        assert!(bytes.len() <= 65_507);
        let r = s.handle(&Received {
            data: &bytes,
            src: from(0),
            local_port: 67,
            now: 0,
        });
        assert!(r.is_empty(), "client id of {len} octets must not be stored");
    }
}

#[test]
fn u16_max_message_size_values_never_overrun_the_stated_cap() {
    let mut s = full_server(100, 103);
    let mut asked = pxe_client(MessageType::Discover, 1, 7);
    for v in (0..=u16::MAX)
        .step_by(7)
        .chain([575, 576, 577, 1472, 65_535])
    {
        asked.options.set(code::MAX_MESSAGE_SIZE, v.to_be_bytes());
        for d in send_at(&mut s, &asked, from(0), 67, 0) {
            assert!(d.payload.len() <= usize::from(v).clamp(576, 1472));
        }
    }
}
