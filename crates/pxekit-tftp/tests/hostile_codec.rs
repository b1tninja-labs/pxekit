//! Hostile-input tests for the packet codec: every prefix, every single-bit flip, every
//! opcode, the 512 octet request limit, and strings that lie about their framing.
#![allow(clippy::cast_possible_truncation)]
#![allow(
    clippy::assert_is_empty,
    clippy::similar_names,
    clippy::semicolon_if_nothing_returned,
    clippy::wrong_self_convention,
    clippy::items_after_statements,
    clippy::needless_pass_by_value,
    clippy::manual_assert,
    clippy::unreadable_literal
)] // test code

#[path = "common/hostile_rig.rs"]
mod rig;

use pxekit_tftp::packet::MAX_REQUEST_LEN;
use pxekit_tftp::{DecodeError, EncodeError, ErrorCode, Mode, Options, Packet, Request};
use rig::{Xorshift, iterations};

fn opts(v: &[(&str, &str)]) -> Options {
    let mut o = Options::new();
    for (n, val) in v {
        o.push(n, *val);
    }
    o
}

fn seeds() -> Vec<Packet> {
    let req = |o: &[(&str, &str)]| Request {
        filename: "boot/x64.efi".into(),
        mode: Mode::Octet,
        options: opts(o),
    };
    vec![
        Packet::Rrq(req(&[])),
        Packet::Rrq(req(&[
            ("blksize", "1456"),
            ("tsize", "0"),
            ("windowsize", "8"),
            ("timeout", "3"),
        ])),
        Packet::Wrq(req(&[("tsize", "1000")])),
        Packet::Data {
            block: 7,
            data: vec![1, 2, 3, 4, 5],
        },
        Packet::Data {
            block: 65535,
            data: vec![],
        },
        Packet::Ack { block: 65535 },
        Packet::Error {
            code: ErrorCode::FileNotFound,
            message: "file not found".into(),
        },
        Packet::Oack(opts(&[("blksize", "1456"), ("tsize", "123456")])),
        Packet::Oack(Options::new()),
    ]
}

/// Whatever decodes must re-encode and decode to the same packet (ERROR text is lossy).
fn check_consistent(bytes: &[u8]) {
    if let Ok(p) = Packet::decode(bytes) {
        let enc = p.encode().expect("a decoded packet re-encodes");
        let again = Packet::decode(&enc).expect("a re-encoded packet decodes");
        if !matches!(p, Packet::Error { .. }) {
            assert_eq!(again, p, "{bytes:?}");
        }
    }
}

#[test]
fn every_prefix_of_every_seed_is_an_error_or_a_consistent_shorter_packet() {
    for seed in seeds() {
        let enc = seed.encode().unwrap();
        for n in 0..=enc.len() {
            check_consistent(&enc[..n]);
        }
        // the full packet decodes to itself
        assert_eq!(Packet::decode(&enc).unwrap(), seed);
    }
}

#[test]
fn proper_prefixes_that_cut_a_string_are_refused() {
    // A request cut anywhere inside a string field (so that a NUL is missing) is an error.
    let enc = Packet::Rrq(Request {
        filename: "abc".into(),
        mode: Mode::Octet,
        options: opts(&[("blksize", "1024")]),
    })
    .encode()
    .unwrap();
    for n in 0..enc.len() {
        let r = Packet::decode(&enc[..n]);
        // the strings start at byte 2; a prefix is a valid shorter request only when it ends
        // on a NUL that closes filename, mode, or a complete option pair
        let nuls = enc[2..n.max(2)].iter().copied().filter(|&b| b == 0).count();
        let valid = n > 2 && enc[n - 1] == 0 && nuls >= 2 && nuls % 2 == 0;
        if n < 2 {
            assert_eq!(r, Err(DecodeError::Truncated), "prefix {n}");
        } else if valid {
            assert!(r.is_ok(), "prefix {n}: {r:?}");
        } else {
            assert!(r.is_err(), "prefix {n} decoded: {r:?}");
        }
    }
}

#[test]
fn every_single_bit_flip_of_every_seed_is_safe() {
    for seed in seeds() {
        let enc = seed.encode().unwrap();
        for i in 0..enc.len() {
            for bit in 0..8 {
                let mut m = enc.clone();
                m[i] ^= 1 << bit;
                check_consistent(&m);
            }
        }
    }
}

#[test]
fn random_multi_flips_truncations_and_extensions_are_safe() {
    let mut rng = Xorshift(0xB17F_1195);
    let seeds = seeds();
    for _ in 0..iterations(50_000) {
        let mut b = seeds[rng.below(seeds.len() as u64) as usize]
            .encode()
            .unwrap();
        for _ in 0..=rng.below(5) {
            match rng.below(4) {
                0 if !b.is_empty() => {
                    let i = rng.below(b.len() as u64) as usize;
                    b[i] ^= 1 << rng.below(8);
                }
                1 if !b.is_empty() => {
                    let i = rng.below(b.len() as u64) as usize;
                    b[i] = rng.byte();
                }
                2 => {
                    let n = rng.below(b.len() as u64 + 1) as usize;
                    b.truncate(n);
                }
                _ => {
                    for _ in 0..rng.below(40) {
                        b.push(rng.byte());
                    }
                }
            }
        }
        check_consistent(&b);
    }
}

#[test]
fn only_opcodes_one_to_six_decode() {
    for op in 0..=u16::MAX {
        let mut b = op.to_be_bytes().to_vec();
        b.extend_from_slice(b"a\0octet\0");
        let r = Packet::decode(&b);
        if (1..=6).contains(&op) {
            // some of these are structurally wrong for the opcode, but must not be UnknownOpcode
            assert!(
                !matches!(r, Err(DecodeError::UnknownOpcode(_))),
                "opcode {op}"
            );
        } else {
            assert_eq!(r, Err(DecodeError::UnknownOpcode(op)));
        }
    }
}

#[test]
fn request_length_limit_is_exactly_512() {
    let build = |name_len: usize| {
        let mut b = vec![0, 1];
        b.extend(std::iter::repeat_n(b'a', name_len));
        b.extend_from_slice(b"\0octet\0");
        b
    };
    let fits = 512 - 2 - 7;
    assert_eq!(build(fits).len(), MAX_REQUEST_LEN);
    assert!(Packet::decode(&build(fits)).is_ok());
    assert_eq!(
        Packet::decode(&build(fits + 1)),
        Err(DecodeError::RequestTooLong)
    );
    // a WRQ obeys the same limit, and the limit is checked before parsing
    let mut w = build(fits + 1);
    w[1] = 2;
    assert_eq!(Packet::decode(&w), Err(DecodeError::RequestTooLong));
    // a 64 KiB datagram with a request opcode is refused without being walked
    let mut huge = vec![0u8, 1];
    huge.extend(std::iter::repeat_n(b'x', 65_000));
    assert_eq!(Packet::decode(&huge), Err(DecodeError::RequestTooLong));
    // DATA and OACK are not limited to 512 by this rule
    let mut d = vec![0, 3, 0, 1];
    d.extend(std::iter::repeat_n(0xFFu8, 65_000));
    assert!(matches!(Packet::decode(&d), Ok(Packet::Data { data, .. }) if data.len() == 65_000));
}

#[test]
fn encoder_enforces_the_same_limit_and_refuses_embedded_nul() {
    let long = |n: usize| {
        Packet::Rrq(Request {
            filename: "a".repeat(n),
            mode: Mode::Octet,
            options: Options::new(),
        })
    };
    let fits = 512 - 2 - 7;
    assert_eq!(long(fits).encode().unwrap().len(), 512);
    assert_eq!(long(fits + 1).encode(), Err(EncodeError::RequestTooLong));
    // options count towards it
    let mut o = Options::new();
    o.push("blksize", "1".repeat(500));
    let p = Packet::Wrq(Request {
        filename: "f".into(),
        mode: Mode::Octet,
        options: o,
    });
    assert_eq!(p.encode(), Err(EncodeError::RequestTooLong));
    // NUL in every string field
    let nul = |p: Packet| assert_eq!(p.encode(), Err(EncodeError::EmbeddedNul), "{p:?}");
    nul(Packet::Rrq(Request {
        filename: "a\0b".into(),
        mode: Mode::Octet,
        options: Options::new(),
    }));
    nul(Packet::Rrq(Request {
        filename: "a".into(),
        mode: Mode::Octet,
        options: opts(&[("x\0y", "1")]),
    }));
    nul(Packet::Rrq(Request {
        filename: "a".into(),
        mode: Mode::Octet,
        options: opts(&[("x", "1\0")]),
    }));
    nul(Packet::Oack(opts(&[("x", "\0")])));
    nul(Packet::error(ErrorCode::NotDefined, "a\0b"));
}

#[test]
fn string_framing_lies() {
    // filename not terminated
    assert_eq!(
        Packet::decode(b"\0\x01abc"),
        Err(DecodeError::MissingTerminator)
    );
    // mode not terminated
    assert_eq!(
        Packet::decode(b"\0\x01a\0octet"),
        Err(DecodeError::MissingTerminator)
    );
    // mode with an embedded NUL splits: "oct" is not a mode
    assert_eq!(
        Packet::decode(b"\0\x01a\0oct\0et\0"),
        Err(DecodeError::UnknownMode)
    );
    // empty mode
    assert_eq!(
        Packet::decode(b"\0\x01a\0\0"),
        Err(DecodeError::UnknownMode)
    );
    // mode with whitespace, prefix, suffix
    for m in [
        "octet ",
        " octet",
        "octets",
        "oct",
        "netascii\r",
        "OCTET\u{0}x",
    ] {
        let mut b = b"\0\x01a\0".to_vec();
        b.extend_from_slice(m.as_bytes());
        b.push(0);
        assert!(Packet::decode(&b).is_err(), "{m:?}");
    }
    // mode case variants are accepted
    for m in ["OCTET", "OcTeT", "NetAscii", "MAIL"] {
        let mut b = b"\0\x01a\0".to_vec();
        b.extend_from_slice(m.as_bytes());
        b.push(0);
        assert!(Packet::decode(&b).is_ok(), "{m:?}");
    }
    // option name without a value
    assert_eq!(
        Packet::decode(b"\0\x01a\0octet\0blksize\0"),
        Err(DecodeError::MissingTerminator)
    );
    // empty option name
    assert_eq!(
        Packet::decode(b"\0\x01a\0octet\0\x001\0"),
        Err(DecodeError::EmptyOptionName)
    );
    // empty option value is syntactically fine (policy decides)
    assert!(Packet::decode(b"\0\x01a\0octet\0blksize\0\0").is_ok());
    // trailing garbage after the options
    assert_eq!(
        Packet::decode(b"\0\x01a\0octet\0blksize\x001024\0junk"),
        Err(DecodeError::MissingTerminator)
    );
    // invalid UTF-8 in filename, option name, option value
    assert_eq!(
        Packet::decode(b"\0\x01\xff\0octet\0"),
        Err(DecodeError::InvalidUtf8)
    );
    assert_eq!(
        Packet::decode(b"\0\x01a\0octet\0\xc3\x28\x001\0"),
        Err(DecodeError::InvalidUtf8)
    );
    assert_eq!(
        Packet::decode(b"\0\x01a\0octet\0x\0\xe2\x82\0"),
        Err(DecodeError::InvalidUtf8)
    );
    // an empty filename decodes (the sandbox refuses it, not the codec)
    assert!(
        matches!(Packet::decode(b"\0\x01\0octet\0"), Ok(Packet::Rrq(r)) if r.filename.is_empty())
    );
    // duplicate option names, any case, and exactly where they are
    assert_eq!(
        Packet::decode(b"\0\x01a\0octet\0blksize\x00512\0BLKSIZE\x00256\0"),
        Err(DecodeError::DuplicateOption("blksize".into()))
    );
    assert_eq!(
        Packet::decode(
            b"\0\x06tsize\0"
                .iter()
                .chain(b"1\0TSize\0")
                .copied()
                .chain(*b"2\0")
                .collect::<Vec<_>>()
                .as_slice()
        ),
        Err(DecodeError::DuplicateOption("tsize".into()))
    );
    // many distinct options are bounded by the 512 octet limit, not by a count
    let mut b = b"\0\x01a\0octet\0".to_vec();
    let mut n = 0;
    while b.len() < 500 {
        b.extend_from_slice(format!("o{n}\0v\0").as_bytes());
        n += 1;
    }
    match Packet::decode(&b) {
        Ok(Packet::Rrq(r)) => assert_eq!(r.options.len(), n),
        other => panic!("{other:?}"),
    }
}

#[test]
fn fixed_size_packets_have_exact_lengths() {
    for n in 0..12 {
        let mut ack = vec![0u8, 4];
        ack.extend(std::iter::repeat_n(7u8, n));
        let r = Packet::decode(&ack);
        match n {
            2 => assert_eq!(r, Ok(Packet::Ack { block: 0x0707 })),
            0 | 1 => assert_eq!(r, Err(DecodeError::Truncated)),
            _ => assert_eq!(r, Err(DecodeError::BadAckLength)),
        }
    }
    for n in 0..4 {
        let mut d = vec![0u8, 3];
        d.extend(std::iter::repeat_n(1u8, n));
        let r = Packet::decode(&d);
        assert_eq!(r.is_ok(), n >= 2, "DATA with {n} bytes after the opcode");
        let mut e = vec![0u8, 5];
        e.extend(std::iter::repeat_n(1u8, n));
        assert_eq!(Packet::decode(&e).is_ok(), n >= 2, "ERROR with {n} bytes");
    }
    // ERROR: message without NUL, with invalid UTF-8, with an embedded early NUL, empty
    assert!(
        matches!(Packet::decode(b"\0\x05\0\x01no nul"), Ok(Packet::Error { message, .. }) if message == "no nul")
    );
    assert!(matches!(
        Packet::decode(b"\0\x05\0\x01\xff\xfe\0"),
        Ok(Packet::Error { .. })
    ));
    assert!(
        matches!(Packet::decode(b"\0\x05\0\x01ab\0cd\0"), Ok(Packet::Error { message, .. }) if message == "ab")
    );
    assert!(matches!(
        Packet::decode(b"\0\x05\xff\xff\0"),
        Ok(Packet::Error {
            code: ErrorCode::Other(65535),
            ..
        })
    ));
}

#[test]
fn a_decoded_error_message_is_a_courtesy_not_a_vector() {
    // A hostile ERROR message may be huge and arbitrary; decoding allocates in proportion to it
    // (bounded by the datagram) and the Display of the error path stays safe.
    let mut b = vec![0u8, 5, 0, 0];
    b.extend(std::iter::repeat_n(b'A', 60_000));
    match Packet::decode(&b) {
        Ok(Packet::Error { message, .. }) => assert_eq!(message.len(), 60_000),
        other => panic!("{other:?}"),
    }
}
