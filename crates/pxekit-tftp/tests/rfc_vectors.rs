//! Hand-built packets taken from the RFC examples, plus codec edge cases.
#![allow(
    clippy::cast_possible_truncation,
    clippy::assert_is_empty,
    clippy::field_reassign_with_default,
    clippy::too_many_lines,
    clippy::unnecessary_wraps
)] // test code: seeded generators and fixtures cast and assign freely

use pxekit_tftp::{DecodeError, ErrorCode, Mode, Options, Packet, Request};

fn rrq(name: &str, mode: Mode, opts: &[(&str, &str)]) -> Packet {
    let mut options = Options::new();
    for (n, v) in opts {
        options.push(n, *v);
    }
    Packet::Rrq(Request {
        filename: name.into(),
        mode,
        options,
    })
}

fn both(bytes: &[u8], p: &Packet) {
    assert_eq!(&Packet::decode(bytes).unwrap(), p);
    assert_eq!(&p.encode().unwrap(), bytes);
}

/// RFC 1350 section 5 / Appendix I formats.
#[test]
fn rfc1350_formats() {
    both(b"\x00\x01foo\x00octet\x00", &rrq("foo", Mode::Octet, &[]));
    both(
        b"\x00\x02foo\x00octet\x00",
        &Packet::Wrq(Request {
            filename: "foo".into(),
            mode: Mode::Octet,
            options: Options::new(),
        }),
    );
    both(
        b"\x00\x03\x00\x01abc",
        &Packet::Data {
            block: 1,
            data: b"abc".to_vec(),
        },
    );
    both(
        b"\x00\x03\xff\xff",
        &Packet::Data {
            block: 65535,
            data: vec![],
        },
    );
    both(b"\x00\x04\x00\x00", &Packet::Ack { block: 0 });
    both(
        b"\x00\x05\x00\x01file not found\x00",
        &Packet::error(ErrorCode::FileNotFound, "file not found"),
    );
}

/// RFC 1350 section 5: mode is matched case-insensitively.
#[test]
fn mode_is_case_insensitive() {
    for m in ["octet", "OCTET", "OcTeT"] {
        let b = format!("\x00\x01f\x00{m}\x00");
        assert!(matches!(
            Packet::decode(b.as_bytes()),
            Ok(Packet::Rrq(Request {
                mode: Mode::Octet,
                ..
            }))
        ));
    }
    assert!(matches!(
        Packet::decode(b"\x00\x01f\x00NetAscii\x00"),
        Ok(Packet::Rrq(Request {
            mode: Mode::Netascii,
            ..
        }))
    ));
    assert!(matches!(
        Packet::decode(b"\x00\x01f\x00MAIL\x00"),
        Ok(Packet::Rrq(Request {
            mode: Mode::Mail,
            ..
        }))
    ));
    assert_eq!(
        Packet::decode(b"\x00\x01f\x00binary\x00"),
        Err(DecodeError::UnknownMode)
    );
}

/// RFC 1350 Appendix I error codes 0..=7 and RFC 2347 code 8.
#[test]
fn error_code_values() {
    let all = [
        (0, ErrorCode::NotDefined),
        (1, ErrorCode::FileNotFound),
        (2, ErrorCode::AccessViolation),
        (3, ErrorCode::DiskFull),
        (4, ErrorCode::IllegalOperation),
        (5, ErrorCode::UnknownTid),
        (6, ErrorCode::FileExists),
        (7, ErrorCode::NoSuchUser),
        (8, ErrorCode::OptionNegotiation),
        (9, ErrorCode::Other(9)),
    ];
    for (n, c) in all {
        assert_eq!(c.to_u16(), n);
        assert_eq!(ErrorCode::from_u16(n), c);
    }
}

/// RFC 2347 Examples: read request with blksize, and its OACK.
#[test]
fn rfc2347_read_example() {
    both(
        b"\x00\x01foofile\x00octet\x00blksize\x001432\x00",
        &rrq("foofile", Mode::Octet, &[("blksize", "1432")]),
    );
    both(
        b"\x00\x06blksize\x001432\x00",
        &Packet::Oack({
            let mut o = Options::new();
            o.push("blksize", "1432");
            o
        }),
    );
    both(b"\x00\x04\x00\x00", &Packet::Ack { block: 0 });
}

/// RFC 2347 Examples: write request (the example labels it RRQ; verified erratum 1258
/// corrects the label to WRQ - the opcode 2 on the wire is right).
#[test]
fn rfc2347_write_example() {
    let w = Packet::decode(b"\x00\x02barfile\x00octet\x00blksize\x002048\x00").unwrap();
    assert!(matches!(&w, Packet::Wrq(r) if r.options.get("blksize") == Some("2048")));
}

/// RFC 2348 example: foobar, octet, blksize 1428.
#[test]
fn rfc2348_example() {
    both(
        b"\x00\x01foobar\x00octet\x00blksize\x001428\x00",
        &rrq("foobar", Mode::Octet, &[("blksize", "1428")]),
    );
}

/// RFC 2349 examples: timeout 1 on a read, tsize 673312 on a write.
#[test]
fn rfc2349_examples() {
    both(
        b"\x00\x01foobar\x00octet\x00timeout\x001\x00",
        &rrq("foobar", Mode::Octet, &[("timeout", "1")]),
    );
    let w = Packet::decode(b"\x00\x02foobar\x00octet\x00tsize\x00673312\x00").unwrap();
    assert!(matches!(&w, Packet::Wrq(r) if r.options.get("tsize") == Some("673312")));
}

/// RFC 7440 section 3 example: foobar, octet, windowsize 16.
#[test]
fn rfc7440_example() {
    both(
        b"\x00\x01foobar\x00octet\x00windowsize\x0016\x00",
        &rrq("foobar", Mode::Octet, &[("windowsize", "16")]),
    );
}

/// RFC 2347: option names are case-insensitive and may appear in any order.
#[test]
fn option_names_case_insensitive_any_order() {
    let p = Packet::decode(b"\x00\x01f\x00octet\x00TSIZE\x000\x00BlkSize\x00512\x00").unwrap();
    let Packet::Rrq(r) = p else { panic!() };
    assert_eq!(r.options.get("blksize"), Some("512"));
    assert_eq!(r.options.get("TSize"), Some("0"));
    let names: Vec<_> = r.options.iter().map(|(n, _)| n).collect();
    assert_eq!(names, ["tsize", "blksize"]);
}

/// RFC 2347: "an option may only be specified once".
#[test]
fn duplicate_option_rejected_case_insensitively() {
    assert_eq!(
        Packet::decode(b"\x00\x01f\x00octet\x00blksize\x008\x00BLKSIZE\x0016\x00"),
        Err(DecodeError::DuplicateOption("blksize".into()))
    );
}

#[test]
fn malformed_inputs() {
    let cases: &[(&[u8], DecodeError)] = &[
        (b"", DecodeError::Truncated),
        (b"\x00", DecodeError::Truncated),
        (b"\x00\x00\x00\x00", DecodeError::UnknownOpcode(0)),
        (b"\x00\x07x", DecodeError::UnknownOpcode(7)),
        (b"\xff\xff", DecodeError::UnknownOpcode(65535)),
        (b"\x00\x01", DecodeError::MissingTerminator),
        (b"\x00\x01name", DecodeError::MissingTerminator),
        (b"\x00\x01name\x00octet", DecodeError::MissingTerminator),
        (
            b"\x00\x01name\x00octet\x00blksize",
            DecodeError::MissingTerminator,
        ),
        (
            b"\x00\x01name\x00octet\x00blksize\x00",
            DecodeError::MissingTerminator,
        ),
        (
            b"\x00\x01name\x00octet\x00\x00\x00",
            DecodeError::EmptyOptionName,
        ),
        (b"\x00\x01n\xff\x00octet\x00", DecodeError::InvalidUtf8),
        (b"\x00\x03", DecodeError::Truncated),
        (b"\x00\x03\x00", DecodeError::Truncated),
        (b"\x00\x04", DecodeError::Truncated),
        (b"\x00\x04\x00", DecodeError::Truncated),
        (b"\x00\x04\x00\x01\x00", DecodeError::BadAckLength),
        (b"\x00\x05", DecodeError::Truncated),
        (b"\x00\x05\x00", DecodeError::Truncated),
        (b"\x00\x06blksize\x00", DecodeError::MissingTerminator),
    ];
    for (bytes, want) in cases {
        assert_eq!(&Packet::decode(bytes).unwrap_err(), want, "{bytes:?}");
    }
}

/// RFC 2347: the maximum size of a request packet is 512 octets.
#[test]
fn request_size_limit() {
    let mut ok = b"\x00\x01".to_vec();
    ok.extend(std::iter::repeat_n(b'a', 512 - 2 - 1 - 6));
    ok.extend_from_slice(b"\x00octet\x00");
    assert_eq!(ok.len(), 512);
    assert!(Packet::decode(&ok).is_ok());
    let mut bad = ok.clone();
    bad.insert(2, b'a');
    assert_eq!(Packet::decode(&bad), Err(DecodeError::RequestTooLong));
    let long = rrq(&"a".repeat(600), Mode::Octet, &[]);
    assert!(long.encode().is_err());
}

#[test]
fn encode_rejects_embedded_nul() {
    assert!(rrq("a\0b", Mode::Octet, &[]).encode().is_err());
    assert!(
        Packet::error(ErrorCode::NotDefined, "x\0y")
            .encode()
            .is_err()
    );
}

/// An ERROR without its NUL, or with a non-UTF-8 message, is still readable.
#[test]
fn error_packet_leniency() {
    assert_eq!(
        Packet::decode(b"\x00\x05\x00\x02denied").unwrap(),
        Packet::error(ErrorCode::AccessViolation, "denied")
    );
    let Packet::Error { message, .. } = Packet::decode(b"\x00\x05\x00\x00a\xffb\x00").unwrap()
    else {
        panic!()
    };
    assert!(message.starts_with('a') && message.ends_with('b'));
    assert_eq!(
        Packet::decode(b"\x00\x05\x00\x01").unwrap(),
        Packet::error(ErrorCode::FileNotFound, "")
    );
}

#[test]
fn decode_error_maps_to_error_4() {
    let p = DecodeError::UnknownOpcode(9).to_error_packet();
    assert!(matches!(
        p,
        Packet::Error {
            code: ErrorCode::IllegalOperation,
            ..
        }
    ));
}
