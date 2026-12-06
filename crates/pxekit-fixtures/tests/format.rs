//! Behaviour of the parser and writer. Each test names the rule it guards.

use pxekit_fixtures::limits::{MAX_INPUT_BYTES, MAX_LINE_LEN, MAX_PACKET_LEN, MAX_PACKETS};
use pxekit_fixtures::{
    Direction, ErrorKind, Fixture, Meta, NicType, Packet, Proto, Provenance, parse, write,
};
use std::fmt::Write as _;
use std::net::{SocketAddr, SocketAddrV6};

/// A toy payload, obviously not a real protocol message.
fn toy_packet(time_us: u64, len: usize) -> Packet {
    Packet {
        proto: Proto::Tftp,
        direction: Direction::ClientToServer,
        time_us,
        src: "192.0.2.10:49152".parse().unwrap(),
        dst: "192.0.2.1:69".parse().unwrap(),
        data: (0..len).map(|i| u8::try_from(i % 251).unwrap()).collect(),
    }
}

fn synthetic_meta() -> Meta {
    Meta {
        name: "toy-example".into(),
        provenance: Provenance::Synthetic,
        capture_date: None,
        host_os_build: None,
        guest_generation: None,
        guest_firmware: None,
        nic_type: None,
        sources: vec!["hand-made toy bytes, not a protocol message".into()],
    }
}

fn real_meta() -> Meta {
    Meta {
        name: "toy-real".into(),
        provenance: Provenance::Real,
        capture_date: Some("2026-12-05".into()),
        host_os_build: Some("TEST-BUILD-0".into()),
        guest_generation: Some(2),
        guest_firmware: Some("TEST-FIRMWARE".into()),
        nic_type: Some(NicType::Synthetic),
        sources: vec!["unit test, not a capture".into()],
    }
}

fn toy() -> Fixture {
    Fixture {
        meta: synthetic_meta(),
        packets: vec![toy_packet(0, 40), toy_packet(1_500_250, 3)],
    }
}

fn text(fx: &Fixture) -> String {
    write(fx).expect("write")
}

fn kind(input: &str) -> ErrorKind {
    parse(input.as_bytes()).expect_err("must fail").kind
}

#[test]
fn round_trip_synthetic() {
    let fx = toy();
    assert_eq!(parse(text(&fx).as_bytes()).unwrap(), fx);
}

#[test]
fn round_trip_real_with_every_field() {
    let mut fx = toy();
    fx.meta = real_meta();
    fx.meta.sources.push("second source line".into());
    fx.packets[0].proto = Proto::Dhcp6;
    fx.packets[0].src = "[2001:db8::1]:546".parse().unwrap();
    fx.packets[1].direction = Direction::ServerToClient;
    assert_eq!(parse(text(&fx).as_bytes()).unwrap(), fx);
}

#[test]
fn round_trip_every_proto_and_lengths_around_hex_line_edges() {
    for (i, proto) in [Proto::Dhcp4, Proto::Dhcp6, Proto::Tftp, Proto::Http]
        .into_iter()
        .enumerate()
    {
        for len in [1, 15, 16, 17, 32, 33, 300] {
            let mut p = toy_packet(i as u64, len);
            p.proto = proto;
            let fx = Fixture {
                meta: synthetic_meta(),
                packets: vec![p],
            };
            assert_eq!(parse(text(&fx).as_bytes()).unwrap(), fx, "{proto:?} {len}");
        }
    }
}

#[test]
fn written_text_is_stable_and_diff_friendly() {
    let t = text(&toy());
    assert!(t.starts_with("pxekit-fixture v1\n"));
    assert!(t.contains("\npacket\nproto: tftp\ndir: c2s\ntime: 0.000000\n"));
    assert!(t.contains("time: 1.500250\n"));
    assert!(t.contains("\n0000  00 01 02 03 04 05 06 07 08 09 0a 0b 0c 0d 0e 0f\n"));
    assert!(t.contains("\n0010  10 11 12 13 14 15 16 17 18 19 1a 1b 1c 1d 1e 1f\n"));
    assert_eq!(t, text(&toy()));
}

#[test]
fn crlf_comments_and_blank_lines_are_tolerated() {
    let t = text(&toy())
        .replace('\n', "\r\n")
        .replace("packet\r\n", "# note\r\n\r\npacket\r\n");
    assert_eq!(parse(t.as_bytes()).unwrap(), toy());
}

#[test]
fn rejects_wrong_or_missing_magic() {
    assert_eq!(kind("pxekit-fixture v2\n"), ErrorKind::BadMagic);
    assert_eq!(kind(""), ErrorKind::BadMagic);
    assert_eq!(kind("# only a comment\n"), ErrorKind::BadMagic);
}

#[test]
fn rejects_unknown_and_duplicate_keys() {
    let t = text(&toy());
    let unknown = t.replacen("name:", "colour: red\nname:", 1);
    assert_eq!(kind(&unknown), ErrorKind::UnknownKey("colour".into()));
    let dup = t.replacen("provenance:", "name: again\nprovenance:", 1);
    assert_eq!(kind(&dup), ErrorKind::DuplicateKey("name"));
    let pkt_dup = t.replacen("dir: c2s\n", "dir: c2s\ndir: s2c\n", 1);
    assert_eq!(kind(&pkt_dup), ErrorKind::DuplicateKey("dir"));
}

#[test]
fn rejects_missing_header_and_packet_keys() {
    let t = text(&toy());
    let no_nic = t.replacen("nic-type: none\n", "", 1);
    assert_eq!(kind(&no_nic), ErrorKind::MissingKey("nic-type"));
    let no_len = t.replacen("len: 40\n", "", 1);
    assert_eq!(
        parse(no_len.as_bytes()).unwrap_err().kind,
        ErrorKind::DataBeforeHeader
    );
    let no_src = t.replacen("src: 192.0.2.10:49152\n", "", 1);
    assert_eq!(
        parse(no_src.as_bytes()).unwrap_err().kind,
        ErrorKind::DataBeforeHeader
    );
}

#[test]
fn rejects_wrong_length_declaration_with_line_number() {
    let t = text(&toy()).replacen("len: 40", "len: 41", 1);
    let e = parse(t.as_bytes()).unwrap_err();
    assert_eq!(
        e.kind,
        ErrorKind::LengthMismatch {
            declared: 41,
            actual: 40
        }
    );
    assert!(e.line > 0);
    assert!(e.to_string().starts_with("line "));
}

#[test]
fn rejects_edited_hex_offset_and_bad_hex() {
    let t = text(&toy());
    let off = t.replacen("\n0010  ", "\n0020  ", 1);
    assert_eq!(kind(&off), ErrorKind::BadOffset { expected: 16 });
    let bad = t.replacen("0a 0b", "0a zz", 1);
    assert_eq!(kind(&bad), ErrorKind::BadHex);
    let three = t.replacen("0a 0b", "0a 0b0", 1);
    assert_eq!(kind(&three), ErrorKind::BadHex);
    let too_many = t.replacen("0f\n", "0f 00\n", 1);
    assert_eq!(kind(&too_many), ErrorKind::BadHex);
}

#[test]
fn rejects_key_after_data_and_text_outside_a_packet() {
    let t = text(&toy());
    let late = t.replacen("0010  ", "dir: s2c\n0010  ", 1);
    assert_eq!(kind(&late), ErrorKind::KeyAfterData);
    let stray = format!("{}\n0000  00\n", &t[..t.rfind("\npacket").unwrap()]);
    // data after a blank line with no `packet` line before it
    assert_eq!(kind(&stray), ErrorKind::Malformed);
}

#[test]
fn rejects_empty_packet_and_no_packets() {
    let header_only = text(&toy());
    let cut = header_only.find("\x0apacket").unwrap();
    let header_only = &header_only[..=cut];
    assert_eq!(kind(header_only), ErrorKind::NoPackets);
    let keys_only = text(&toy());
    let cut = keys_only.find("0000  ").unwrap();
    assert_eq!(kind(&keys_only[..cut]), ErrorKind::EmptyPacket);
    let back_to_back = text(&toy()).replacen("0000  ", "packet\n0000  ", 1);
    assert_eq!(
        parse(back_to_back.as_bytes()).unwrap_err().kind,
        ErrorKind::EmptyPacket
    );
}

#[test]
fn rejects_time_going_backwards_and_malformed_time() {
    let mut fx = toy();
    fx.packets[1].time_us = 0;
    fx.packets[0].time_us = 5;
    assert_eq!(write(&fx).unwrap_err().0, ErrorKind::TimeBackwards);
    let t = text(&toy()).replacen("time: 0.000000", "time: 9.000000", 1);
    assert_eq!(kind(&t), ErrorKind::TimeBackwards);
    for bad in [
        "1.5",
        "1.0000000",
        ".000001",
        "-1.000000",
        "1e3.000000",
        "x.000000",
    ] {
        let t = text(&toy()).replacen("time: 0.000000", &format!("time: {bad}"), 1);
        assert_eq!(kind(&t), ErrorKind::BadValue("time"), "{bad}");
    }
}

#[test]
fn rejects_bad_addresses_and_enum_values() {
    let t = text(&toy());
    for (from, to, key) in [
        ("src: 192.0.2.10:49152", "src: 192.0.2.10", "src"),
        ("dst: 192.0.2.1:69", "dst: 999.0.0.1:69", "dst"),
        ("proto: tftp", "proto: ftp", "proto"),
        ("dir: c2s", "dir: up", "dir"),
        ("provenance: synthetic", "provenance: maybe", "provenance"),
        ("len: 40", "len: 0", "len"),
        ("len: 40", "len: 70000", "len"),
    ] {
        assert_eq!(
            kind(&t.replacen(from, to, 1)),
            ErrorKind::BadValue(key),
            "{to}"
        );
    }
}

#[test]
fn real_fixture_must_be_fully_labelled() {
    for field in [
        "capture-date",
        "host-os-build",
        "guest-generation",
        "guest-firmware",
        "nic-type",
    ] {
        let mut fx = toy();
        fx.meta = real_meta();
        match field {
            "capture-date" => fx.meta.capture_date = None,
            "host-os-build" => fx.meta.host_os_build = None,
            "guest-generation" => fx.meta.guest_generation = None,
            "guest-firmware" => fx.meta.guest_firmware = None,
            _ => fx.meta.nic_type = None,
        }
        assert_eq!(
            write(&fx).unwrap_err().0,
            ErrorKind::RealFixtureIncomplete(field_static(field))
        );
    }
    // and the parser enforces it on a hand-edited file
    let mut fx = toy();
    fx.meta = real_meta();
    let t = text(&fx).replacen("host-os-build: TEST-BUILD-0", "host-os-build: none", 1);
    assert_eq!(kind(&t), ErrorKind::RealFixtureIncomplete("host-os-build"));
}

fn field_static(f: &str) -> &'static str {
    [
        "capture-date",
        "host-os-build",
        "guest-generation",
        "guest-firmware",
        "nic-type",
    ]
    .into_iter()
    .find(|s| *s == f)
    .unwrap()
}

#[test]
fn synthetic_fixture_must_not_claim_a_capture() {
    let mut fx = toy();
    fx.meta.guest_generation = Some(2);
    assert_eq!(
        write(&fx).unwrap_err().0,
        ErrorKind::SyntheticFixtureLabelled("guest-generation")
    );
    let t = text(&toy()).replacen("capture-date: none", "capture-date: 2026-12-05", 1);
    assert_eq!(
        kind(&t),
        ErrorKind::SyntheticFixtureLabelled("capture-date")
    );
}

#[test]
fn sources_are_required() {
    let mut fx = toy();
    fx.meta.sources.clear();
    assert_eq!(write(&fx).unwrap_err().0, ErrorKind::MissingKey("source"));
    let t = text(&toy()).replacen(
        "source: hand-made toy bytes, not a protocol message\n",
        "",
        1,
    );
    assert_eq!(kind(&t), ErrorKind::MissingKey("source"));
}

#[test]
fn writer_refuses_values_that_would_not_read_back() {
    let mut fx = toy();
    fx.meta.name = "Has Space".into();
    assert_eq!(write(&fx).unwrap_err().0, ErrorKind::BadValue("name"));
    let mut fx = toy();
    fx.meta.sources = vec!["two\nlines".into()];
    assert_eq!(write(&fx).unwrap_err().0, ErrorKind::BadValue("source"));
    let mut fx = toy();
    fx.meta.sources = vec![" padded ".into()];
    assert_eq!(write(&fx).unwrap_err().0, ErrorKind::BadValue("source"));
    let mut fx = toy();
    fx.meta = real_meta();
    fx.meta.guest_firmware = Some("none".into());
    assert_eq!(
        write(&fx).unwrap_err().0,
        ErrorKind::BadValue("guest-firmware")
    );
    let mut fx = toy();
    fx.meta = real_meta();
    fx.meta.capture_date = Some("2026-13-01".into());
    assert_eq!(
        write(&fx).unwrap_err().0,
        ErrorKind::BadValue("capture-date")
    );
    let mut fx = toy();
    fx.packets[0].src = SocketAddr::V6(SocketAddrV6::new("fe80::1".parse().unwrap(), 67, 0, 3));
    assert_eq!(write(&fx).unwrap_err().0, ErrorKind::BadValue("src"));
    fx.packets[0].src = SocketAddr::V6(SocketAddrV6::new("fe80::1".parse().unwrap(), 67, 0, 0));
    assert!(write(&fx).is_ok());
    let mut fx = toy();
    fx.packets[0].data.clear();
    assert_eq!(write(&fx).unwrap_err().0, ErrorKind::EmptyPacket);
    fx.packets.clear();
    assert_eq!(write(&fx).unwrap_err().0, ErrorKind::NoPackets);
}

#[test]
fn limits_are_enforced_on_input() {
    let big = vec![b'#'; MAX_INPUT_BYTES + 1];
    assert_eq!(parse(&big).unwrap_err().kind, ErrorKind::InputTooLarge);
    let long = format!("pxekit-fixture v1\n# {}\n", "x".repeat(MAX_LINE_LEN));
    assert_eq!(kind(&long), ErrorKind::LineTooLong);
    assert_eq!(parse(b"\xff\xfe").unwrap_err().kind, ErrorKind::NotUtf8);
}

#[test]
fn packet_count_cap_holds_on_both_sides() {
    let mut fx = toy();
    fx.packets = (0..MAX_PACKETS).map(|i| toy_packet(i as u64, 1)).collect();
    let t = text(&fx);
    assert_eq!(parse(t.as_bytes()).unwrap().packets.len(), MAX_PACKETS);
    fx.packets.push(toy_packet(MAX_PACKETS as u64, 1));
    assert_eq!(write(&fx).unwrap_err().0, ErrorKind::TooManyPackets);
    let one_more = format!(
        "{t}\npacket\nproto: tftp\ndir: c2s\ntime: 9.000000\nsrc: 192.0.2.10:1\ndst: 192.0.2.1:69\nlen: 1\n0000  00\n"
    );
    assert_eq!(kind(&one_more), ErrorKind::TooManyPackets);
}

#[test]
fn packet_length_cap_holds_on_both_sides() {
    let mut fx = toy();
    fx.packets = vec![toy_packet(0, MAX_PACKET_LEN)];
    assert_eq!(
        parse(text(&fx).as_bytes()).unwrap().packets[0].data.len(),
        MAX_PACKET_LEN
    );
    fx.packets = vec![toy_packet(0, MAX_PACKET_LEN + 1)];
    assert_eq!(write(&fx).unwrap_err().0, ErrorKind::PacketTooLong);
    // a hand-made file that keeps adding bytes past the cap stops at the cap
    let mut t = text(&Fixture {
        packets: vec![toy_packet(0, MAX_PACKET_LEN)],
        ..toy()
    });
    writeln!(t, "{:04x}  00", MAX_PACKET_LEN & 0xffff).unwrap();
    assert_eq!(kind(&t), ErrorKind::PacketTooLong);
}

#[test]
fn every_truncation_of_a_valid_file_is_an_error_or_a_shorter_valid_file() {
    let t = text(&toy());
    for cut in 0..t.len() {
        // must not panic; most cuts are errors, a cut at a packet boundary may be valid
        if let Ok(fx) = parse(&t.as_bytes()[..cut]) {
            assert!(fx.packets.len() <= 2);
        }
    }
    // a cut inside the first packet's data cannot parse as a complete exchange
    let mid = t.find("0010  ").unwrap() + 5;
    assert!(parse(&t.as_bytes()[..mid]).is_err());
}

#[test]
fn single_byte_corruption_never_panics_and_keeps_the_structure_when_it_parses() {
    let fx = toy();
    let t = text(&fx).into_bytes();
    for i in 0..t.len() {
        for flip in [0x01u8, 0x20, 0x80, 0xff] {
            let mut m = t.clone();
            m[i] ^= flip;
            if let Ok(parsed) = parse(&m) {
                // a flip inside a hex digit changes data but not length: allowed to parse,
                // because the format has no checksum; structure must still be intact.
                assert_eq!(parsed.packets.len(), 2);
            }
        }
    }
}

#[test]
fn garbage_inputs_are_errors() {
    for g in [
        &b"\0\0\0\0"[..],
        b"packet\npacket\npacket\n",
        b"pxekit-fixture v1\npacket\n",
        b"pxekit-fixture v1\nname\n",
        b"pxekit-fixture v1\n:\n",
        b"pxekit-fixture v1\n\xc3\x28\n",
        &[b'\n'; 1000],
    ] {
        assert!(parse(g).is_err(), "{g:?}");
    }
}

fn emulated_meta() -> Meta {
    Meta {
        name: "toy-emulated".into(),
        provenance: Provenance::Emulated,
        capture_date: Some("2026-12-06".into()),
        host_os_build: Some("TEST-HOST (QEMU TEST)".into()),
        guest_generation: None,
        guest_firmware: Some("TEST-FIRMWARE (EDK II)".into()),
        nic_type: None,
        sources: vec!["unit test, not a capture".into()],
    }
}

#[test]
fn emulated_round_trips_and_is_labelled_in_the_text() {
    let mut fx = toy();
    fx.meta = emulated_meta();
    let t = text(&fx);
    assert!(t.contains("\nprovenance: emulated\n"));
    assert_eq!(parse(t.as_bytes()).unwrap(), fx);
}

#[test]
fn emulated_must_state_when_where_and_which_firmware() {
    for field in ["capture-date", "host-os-build", "guest-firmware"] {
        let mut m = emulated_meta();
        match field {
            "capture-date" => m.capture_date = None,
            "host-os-build" => m.host_os_build = None,
            _ => m.guest_firmware = None,
        }
        let fx = Fixture {
            meta: m,
            packets: vec![toy_packet(0, 4)],
        };
        let e = write(&fx).expect_err("incomplete emulated fixture must not be written");
        assert!(
            matches!(e.0, ErrorKind::EmulatedFixtureIncomplete(f) if f == field),
            "{field}: {:?}",
            e.0
        );
    }
}

#[test]
fn emulated_must_not_claim_hyperv_guest_labels() {
    let mut m = emulated_meta();
    m.guest_generation = Some(2);
    let fx = Fixture {
        meta: m,
        packets: vec![toy_packet(0, 4)],
    };
    assert_eq!(
        write(&fx).unwrap_err().0,
        ErrorKind::EmulatedFixtureLabelled("guest-generation")
    );
    let mut m = emulated_meta();
    m.nic_type = Some(NicType::Legacy);
    let fx = Fixture {
        meta: m,
        packets: vec![toy_packet(0, 4)],
    };
    assert_eq!(
        write(&fx).unwrap_err().0,
        ErrorKind::EmulatedFixtureLabelled("nic-type")
    );
}
