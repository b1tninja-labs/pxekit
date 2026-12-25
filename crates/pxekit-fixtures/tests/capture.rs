//! Capture conversion, tested on captures built here by hand (not real captures).

use pxekit_fixtures::capture::{ConvertError, ConvertOptions, from_capture};
use pxekit_fixtures::{Direction, Meta, Proto, Provenance};

const CLIENT: [u8; 6] = [2, 0, 0, 0, 0, 1];
const SERVER: [u8; 6] = [2, 0, 0, 0, 0, 2];
const BCAST: [u8; 6] = [0xff; 6];

fn opts() -> ConvertOptions {
    ConvertOptions {
        client_mac: CLIENT,
        meta: Meta {
            name: "test-capture".into(),
            provenance: Provenance::Synthetic,
            capture_date: None,
            host_os_build: None,
            guest_generation: None,
            guest_firmware: None,
            nic_type: None,
            sources: vec!["built in a unit test".into()],
        },
    }
}

#[allow(clippy::too_many_arguments)]
fn frame(
    dst_mac: [u8; 6],
    src_mac: [u8; 6],
    vlan: bool,
    proto: u8,
    src: ([u8; 4], u16),
    dst: ([u8; 4], u16),
    payload: &[u8],
    frag: u16,
) -> Vec<u8> {
    let mut l4 = Vec::new();
    l4.extend_from_slice(&src.1.to_be_bytes());
    l4.extend_from_slice(&dst.1.to_be_bytes());
    if proto == 17 {
        l4.extend_from_slice(&u16::try_from(8 + payload.len()).unwrap().to_be_bytes());
        l4.extend_from_slice(&[0, 0]);
    } else {
        l4.extend_from_slice(&[0; 8]);
        l4.push(5 << 4);
        l4.extend_from_slice(&[0x18, 0, 0, 0, 0, 0, 0]);
    }
    l4.extend_from_slice(payload);
    let mut ip = vec![0x45, 0];
    ip.extend_from_slice(&u16::try_from(20 + l4.len()).unwrap().to_be_bytes());
    ip.extend_from_slice(&[0, 0]);
    ip.extend_from_slice(&frag.to_be_bytes());
    ip.extend_from_slice(&[64, proto, 0, 0]);
    ip.extend_from_slice(&src.0);
    ip.extend_from_slice(&dst.0);
    let mut f = Vec::new();
    f.extend_from_slice(&dst_mac);
    f.extend_from_slice(&src_mac);
    if vlan {
        f.extend_from_slice(&[0x81, 0, 0, 5]);
    }
    f.extend_from_slice(&[8, 0]);
    f.extend_from_slice(&ip);
    f.extend_from_slice(&l4);
    f.extend_from_slice(&[0, 0, 0, 0]); // ethernet padding after the IP length
    f
}

fn pcap(frames: &[(u32, u32, Vec<u8>)]) -> Vec<u8> {
    let mut b = vec![0xd4, 0xc3, 0xb2, 0xa1, 2, 0, 4, 0];
    b.extend_from_slice(&[0; 8]);
    b.extend_from_slice(&65535u32.to_le_bytes());
    b.extend_from_slice(&1u32.to_le_bytes());
    for (sec, usec, f) in frames {
        let n = u32::try_from(f.len()).unwrap();
        for v in [*sec, *usec, n, n] {
            b.extend_from_slice(&v.to_le_bytes());
        }
        b.extend_from_slice(f);
    }
    b
}

fn block(kind: u32, body: &[u8]) -> Vec<u8> {
    let mut body = body.to_vec();
    while body.len() % 4 != 0 {
        body.push(0);
    }
    let len = u32::try_from(body.len() + 12).unwrap();
    let mut b = kind.to_le_bytes().to_vec();
    b.extend_from_slice(&len.to_le_bytes());
    b.extend_from_slice(&body);
    b.extend_from_slice(&len.to_le_bytes());
    b
}

fn pcapng(frames: &[(u64, Vec<u8>)], cap_short_by: u32) -> Vec<u8> {
    let mut shb = 0x1a2b_3c4du32.to_le_bytes().to_vec();
    shb.extend_from_slice(&[1, 0, 0, 0]);
    shb.extend_from_slice(&[0xff; 8]);
    let mut out = block(0x0a0d_0d0a, &shb);
    let mut idb = vec![1, 0, 0, 0];
    idb.extend_from_slice(&65535u32.to_le_bytes());
    idb.extend_from_slice(&[9, 0, 1, 0, 6, 0, 0, 0, 0, 0, 0, 0]); // if_tsresol = 6, end
    out.extend(block(1, &idb));
    for (usec, f) in frames {
        let n = u32::try_from(f.len()).unwrap();
        let mut e = 0u32.to_le_bytes().to_vec();
        e.extend_from_slice(&u32::try_from(usec >> 32).unwrap().to_le_bytes());
        e.extend_from_slice(&u32::try_from(usec & 0xffff_ffff).unwrap().to_le_bytes());
        e.extend_from_slice(&(n - cap_short_by).to_le_bytes());
        e.extend_from_slice(&n.to_le_bytes());
        e.extend_from_slice(&f[..f.len() - cap_short_by as usize]);
        out.extend(block(6, &e));
    }
    out
}

#[allow(clippy::too_many_lines)]
fn exchange() -> Vec<(u64, Vec<u8>)> {
    let c = [0, 0, 0, 0];
    let s = [192, 0, 2, 1];
    let me = [192, 0, 2, 100];
    vec![
        (
            1_000_000,
            frame(
                BCAST,
                CLIENT,
                false,
                17,
                (c, 68),
                ([255; 4], 67),
                b"DISCOVER",
                0,
            ),
        ),
        (
            1_002_000,
            frame(
                BCAST,
                SERVER,
                true,
                17,
                (s, 67),
                ([255; 4], 68),
                b"OFFER",
                0,
            ),
        ),
        (
            1_003_000,
            frame(SERVER, CLIENT, false, 17, (me, 49152), (s, 69), b"RRQ", 0),
        ),
        (
            1_004_500,
            frame(
                CLIENT,
                SERVER,
                false,
                17,
                (s, 50000),
                (me, 49152),
                b"DATA",
                0,
            ),
        ),
        // not part of the exchange: fragment, TCP without payload, other station, ARP-ish
        (
            1_005_000,
            frame(
                CLIENT,
                SERVER,
                false,
                17,
                (s, 50000),
                (me, 49152),
                b"FRAG",
                0x2000,
            ),
        ),
        (
            1_006_000,
            frame(CLIENT, SERVER, false, 6, (s, 8080), (me, 40000), b"", 0),
        ),
        (
            1_007_000,
            frame(
                [2, 0, 0, 0, 0, 9],
                [2, 0, 0, 0, 0, 8],
                false,
                17,
                (s, 1),
                (me, 2),
                b"X",
                0,
            ),
        ),
        (
            1_007_500,
            frame(
                SERVER,
                CLIENT,
                false,
                17,
                (me, 5000),
                (s, 5001),
                b"STRAY",
                0,
            ),
        ),
        (
            1_008_000,
            frame(
                SERVER,
                CLIENT,
                false,
                6,
                (me, 40000),
                (s, 8080),
                b"GET / HTTP/1.1\r\n\r\n",
                0,
            ),
        ),
    ]
}

fn check(fx: &pxekit_fixtures::Fixture, skipped: usize) {
    let got: Vec<_> = fx
        .packets
        .iter()
        .map(|p| (p.proto, p.direction, p.time_us, p.data.as_slice()))
        .collect();
    assert_eq!(
        got,
        vec![
            (Proto::Dhcp4, Direction::ClientToServer, 0, &b"DISCOVER"[..]),
            (Proto::Dhcp4, Direction::ServerToClient, 2000, b"OFFER"),
            (Proto::Tftp, Direction::ClientToServer, 3000, b"RRQ"),
            (Proto::Tftp, Direction::ServerToClient, 4500, b"DATA"),
            (
                Proto::Http,
                Direction::ClientToServer,
                8000,
                b"GET / HTTP/1.1\r\n\r\n"
            ),
        ]
    );
    assert_eq!(skipped, 4);
    assert_eq!(fx.packets[3].src.to_string(), "192.0.2.1:50000");
    pxekit_fixtures::write(fx).unwrap();
}

#[test]
fn pcapng_exchange_converts_with_relative_times_and_tftp_flow_tracking() {
    let (fx, rep) = from_capture(&pcapng(&exchange(), 0), &opts()).unwrap();
    check(&fx, rep.skipped);
}

#[test]
fn classic_pcap_exchange_converts_identically() {
    let frames: Vec<_> = exchange()
        .into_iter()
        .map(|(us, f)| {
            (
                u32::try_from(us / 1_000_000).unwrap(),
                u32::try_from(us % 1_000_000).unwrap(),
                f,
            )
        })
        .collect();
    let (fx, rep) = from_capture(&pcap(&frames), &opts()).unwrap();
    check(&fx, rep.skipped);
}

#[test]
fn http_client_direction_flips_when_the_mac_differs() {
    let mut o = opts();
    o.client_mac = SERVER;
    let (fx, _) = from_capture(&pcapng(&exchange(), 0), &o).unwrap();
    assert_eq!(fx.packets[0].direction, Direction::ServerToClient);
}

#[test]
fn a_short_snap_length_is_refused_not_converted() {
    let e = from_capture(&pcapng(&exchange(), 10), &opts()).unwrap_err();
    assert_eq!(e, ConvertError::SnapLengthTruncated);
}

#[test]
fn non_ethernet_and_non_capture_inputs_are_errors() {
    let mut p = pcap(&[]);
    p[20] = 101; // raw IP link type
    assert_eq!(
        from_capture(&p, &opts()).unwrap_err(),
        ConvertError::UnsupportedLinkType(101)
    );
    assert_eq!(
        from_capture(b"hello world, not a capture", &opts()).unwrap_err(),
        ConvertError::NotACapture
    );
    assert_eq!(
        from_capture(&[], &opts()).unwrap_err(),
        ConvertError::NotACapture
    );
    assert_eq!(
        from_capture(&pcap(&[]), &opts()).unwrap_err(),
        ConvertError::NoUsablePackets
    );
}

#[test]
fn every_truncation_and_single_byte_corruption_is_handled_without_panic() {
    for cap in [
        pcapng(&exchange(), 0),
        pcap(&[(1, 0, exchange().remove(0).1)]),
    ] {
        for cut in 0..cap.len() {
            let _ = from_capture(&cap[..cut], &opts());
        }
        for i in 0..cap.len() {
            for flip in [0x01u8, 0x80, 0xff] {
                let mut m = cap.clone();
                m[i] ^= flip;
                let _ = from_capture(&m, &opts());
            }
        }
    }
}

#[test]
fn a_block_length_that_runs_off_the_file_is_malformed() {
    let mut cap = pcapng(&exchange(), 0);
    let n = cap.len();
    cap[n - 4..].copy_from_slice(&0xffff_fff0u32.to_le_bytes());
    // last block's leading length is intact; corrupt the first block's instead
    cap[4..8].copy_from_slice(&0xffff_fff0u32.to_le_bytes());
    assert_eq!(
        from_capture(&cap, &opts()).unwrap_err(),
        ConvertError::Malformed
    );
}

#[test]
fn a_short_snap_length_in_classic_pcap_is_refused_too() {
    let mut cap = pcap(&[(1, 0, exchange().remove(0).1)]);
    // orig_len of the first record: make it larger than incl_len
    let orig = u32::from_le_bytes(cap[36..40].try_into().unwrap()) + 1;
    cap[36..40].copy_from_slice(&orig.to_le_bytes());
    assert_eq!(
        from_capture(&cap, &opts()).unwrap_err(),
        ConvertError::SnapLengthTruncated
    );
}

#[test]
fn a_record_claiming_more_than_was_captured_is_skipped() {
    let good = frame(
        BCAST,
        CLIENT,
        false,
        17,
        ([0; 4], 68),
        ([255; 4], 67),
        b"ok",
        0,
    );
    // IPv4 total length (frame offset 16) and UDP length (offset 38), each past the bytes held.
    for at in [16, 38] {
        let mut long = good.clone();
        long[at..at + 2].copy_from_slice(&300u16.to_be_bytes());
        let (fx, report) =
            from_capture(&pcap(&[(1, 0, long), (2, 0, good.clone())]), &opts()).unwrap();
        assert_eq!(fx.packets.len(), 1, "length at {at}");
        assert_eq!(report.skipped, 1, "length at {at}");
    }
}

#[test]
fn a_clock_step_backwards_keeps_capture_order() {
    let f = |b: &[u8]| frame(BCAST, CLIENT, false, 17, ([0; 4], 68), ([255; 4], 67), b, 0);
    let cap = pcap(&[(10, 0, f(b"a")), (11, 0, f(b"b")), (9, 0, f(b"c"))]);
    let (fx, _) = from_capture(&cap, &opts()).unwrap();
    let got: Vec<_> = fx
        .packets
        .iter()
        .map(|p| (p.data.as_slice(), p.time_us))
        .collect();
    assert_eq!(
        got,
        [
            (&b"a"[..], 0),
            (&b"b"[..], 1_000_000),
            (&b"c"[..], 1_000_000)
        ]
    );
}
