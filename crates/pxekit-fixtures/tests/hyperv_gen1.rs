//! The real Hyper-V Generation 1 (legacy adapter, BIOS PXE) exchange, `fixtures/hyperv/gen1-legacy-pxe.fixture`.
//!
//! Captured 2026-12-15 from the `pxeserve --log-packets --pxe-vendor-option` log of one run (not a wire
//! capture; see the fixture's `source:` lines). One guest, one ROM ("Hyper-V PXE Network Boot 09.14.2011").
//! Every value asserted as "the guest sent" was read from that file. Nothing here says what a Generation 2
//! guest sends. The TFTP requests were not logged, so the TFTP end of the exchange is tested in
//! `crates/pxeserve/tests/hyperv_gen1_tftp.rs`.

use std::net::{Ipv4Addr, SocketAddrV4};
use std::path::{Path, PathBuf};

use pxekit_dhcp::classify::{Class, classify};
use pxekit_dhcp::pxe::{
    Arch, ClientKind, ClientUuid, Ndi, PxeVendorOptions, VendorClass, discovery,
};
use pxekit_dhcp::v4::{
    ArchRule, BootTable, Message, MessageType, Mode, PoolConfig, Received, Server, ServerConfig,
    code,
};
use pxekit_fixtures::{Direction, Fixture, NicType, Proto, Provenance, parse};

use Direction::{ClientToServer as C, ServerToClient as S};
use Proto::{Dhcp4, Tftp};

const GUEST_MAC: [u8; 6] = [0x00, 0x15, 0x5d, 0xba, 0xa3, 0x54];
const SERVER: Ipv4Addr = Ipv4Addr::new(192, 168, 77, 1);
const BOOT_FILE: &str = "pxekit-nbp-bios.bin";
/// Option 43 as the real run sent it: sub-option 6 (`PXE_DISCOVERY_CONTROL`), length 1, value 8, `PXE_END`.
const OPT43: [u8; 4] = [6, 1, 8, 255];

fn path() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/hyperv/gen1-legacy-pxe.fixture")
}

/// A missing file is a failure, not a skip.
fn load() -> Fixture {
    let path = path();
    parse(&std::fs::read(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display())))
        .unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

/// `(raw bytes, decoded)` of the DHCP packets in file order.
fn dhcp(fx: &Fixture) -> Vec<(Direction, Vec<u8>, Message)> {
    fx.packets
        .iter()
        .filter(|p| p.proto == Proto::Dhcp4)
        .map(|p| {
            (
                p.direction,
                p.data.clone(),
                Message::decode(&p.data).unwrap(),
            )
        })
        .collect()
}

/// The lab server of the run: `pxeserve --bind 192.168.77.1 --mode dhcp --arch 0=pxekit-nbp-bios.bin`, which
/// derives the pool `.100` to `.199`, mask 255.255.255.0, no router or DNS, lease 3600 s, offer hold 60 s.
fn lab(pxe_vendor_option: bool) -> Server {
    Server::new(ServerConfig {
        server_ip: SERVER,
        next_server: SERVER,
        mode: Mode::Full(PoolConfig {
            first: Ipv4Addr::new(192, 168, 77, 100),
            last: Ipv4Addr::new(192, 168, 77, 199),
            subnet_mask: Ipv4Addr::new(255, 255, 255, 0),
            routers: Vec::new(),
            dns: Vec::new(),
            lease_secs: 3600,
            offer_hold_secs: 60,
        }),
        boot: BootTable {
            ipxe: None,
            rules: vec![ArchRule {
                archs: vec![Arch::INTEL_X86PC],
                tftp_file: Some(BOOT_FILE.into()),
                http_url: None,
                boot_server: None,
            }],
        },
        max_reply_len: 1472,
    })
    .unwrap()
    .with_pxe_vendor_option(pxe_vendor_option)
}

/// Feed `raw` to the server as the guest's datagram and return the one reply payload.
fn ask(s: &mut Server, raw: &[u8]) -> Vec<u8> {
    let out = s.handle(&Received {
        data: raw,
        src: SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 68),
        local_port: 67,
        now: 0,
    });
    assert_eq!(out.len(), 1, "{out:?}");
    let d = &out[0];
    // Broadcast to the client port, as the log recorded.
    assert_eq!(d.dst, SocketAddrV4::new(Ipv4Addr::BROADCAST, 68));
    assert_eq!(d.src_port, 67);
    d.payload.clone()
}

#[test]
fn the_fixture_is_a_fully_labelled_real_generation_1_legacy_capture() {
    let fx = load();
    assert_eq!(fx.meta.provenance, Provenance::Real);
    assert_eq!(fx.meta.capture_date.as_deref(), Some("2026-12-15"));
    assert_eq!(fx.meta.guest_generation, Some(1));
    assert_eq!(fx.meta.nic_type, Some(NicType::Legacy));
    assert!(
        fx.meta
            .guest_firmware
            .as_deref()
            .unwrap()
            .contains("Hyper-V PXE Network Boot 09.14.2011")
    );
    // What the run did not record is said so, not guessed.
    assert!(
        fx.meta
            .host_os_build
            .as_deref()
            .unwrap()
            .starts_with("unknown")
    );
    // Four DHCP datagrams, then three TFTP replies; the requests were not logged.
    let kinds: Vec<(Proto, Direction)> =
        fx.packets.iter().map(|p| (p.proto, p.direction)).collect();
    assert_eq!(
        kinds,
        [
            (Dhcp4, C),
            (Dhcp4, S),
            (Dhcp4, C),
            (Dhcp4, S),
            (Tftp, S),
            (Tftp, S),
            (Tftp, S)
        ]
    );
}

/// What the Generation 1 legacy ROM sends in options 60, 93, 94 and 97 (`hv.arch-observed`, Generation 1 half).
#[test]
fn the_guest_sends_these_options_in_discover_and_request() {
    let fx = load();
    let m = dhcp(&fx);
    for (i, kind) in [(0, MessageType::Discover), (2, MessageType::Request)] {
        let (dir, raw, d) = &m[i];
        assert_eq!(*dir, Direction::ClientToServer);
        // The datagram is the BOOTP-sized 548 octets the ROM sends, zero padded after the end option.
        assert_eq!(raw.len(), 548);
        assert_eq!(d.message_type(), Some(kind));
        assert_eq!(d.xid, 0x5eba_a354);
        assert_eq!(d.flags, 0x8000, "the ROM sets the broadcast flag");
        assert_eq!(&d.chaddr[..6], &GUEST_MAC);
        assert_eq!(d.ciaddr, Ipv4Addr::UNSPECIFIED);
        assert_eq!(d.giaddr, Ipv4Addr::UNSPECIFIED);

        // Option 60: the 32-octet class string with architecture 0 and UNDI 2.1, no NUL.
        let o60 = d.options.get(code::VENDOR_CLASS).unwrap();
        assert_eq!(o60, b"PXEClient:Arch:00000:UNDI:002001");
        let vc = VendorClass::parse(o60).unwrap();
        assert_eq!(vc.kind, ClientKind::Pxe);
        assert_eq!(vc.arch, Some(Arch::INTEL_X86PC));
        assert_eq!(vc.undi, Some((2, 1)));
        // Option 93: 0 (BIOS). Option 94: type 1 (UNDI), 2.1.
        assert_eq!(d.options.get(code::CLIENT_ARCH), Some(&[0, 0][..]));
        let ndi = Ndi::parse(d.options.get(code::CLIENT_NDI).unwrap()).unwrap();
        assert_eq!((ndi.kind, ndi.major, ndi.minor), (1, 2, 1));
        // Option 97: type 0 and 16 octets (17), a non-zero GUID; the byte order is not claimed here.
        let o97 = d.options.get(code::CLIENT_UUID).unwrap();
        assert_eq!(o97.len(), 17);
        assert_eq!(o97[0], 0);
        assert_ne!(ClientUuid::parse(o97).unwrap().0, [0u8; 16]);
        // The ROM asks for 1 2 3 5 6 11 12 13 15 16 17 18 43 54 60 67 and 128..=135, and sends max size 1260.
        assert_eq!(
            d.options.get(code::PARAM_REQUEST_LIST),
            Some(
                &[
                    1, 2, 3, 5, 6, 11, 12, 13, 15, 16, 17, 18, 43, 54, 60, 67, 128, 129, 130, 131,
                    132, 133, 134, 135
                ][..]
            )
        );
        assert_eq!(d.options.get_u16(code::MAX_MESSAGE_SIZE), Some(1260));
        // No client identifier (option 61), no user class (77).
        assert!(!d.options.contains(code::CLIENT_ID));
        assert!(!d.options.contains(77));
        // The server-side classifier calls it BIOS and finds nothing to disagree with.
        let c = classify(Some(o60), d.options.get(code::CLIENT_ARCH));
        assert_eq!(c.class, Class::Bios);
        assert_eq!(c.disagreements, vec![]);
    }
    // Option order as sent.
    let order = |i: usize| -> Vec<u8> { m[i].2.options.iter().map(|(c, _)| c).collect() };
    assert_eq!(order(0), [53, 55, 57, 97, 93, 94, 60]);
    assert_eq!(order(2), [53, 50, 55, 57, 54, 97, 93, 94, 60]);
    // The REQUEST selects the address and server the OFFER gave.
    let req = &m[2].2;
    assert_eq!(
        req.options.get_ipv4(code::REQUESTED_IP),
        Some(m[1].2.yiaddr)
    );
    assert_eq!(req.options.get_ipv4(code::SERVER_ID), Some(SERVER));
}

/// The server replies the working run received, and their option 43.
#[test]
fn the_replies_that_booted_the_guest_carry_option_43_use_the_boot_file() {
    let fx = load();
    let m = dhcp(&fx);
    for (i, kind) in [(1, MessageType::Offer), (3, MessageType::Ack)] {
        let r = &m[i].2;
        assert_eq!(m[i].0, Direction::ServerToClient);
        assert_eq!(r.message_type(), Some(kind));
        assert_eq!(r.options.get(code::VENDOR_SPECIFIC), Some(&OPT43[..]));
        let v = PxeVendorOptions::decode(&OPT43).unwrap();
        assert_eq!(v.discovery_control, Some(discovery::USE_BOOTFILE));
        assert_eq!(r.flags, 0x8000);
        assert_eq!(r.yiaddr, Ipv4Addr::new(192, 168, 77, 100));
        assert_eq!(r.siaddr, SERVER);
        assert_eq!(&r.file[..BOOT_FILE.len()], BOOT_FILE.as_bytes());
        assert_eq!(r.options.get(67), Some(BOOT_FILE.as_bytes()));
        assert_eq!(r.options.get(code::VENDOR_CLASS), Some(&b"PXEClient"[..]));
        assert_eq!(r.options.get(code::CLIENT_ARCH), Some(&[0, 0][..]));
        assert_eq!(r.options.get(code::CLIENT_NDI), Some(&[1, 2, 1][..]));
    }
}

/// Run 6: DISCOVER then REQUEST, option 43 on, and every byte of both replies is the real one.
#[test]
fn with_the_option_on_the_core_answers_the_real_discover_and_request_with_the_real_replies() {
    let fx = load();
    let m = dhcp(&fx);
    let mut s = lab(true);
    let offer = ask(&mut s, &m[0].1);
    assert_eq!(offer.len(), m[1].1.len());
    assert!(
        offer == m[1].1,
        "OFFER differs from the real one:\n{:?}\n{:?}",
        Message::decode(&offer),
        m[1].2
    );
    let ack = ask(&mut s, &m[2].1);
    assert!(
        ack == m[3].1,
        "ACK differs from the real one:\n{:?}\n{:?}",
        Message::decode(&ack),
        m[3].2
    );
}

/// Run 5: without option 43 the guest declined every ACK (ack-to-decline gaps 8, 16 and 32 s). The core with
/// the option off, which is the default, gives the same replies minus option 43 and nothing else changed.
#[test]
fn with_the_option_off_the_same_exchange_has_no_option_43_which_is_what_run_5_declined() {
    let fx = load();
    let m = dhcp(&fx);
    let mut s = lab(false);
    let offer = Message::decode(&ask(&mut s, &m[0].1)).unwrap();
    let ack = Message::decode(&ask(&mut s, &m[2].1)).unwrap();
    for (what, got, real) in [("OFFER", offer, &m[1].2), ("ACK", ack, &m[3].2)] {
        assert!(!got.options.contains(code::VENDOR_SPECIFIC), "{what}");
        let mut expect = real.clone();
        expect.options.remove(code::VENDOR_SPECIFIC);
        assert_eq!(
            got, expect,
            "{what} differs from the real reply by more than option 43"
        );
    }
}
