//! The emulated captures under `fixtures/qemu/`: real `SeaBIOS` + `iPXE` client packets, recorded under QEMU.
//!
//! Every value asserted here was MEASURED on 2026-12-06 from the committed files (see
//! `fixtures/qemu/README.md` and `docs/research/qemu-capture-notes.md`). They are iPXE's values, not
//! Hyper-V's, and not EDK II's: nothing here may be used to claim what Hyper-V firmware sends.

use std::path::{Path, PathBuf};

use pxekit_dhcp::classify::{Class, classify};
use pxekit_dhcp::pxe::{Arch, ClientKind, ClientUuid, Ndi, VendorClass};
use pxekit_dhcp::v4::{Message, MessageType, code};
use pxekit_fixtures::{Direction, Fixture, Proto, Provenance, parse};
use tftpkit::Packet as Tftp;

use Direction::{ClientToServer as C, ServerToClient as S};
use MessageType::{Ack, Discover, Offer, Request};

const CLIENT_MAC: [u8; 6] = [0x52, 0x54, 0x00, 0x12, 0x34, 0x56];

fn dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/qemu")
}

/// Missing file is a failure, not a skip.
fn load(name: &str) -> Fixture {
    let path = dir().join(format!("{name}.fixture"));
    parse(&std::fs::read(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display())))
        .unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

fn dhcp(fx: &Fixture) -> Vec<(Direction, u64, Message)> {
    fx.packets
        .iter()
        .filter(|p| p.proto == Proto::Dhcp4)
        .map(|p| (p.direction, p.time_us, Message::decode(&p.data).unwrap()))
        .collect()
}

fn tftp(fx: &Fixture) -> Vec<(Direction, Tftp)> {
    fx.packets
        .iter()
        .filter(|p| p.proto == Proto::Tftp)
        .map(|p| (p.direction, Tftp::decode(&p.data).unwrap()))
        .collect()
}

const FIXTURES: [&str; 2] = ["qemu-seabios-user", "qemu-seabios-pxeserve"];

#[test]
fn every_qemu_fixture_is_emulated_and_says_it_is_not_hyperv() {
    for entry in std::fs::read_dir(dir()).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().is_none_or(|e| e != "fixture") {
            continue;
        }
        let fx = parse(&std::fs::read(&path).unwrap()).unwrap();
        assert_eq!(
            fx.meta.provenance,
            Provenance::Emulated,
            "{}",
            path.display()
        );
        assert!(fx.meta.name.starts_with("qemu-"), "{}", path.display());
        let fw = fx.meta.guest_firmware.as_deref().unwrap();
        assert!(fw.contains("NOT Hyper-V"), "{fw}");
        assert!(fw.starts_with("qemu-"), "{fw}");
    }
    for n in FIXTURES {
        load(n);
    }
}

#[test]
fn ipxe_discover_as_measured() {
    for n in FIXTURES {
        let fx = load(n);
        let msgs = dhcp(&fx);
        let (dir, _, d) = &msgs[0];
        assert_eq!(*dir, Direction::ClientToServer);
        assert_eq!(d.message_type(), Some(MessageType::Discover));
        assert_eq!(&d.chaddr[..6], &CLIENT_MAC);
        // Option 60: 32 bytes, zero padded, not NUL terminated (Intel PXE 2.1 Table 2-1).
        let o60 = d.options.get(code::VENDOR_CLASS).unwrap();
        assert_eq!(o60, b"PXEClient:Arch:00000:UNDI:002001");
        assert_eq!(o60.len(), 32);
        let vc = VendorClass::parse(o60).unwrap();
        assert_eq!(vc.kind, ClientKind::Pxe);
        assert_eq!(vc.arch, Some(Arch::INTEL_X86PC));
        // iPXE reports UNDI 2.1 here, which is what Intel PXE 2.1 Note #1 says a client must report.
        assert_eq!(vc.undi, Some((2, 1)));
        // Option 93 is 2 bytes, 0 = BIOS; option 94 is type 1 (UNDI), 2.1.
        assert_eq!(d.options.get(code::CLIENT_ARCH), Some(&[0, 0][..]));
        let ndi = Ndi::parse(d.options.get(code::CLIENT_NDI).unwrap()).unwrap();
        assert_eq!((ndi.kind, ndi.major, ndi.minor), (1, 2, 1));
        // Option 97: type 0 and 16 bytes. The bytes are all zero because QEMU was given no SMBIOS UUID, so
        // this says nothing about byte order (`pxe.opt97` stays open).
        let uuid = ClientUuid::parse(d.options.get(code::CLIENT_UUID).unwrap()).unwrap();
        assert_eq!(uuid.0, [0u8; 16]);
        // Option 61 is type 1 (Ethernet) plus the MAC.
        let mut id = vec![1u8];
        id.extend_from_slice(&CLIENT_MAC);
        assert_eq!(d.options.get(code::CLIENT_ID), Some(&id[..]));
        // iPXE also sends option 77 (user class) "iPXE", which the UEFI notes say HTTP Boot does not.
        assert_eq!(d.options.get(77), Some(&b"iPXE"[..]));
        // Max message size 1472.
        assert_eq!(d.options.get_u16(code::MAX_MESSAGE_SIZE), Some(1472));
        // The parameter request list, in iPXE's order. 128 to 135 are all asked for (`pxe.opt128-135`).
        assert_eq!(
            d.options.get(code::PARAM_REQUEST_LIST),
            Some(
                &[
                    1, 3, 6, 7, 12, 15, 17, 26, 43, 60, 66, 67, 119, 128, 129, 130, 131, 132, 133,
                    134, 135, 175, 203
                ][..]
            )
        );
        // Option order on the wire.
        let order: Vec<u8> = d.options.iter().map(|(c, _)| c).collect();
        assert_eq!(order, [53, 57, 93, 94, 60, 77, 55, 175, 61, 97]);
        // And the server-side classifier agrees it is a BIOS PXE client.
        let c = classify(Some(o60), d.options.get(code::CLIENT_ARCH));
        assert_eq!(c.class, Class::Bios);
        assert_eq!(c.disagreements, vec![]);
    }
}

#[test]
fn slirp_offer_has_no_pxe_class_and_ipxe_waits_before_requesting() {
    let fx = load("qemu-seabios-user");
    let m = dhcp(&fx);
    let kinds: Vec<(Direction, MessageType, u64)> = m
        .iter()
        .map(|(d, t, msg)| (*d, msg.message_type().unwrap(), *t))
        .collect();
    let seq: Vec<_> = kinds.iter().map(|(d, t, _)| (*d, *t)).collect();
    assert_eq!(
        seq,
        [
            (C, Discover),
            (S, Offer),
            (C, Discover),
            (S, Offer),
            (C, Request),
            (S, Ack)
        ]
    );
    // The SLIRP OFFER names the file in the header and carries no option 60 at all.
    let offer = &m[1].2;
    assert_eq!(offer.options.get(code::VENDOR_CLASS), None);
    assert_eq!(&offer.file[..8], b"nbp.kpxe");
    // iPXE re-sent the DISCOVER about a second later even though an OFFER had arrived within a millisecond,
    // and sent the REQUEST about three seconds in: it waited for a PXE (option 60) answer first.
    assert!((1_000_000..1_100_000).contains(&kinds[2].2), "{kinds:?}");
    assert!((3_000_000..3_200_000).contains(&kinds[4].2), "{kinds:?}");
    // The REQUEST selects the server and the address offered.
    let req = &m[4].2;
    assert_eq!(req.options.get_ipv4(code::SERVER_ID), Some(offer.siaddr));
    assert_eq!(req.options.get_ipv4(code::REQUESTED_IP), Some(offer.yiaddr));
}

#[test]
fn pxeserve_answers_the_ipxe_client_at_once_with_the_boot_file() {
    let fx = load("qemu-seabios-pxeserve");
    let m = dhcp(&fx);
    let seq: Vec<_> = m
        .iter()
        .map(|(d, _, msg)| (*d, msg.message_type().unwrap()))
        .collect();
    assert_eq!(seq, [(C, Discover), (S, Offer), (C, Request), (S, Ack)]);
    // Whole exchange inside a millisecond: no retransmitted DISCOVER, because the OFFER carried PXEClient.
    assert!(m[3].1 < 1_000, "{}", m[3].1);
    for i in [1, 3] {
        let r = &m[i].2;
        assert_eq!(r.options.get(code::VENDOR_CLASS), Some(&b"PXEClient"[..]));
        assert_eq!(&r.file[..8], b"nbp.kpxe");
        assert_eq!(r.options.get(67), Some(&b"nbp.kpxe"[..]));
        assert_eq!(r.options.get(66), Some(&b"192.168.77.1"[..]));
        assert_eq!(r.yiaddr.octets(), [192, 168, 77, 100]);
        // RFC 6842: the client identifier comes back unaltered.
        assert_eq!(
            r.options.get(code::CLIENT_ID),
            m[0].2.options.get(code::CLIENT_ID)
        );
        // Options 93, 94 and 97 are echoed.
        assert_eq!(r.options.get(code::CLIENT_ARCH), Some(&[0, 0][..]));
        assert_eq!(r.options.get(code::CLIENT_NDI), Some(&[1, 2, 1][..]));
        assert_eq!(r.options.get(code::CLIENT_UUID).map(<[u8]>::len), Some(17));
        // Our reply has no option 43: this client did not need one to boot (it got the file from the header).
        assert_eq!(r.options.get(43), None);
    }
}

#[test]
fn ipxe_tftp_read_as_measured() {
    for n in FIXTURES {
        let fx = load(n);
        let t = tftp(&fx);
        // RRQ: octet, blksize 1432 and tsize 0 only. No timeout, no windowsize.
        let Tftp::Rrq(rrq) = &t[0].1 else {
            panic!("{:?}", t[0])
        };
        assert_eq!(t[0].0, Direction::ClientToServer);
        assert_eq!(rrq.filename, "nbp.kpxe");
        let opts: Vec<(&str, &str)> = rrq.options.iter().collect();
        assert_eq!(opts, [("blksize", "1432"), ("tsize", "0")]);
        // OACK echoes blksize and states the real size (150 lines of 42 bytes).
        let Tftp::Oack(o) = &t[1].1 else {
            panic!("{:?}", t[1])
        };
        assert_eq!(o.get("blksize"), Some("1432"));
        assert_eq!(o.get("tsize"), Some("6300"));
        assert_eq!(o.len(), 2);
        // ACK 0, then DATA 1.. with 1432 bytes each and a short final block, each ACKed.
        assert_eq!(t[2].1, Tftp::Ack { block: 0 });
        let mut total = 0usize;
        let mut last = 0u16;
        for (dir, p) in &t[3..] {
            match p {
                Tftp::Data { block, data } => {
                    assert_eq!(*dir, Direction::ServerToClient);
                    assert_eq!(*block, last + 1);
                    last = *block;
                    total += data.len();
                    assert!(data.len() <= 1432);
                }
                Tftp::Ack { block } => {
                    assert_eq!(*dir, Direction::ClientToServer);
                    assert_eq!(*block, last);
                }
                other => panic!("{other:?}"),
            }
        }
        assert_eq!(total, 6300);
        assert_eq!(last, 5);
    }
}
