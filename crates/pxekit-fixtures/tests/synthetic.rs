//! The committed fixtures under `fixtures/`.
//!
//! Synthetic files are produced here by the real `pxekit-dhcp` and `pxekit-tftp` encoders and
//! compared byte for byte with what is committed. Regenerate with
//! `PXEKIT_REGEN_FIXTURES=1 cargo test -p pxekit-fixtures --test synthetic`.
//! Every value is a placeholder chosen for the test: none of it was observed on any guest.

use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};

use pxekit_dhcp::pxe::{Arch, ClientKind, ClientUuid, Ndi, VendorClass};
use pxekit_dhcp::v4::{Message, MessageType, Op, code};
use pxekit_fixtures::{Direction, Fixture, Meta, Packet, Proto, Provenance, parse, write};

const CLIENT_MAC: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x01];
const CLIENT_IP: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 100);
const SERVER_IP: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures")
}

fn discover(arch: u16) -> Message {
    let mut m = Message::new(Op::Request);
    m.xid = 0x5058_4531;
    m.flags = 0x8000;
    m.chaddr[..6].copy_from_slice(&CLIENT_MAC);
    m.options
        .set(code::MESSAGE_TYPE, [MessageType::Discover.to_u8()]);
    m.options.set(code::PARAM_REQUEST_LIST, [1, 3, 6, 66, 67]);
    m.options.set(code::MAX_MESSAGE_SIZE, 1472u16.to_be_bytes());
    let class = VendorClass {
        kind: ClientKind::Pxe,
        arch: Some(Arch(arch)),
        undi: Some((3, 16)),
    };
    m.options
        .set(code::VENDOR_CLASS, class.to_client_string().into_bytes());
    m.options.set(code::CLIENT_ARCH, Arch(arch).0.to_be_bytes());
    m.options.set(
        code::CLIENT_NDI,
        Ndi {
            kind: 1,
            major: 3,
            minor: 16,
        }
        .to_bytes(),
    );
    let mut guid = [0u8; 16];
    for (i, b) in guid.iter_mut().enumerate() {
        *b = u8::try_from(0xa0 + i).unwrap();
    }
    m.options
        .set(code::CLIENT_UUID, ClientUuid(guid).to_bytes());
    m
}

fn offer(to: &Message, file: &str) -> Message {
    let mut r = to.reply_skeleton();
    r.yiaddr = CLIENT_IP;
    r.siaddr = SERVER_IP;
    r.file = file.as_bytes().to_vec();
    r.options
        .set(code::MESSAGE_TYPE, [MessageType::Offer.to_u8()]);
    r.options.set_ipv4(code::SERVER_ID, SERVER_IP);
    r.options.set_u32(code::LEASE_TIME, 3600);
    r.options.set(code::VENDOR_CLASS, b"PXEClient".to_vec());
    r
}

fn meta(name: &str, sources: &[&str]) -> Meta {
    Meta {
        name: name.into(),
        provenance: Provenance::Synthetic,
        capture_date: None,
        host_os_build: None,
        guest_generation: None,
        guest_firmware: None,
        nic_type: None,
        sources: sources.iter().map(|s| (*s).to_owned()).collect(),
    }
}

fn pkt(proto: Proto, dir: Direction, t: u64, src: &str, dst: &str, data: Vec<u8>) -> Packet {
    Packet {
        proto,
        direction: dir,
        time_us: t,
        src: src.parse().unwrap(),
        dst: dst.parse().unwrap(),
        data,
    }
}

const NOT_OBSERVED: &str = "SYNTHETIC: every value (xid, MAC, UUID, UNDI version, addresses) is a placeholder; \
none was observed on a Hyper-V guest and nothing here is evidence of what any firmware sends";

fn bios_fixture() -> Fixture {
    let bios = discover(0);
    let enc = |m: &Message| m.encode(1500).unwrap();
    Fixture {
        meta: meta(
            "synthetic-bios-discover",
            &[
                NOT_OBSERVED,
                "built by pxekit-dhcp Message::encode in crates/pxekit-fixtures/tests/synthetic.rs",
                "RFC 2131 message layout; RFC 4578 sections 2.1 to 2.3 for options 93, 94, 97; option 60 string per docs/research/intel-pxe-spec-notes.md",
                "architecture 0 is the BIOS value in the IANA Processor Architecture Types registry",
            ],
        ),
        packets: vec![pkt(
            Proto::Dhcp4,
            Direction::ClientToServer,
            0,
            "0.0.0.0:68",
            "255.255.255.255:67",
            enc(&bios),
        )],
    }
}

fn uefi_fixture() -> Fixture {
    let uefi = discover(7);
    let uefi_offer = offer(&uefi, "ipxe.efi");
    let enc = |m: &Message| m.encode(1500).unwrap();
    Fixture {
        meta: meta(
            "synthetic-uefi-x64-discover-offer",
            &[
                NOT_OBSERVED,
                "built by pxekit-dhcp Message::encode in crates/pxekit-fixtures/tests/synthetic.rs",
                "RFC 2131 message layout; RFC 4578 options 93, 94, 97 and erratum 4624 (x64 UEFI is 7)",
                "the offer is a plain DHCPOFFER with siaddr and file set; it is not ProxyDHCP and not the output of pxekit-dhcp's Server",
            ],
        ),
        packets: vec![
            pkt(
                Proto::Dhcp4,
                Direction::ClientToServer,
                0,
                "0.0.0.0:68",
                "255.255.255.255:67",
                enc(&uefi),
            ),
            pkt(
                Proto::Dhcp4,
                Direction::ServerToClient,
                2_000,
                "192.0.2.1:67",
                "255.255.255.255:68",
                enc(&uefi_offer),
            ),
        ],
    }
}

fn tftp_fixture() -> Fixture {
    let rrq = pxekit_tftp::Packet::Rrq(pxekit_tftp::Request {
        filename: "ipxe.efi".into(),
        mode: pxekit_tftp::Mode::Octet,
        options: {
            let mut o = pxekit_tftp::Options::new();
            o.push("tsize", "0");
            o.push("blksize", "1456");
            o
        },
    });
    let oack = pxekit_tftp::Packet::Oack({
        let mut o = pxekit_tftp::Options::new();
        o.push("tsize", "123456");
        o.push("blksize", "1456");
        o
    });
    Fixture {
        meta: meta(
            "synthetic-tftp-read-oack",
            &[
                NOT_OBSERVED,
                "built by pxekit-tftp Packet::encode in crates/pxekit-fixtures/tests/synthetic.rs",
                "RFC 1350 section 5 RRQ and OACK framing; RFC 2347, RFC 2348 (blksize), RFC 2349 (tsize)",
                "the option set and values are a toy; which options a Hyper-V client asks for is unmeasured",
            ],
        ),
        packets: vec![
            pkt(
                Proto::Tftp,
                Direction::ClientToServer,
                0,
                "192.0.2.100:49152",
                "192.0.2.1:69",
                rrq.encode().unwrap(),
            ),
            pkt(
                Proto::Tftp,
                Direction::ServerToClient,
                1_500,
                "192.0.2.1:50000",
                "192.0.2.100:49152",
                oack.encode().unwrap(),
            ),
        ],
    }
}

fn expected() -> Vec<(&'static str, Fixture)> {
    vec![
        ("bios-discover", bios_fixture()),
        ("uefi-x64-discover-offer", uefi_fixture()),
        ("tftp-read-oack", tftp_fixture()),
    ]
}

#[test]
fn committed_synthetic_files_equal_encoder_output() {
    let regen = std::env::var_os("PXEKIT_REGEN_FIXTURES").is_some();
    for (file, fx) in expected() {
        let path = root().join("synthetic").join(format!("{file}.fixture"));
        let want = write(&fx).unwrap();
        if regen {
            std::fs::write(&path, &want).unwrap();
        }
        let have =
            std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
        assert_eq!(have.replace("\r\n", "\n"), want, "{}", path.display());
    }
}

fn fixture_files(dir: &Path) -> Vec<PathBuf> {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut v: Vec<PathBuf> = rd
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|x| x == "fixture"))
        .collect();
    v.sort();
    v
}

#[test]
fn every_synthetic_file_parses_is_synthetic_and_its_payloads_decode() {
    let files = fixture_files(&root().join("synthetic"));
    assert!(
        files.len() >= 3,
        "expected the committed synthetic fixtures"
    );
    for path in files {
        let fx = parse(&std::fs::read(&path).unwrap())
            .unwrap_or_else(|e| panic!("{}: {e}", path.display()));
        assert_eq!(
            fx.meta.provenance,
            Provenance::Synthetic,
            "{}",
            path.display()
        );
        for p in &fx.packets {
            match p.proto {
                Proto::Dhcp4 => {
                    Message::decode(&p.data).unwrap();
                }
                Proto::Tftp => {
                    pxekit_tftp::Packet::decode(&p.data).unwrap();
                }
                _ => panic!("unexpected proto in {}", path.display()),
            }
        }
    }
}

#[test]
fn the_uefi_discover_carries_architecture_seven_and_the_bios_one_zero() {
    let get = |file: &str, idx: usize| {
        let fx = parse(&std::fs::read(root().join("synthetic").join(file)).unwrap()).unwrap();
        Message::decode(&fx.packets[idx].data).unwrap()
    };
    let uefi = get("uefi-x64-discover-offer.fixture", 0);
    assert_eq!(uefi.options.get(code::CLIENT_ARCH), Some(&[0, 7][..]));
    assert_eq!(
        uefi.options.get(code::VENDOR_CLASS),
        Some(&b"PXEClient:Arch:00007:UNDI:003016"[..])
    );
    let bios = get("bios-discover.fixture", 0);
    assert_eq!(bios.options.get(code::CLIENT_ARCH), Some(&[0, 0][..]));
    let offer = get("uefi-x64-discover-offer.fixture", 1);
    assert_eq!(offer.file, b"ipxe.efi");
    assert_eq!(offer.siaddr, SERVER_IP);
}

#[test]
fn real_fixtures_live_only_under_hyperv_and_synthetic_only_under_synthetic() {
    for path in fixture_files(&root().join("hyperv")) {
        let fx = parse(&std::fs::read(&path).unwrap())
            .unwrap_or_else(|e| panic!("{}: {e}", path.display()));
        assert_eq!(
            fx.meta.provenance,
            Provenance::Real,
            "{} must be real",
            path.display()
        );
    }
    // `fixtures/hyperv/` is empty until a human captures on a Hyper-V host (owner decision D7).
    // A synthetic file placed there, or a real one under synthetic/, fails here or above.
}
