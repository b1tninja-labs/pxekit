//! The TFTP half of the real Hyper-V runs of 2026-12-15, through the `tftpkit`-backed server of `pxeserve`.
//!
//! The fixtures `fixtures/hyperv/gen1-legacy-pxe.fixture` (Generation 1, BIOS PXE) and
//! `fixtures/hyperv/gen2-pxe.fixture` (Generation 2, UEFI PXE, Secure Boot off) hold only the server's replies:
//! the run's log did not record the requests. The requests sent here are therefore RECONSTRUCTED from what the
//! replies accept (the OACK names exactly the options asked for that the server accepts), with the transfer mode
//! `octet` assumed and the option order of the OACK. What is asserted is what our server answers to them, and
//! that it equals the real run's reply byte for byte. The boot file served is the DATA payload of the fixture.
//!
//! In both runs the firmware first asked for the file with a size probe, sent an ERROR a moment later (Gen 1
//! code 0 "TFTP Aborted", Gen 2 code 8 "User aborted the transfer") and then asked again; that is the
//! behaviour recorded here, not a defect of the server.

use std::collections::BTreeMap;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use pxekit_fixtures::{Direction, Fixture, Proto, parse};
use pxeserve::config::{Config, Mode, Ports};
use pxeserve::limits::{Limits, SystemClock};
use pxeserve::logging::{HexCapture, PacketLog};
use pxeserve::server::{RunningServer, Server};
use pxeserve::udp::recv_within;

const WAIT: Duration = Duration::from_secs(20);
const QUIET: Duration = Duration::from_millis(400);

static COUNTER: AtomicUsize = AtomicUsize::new(0);

fn load(name: &str) -> Fixture {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../fixtures/hyperv")
        .join(name);
    parse(&fs::read(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display())))
        .unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

/// The fixture's TFTP replies, in order.
fn replies(fx: &Fixture) -> Vec<Vec<u8>> {
    fx.packets
        .iter()
        .filter(|p| p.proto == Proto::Tftp)
        .inspect(|p| assert_eq!(p.direction, Direction::ServerToClient))
        .map(|p| p.data.clone())
        .collect()
}

struct Rig {
    server: RunningServer,
    log: Arc<PacketLog>,
    base: PathBuf,
}

impl Rig {
    fn new(name: &str, file: &[u8]) -> Self {
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let base = std::env::temp_dir().join(format!("pxeserve-hv-{}-{n}", std::process::id()));
        fs::create_dir_all(&base).unwrap();
        fs::write(base.join(name), file).unwrap();
        let config = Config {
            binds: vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
            relays: Vec::new(),
            allow_wildcard: false,
            broadcast_listen: false,
            mode: Mode::ProxyDhcp,
            switch: None,
            interface: None,
            root: fs::canonicalize(&base).unwrap(),
            log_file: None,
            ports: Ports {
                dhcp: 0,
                dhcp_client: 68,
                dhcp6: 0,
                tftp: 0,
                proxy: 0,
                http: 0,
            },
            boot_files: BTreeMap::new(),
            boot_servers: BTreeMap::new(),
            bootp_file: None,
            bootp_addresses: false,
            log_packets: false,
            pxe_vendor_option: false,
            http_boot_urls: BTreeMap::new(),
            ipxe_script: None,
            ipxe_script_url: None,
            limits: Vec::new(),
        };
        let log = Arc::new(PacketLog::new(Arc::new(SystemClock), HexCapture::Off).with_memory());
        let server =
            Server::start(&config, Arc::clone(&log), Limits::default()).expect("server starts");
        Self { server, log, base }
    }

    fn rrq(&self, name: &str, options: &[(&str, &str)]) -> (UdpSocket, Vec<u8>, SocketAddr) {
        let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        let mut request = vec![0, 1];
        request.extend_from_slice(name.as_bytes());
        request.push(0);
        request.extend_from_slice(b"octet\0");
        for (k, v) in options {
            request.extend_from_slice(k.as_bytes());
            request.push(0);
            request.extend_from_slice(v.as_bytes());
            request.push(0);
        }
        sock.send_to(&request, self.server.addrs().tftp[0]).unwrap();
        let (reply, from) = recv(&sock);
        (sock, reply, from)
    }

    fn has_log(&self, needle: &str) -> bool {
        // The log line of a finished transfer is written by the transfer's own thread.
        for _ in 0..100 {
            if self.log.lines().iter().any(|l| l.contains(needle)) {
                return true;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        false
    }
}

impl Drop for Rig {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.base);
    }
}

fn recv(sock: &UdpSocket) -> (Vec<u8>, SocketAddr) {
    let mut buf = [0u8; 2048];
    let (n, from) = recv_within(sock, &mut buf, WAIT).expect("a reply");
    (buf[..n].to_vec(), from)
}

fn silent(sock: &UdpSocket) {
    let mut buf = [0u8; 2048];
    assert!(
        recv_within(sock, &mut buf, QUIET).is_err(),
        "the server sent something after the client's ERROR or the last ACK"
    );
}

fn error_packet(code: u8, text: &str) -> Vec<u8> {
    let mut p = vec![0, 5, 0, code];
    p.extend_from_slice(text.as_bytes());
    p.push(0);
    p
}

fn ack(block: u16) -> Vec<u8> {
    let mut p = vec![0, 4];
    p.extend_from_slice(&block.to_be_bytes());
    p
}

#[test]
fn gen1_tsize_probe_then_blksize_1456_is_answered_as_in_the_real_run() {
    let fx = load("gen1-legacy-pxe.fixture");
    let real = replies(&fx);
    assert_eq!(real.len(), 3);
    let file = &real[2][4..];
    assert_eq!(file.len(), 121);
    let rig = Rig::new("pxekit-nbp-bios.bin", file);

    // First request: a size probe. The OACK names the size of the file and nothing else.
    let (sock, oack, from) = rig.rrq("pxekit-nbp-bios.bin", &[("tsize", "0")]);
    assert!(oack == real[0], "{oack:?} vs {:?}", real[0]);
    // The ROM aborts the probe; the server stops and sends nothing more.
    sock.send_to(&error_packet(0, "TFTP Aborted"), from)
        .unwrap();
    silent(&sock);
    assert!(rig.has_log("pxekit-nbp-bios.bin: peer sent error 0 TFTP Aborted"));

    // Second request: blksize 1456. OACK, then the whole 121 octets as DATA 1.
    let (sock, oack, from) = rig.rrq("pxekit-nbp-bios.bin", &[("blksize", "1456")]);
    assert!(oack == real[1], "{oack:?} vs {:?}", real[1]);
    sock.send_to(&ack(0), from).unwrap();
    let (data, _) = recv(&sock);
    assert!(data == real[2], "DATA 1 differs from the real one");
    sock.send_to(&ack(1), from).unwrap();
    silent(&sock);
    assert!(rig.has_log("decision=served"));
    assert!(rig.has_log("pxekit-nbp-bios.bin (121 bytes)"));
}

#[test]
fn gen2_probe_then_blksize_1456_windowsize_4_is_answered_as_in_the_real_run() {
    let fx = load("gen2-pxe.fixture");
    let real = replies(&fx);
    assert_eq!(real.len(), 4);
    // Blocks 1 and 2 of 1456 and 80 octets.
    assert_eq!((real[2].len(), real[3].len()), (1460, 84));
    let mut file = real[2][4..].to_vec();
    file.extend_from_slice(&real[3][4..]);
    assert_eq!(file.len(), 1536);
    let rig = Rig::new("pxekit-nbp-uefi.efi", &file);

    // First request: tsize, blksize and windowsize. All three are accepted, windowsize 4 included.
    let all = [("tsize", "0"), ("blksize", "1456"), ("windowsize", "4")];
    let (sock, oack, from) = rig.rrq("pxekit-nbp-uefi.efi", &all);
    assert!(oack == real[0], "{oack:?} vs {:?}", real[0]);
    sock.send_to(&error_packet(8, "User aborted the transfer"), from)
        .unwrap();
    silent(&sock);
    assert!(rig.has_log("pxekit-nbp-uefi.efi: peer sent error 8 User aborted the transfer"));

    // Second request: no tsize. OACK, then both blocks back to back inside the window of 4.
    let (sock, oack, from) = rig.rrq(
        "pxekit-nbp-uefi.efi",
        &[("blksize", "1456"), ("windowsize", "4")],
    );
    assert!(oack == real[1], "{oack:?} vs {:?}", real[1]);
    sock.send_to(&ack(0), from).unwrap();
    let (d1, _) = recv(&sock);
    let (d2, _) = recv(&sock);
    assert!(d1 == real[2], "DATA 1 differs from the real one");
    assert!(d2 == real[3], "DATA 2 differs from the real one");
    sock.send_to(&ack(2), from).unwrap();
    silent(&sock);
    assert!(rig.has_log("pxekit-nbp-uefi.efi (1536 bytes)"));
}
