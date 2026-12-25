//! `--log-packets` for TFTP: the datagrams the client sends (RRQ, ACK, ERROR, garbage) are logged as
//! `kind=packet proto=tftp dir=in` lines whose hex is exactly what was sent, the acknowledgements of one
//! transfer are capped, and without the flag no such line exists.

use std::collections::BTreeMap;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use pxeserve::config::{Config, Mode, Ports};
use pxeserve::limits::{Limits, SystemClock};
use pxeserve::logging::{HexCapture, PacketLog};
use pxeserve::server::{RunningServer, Server};
use pxeserve::udp::recv_within;

const WAIT: Duration = Duration::from_secs(20);

static COUNTER: AtomicUsize = AtomicUsize::new(0);

struct Rig {
    server: RunningServer,
    log: Arc<PacketLog>,
    base: PathBuf,
}

impl Rig {
    fn new(hex: HexCapture, file: &[u8]) -> Self {
        Self::with_limits(hex, file, Limits::default())
    }

    fn with_limits(hex: HexCapture, file: &[u8], limits: Limits) -> Self {
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let base = std::env::temp_dir().join(format!("pxeserve-tin-{}-{n}", std::process::id()));
        fs::create_dir_all(&base).unwrap();
        fs::write(base.join("boot.bin"), file).unwrap();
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
            log_packets: hex == HexCapture::On,
            pxe_vendor_option: false,
            http_boot_urls: BTreeMap::new(),
            ipxe_script: None,
            ipxe_script_url: None,
            limits: Vec::new(),
        };
        let log = Arc::new(PacketLog::new(Arc::new(SystemClock), hex).with_memory());
        let server = Server::start(&config, Arc::clone(&log), limits).expect("server starts");
        Self { server, log, base }
    }

    /// Send `request` from a fresh socket and return the socket, the first reply and its source.
    fn send_request(&self, request: &[u8]) -> (UdpSocket, Vec<u8>, SocketAddr) {
        let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        sock.send_to(request, self.server.addrs().tftp[0]).unwrap();
        let (reply, from) = recv(&sock);
        (sock, reply, from)
    }

    fn wait_for(&self, needle: &str) {
        for _ in 0..200 {
            if self.log.lines().iter().any(|l| l.contains(needle)) {
                return;
            }
            std::thread::sleep(Duration::from_millis(25));
        }
        panic!("no log line with {needle:?}: {:#?}", self.log.lines());
    }

    /// `(line without hex, decoded hex)` of the inbound TFTP packet lines.
    fn inbound(&self) -> Vec<(String, Vec<u8>)> {
        self.log
            .lines()
            .iter()
            .filter(|l| l.contains(" kind=packet proto=tftp ") && l.contains(" dir=in "))
            .map(|l| {
                let (head, hex) = l.split_once(" hex=").expect("hex is the last field");
                (head.to_owned(), unhex(hex))
            })
            .collect()
    }
}

impl Drop for Rig {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.base);
    }
}

fn unhex(text: &str) -> Vec<u8> {
    text.trim()
        .as_bytes()
        .chunks_exact(2)
        .map(|c| u8::from_str_radix(std::str::from_utf8(c).unwrap(), 16).unwrap())
        .collect()
}

fn recv(sock: &UdpSocket) -> (Vec<u8>, SocketAddr) {
    let mut buf = [0u8; 2048];
    let (n, from) = recv_within(sock, &mut buf, WAIT).expect("a reply");
    (buf[..n].to_vec(), from)
}

fn rrq(name: &str, options: &[(&str, &str)]) -> Vec<u8> {
    let mut p = vec![0, 1];
    p.extend_from_slice(name.as_bytes());
    p.push(0);
    p.extend_from_slice(b"octet\0");
    for (k, v) in options {
        p.extend_from_slice(k.as_bytes());
        p.push(0);
        p.extend_from_slice(v.as_bytes());
        p.push(0);
    }
    p
}

fn ack(block: u16) -> Vec<u8> {
    let mut p = vec![0, 4];
    p.extend_from_slice(&block.to_be_bytes());
    p
}

fn error(code: u8, text: &str) -> Vec<u8> {
    let mut p = vec![0, 5, 0, code];
    p.extend_from_slice(text.as_bytes());
    p.push(0);
    p
}

#[test]
fn rrq_ack_error_and_a_second_rrq_are_logged_as_sent() {
    let rig = Rig::new(HexCapture::On, &[7u8; 1000]);
    let opts = [("tsize", "0"), ("blksize", "512"), ("windowsize", "2")];
    let mut sent = Vec::new();

    sent.push(rrq("boot.bin", &opts));
    let (sock, oack, from) = rig.send_request(&sent[0]);
    assert_eq!(oack[..2], [0, 6]);
    sent.push(ack(0));
    sock.send_to(&sent[1], from).unwrap();
    let (data1, _) = recv(&sock);
    assert_eq!(data1[..4], [0, 3, 0, 1]);
    let (data2, _) = recv(&sock);
    assert_eq!(data2[..4], [0, 3, 0, 2]);
    // The firmware gives up on this transfer.
    sent.push(error(0, "TFTP Aborted"));
    sock.send_to(&sent[2], from).unwrap();
    rig.wait_for("peer sent error 0 TFTP Aborted");

    sent.push(rrq("boot.bin", &[("blksize", "1024")]));
    let (sock, oack, from) = rig.send_request(&sent[3]);
    assert_eq!(oack[..2], [0, 6]);
    sent.push(ack(0));
    sock.send_to(&sent[4], from).unwrap();
    let (data, _) = recv(&sock);
    assert_eq!(data[..4], [0, 3, 0, 1]);
    sent.push(ack(1));
    sock.send_to(&sent[5], from).unwrap();
    rig.wait_for("decision=served");

    let logged = rig.inbound();
    let hex: Vec<&Vec<u8>> = logged.iter().map(|(_, h)| h).collect();
    assert_eq!(
        hex,
        sent.iter().collect::<Vec<_>>(),
        "{:#?}",
        rig.log.lines()
    );
    let want = [
        "rrq mode=octet opts=tsize=0,blksize=512,windowsize=2 file=boot.bin",
        "ack block=0",
        "error code=0 message=TFTP Aborted",
        "rrq mode=octet opts=blksize=1024 file=boot.bin",
        "ack block=0",
        "ack block=1",
    ];
    for ((line, _), want) in logged.iter().zip(want) {
        assert!(
            line.contains(&format!("summary=\"{want}\"")),
            "{want} in {line}"
        );
        assert!(line.contains(" peer=\"127.0.0.1:"), "{line}");
    }
    let (line, raw) = &logged[0];
    assert!(
        line.contains(&format!(" len={0} captured={0} ", raw.len())),
        "{line}"
    );
    // The server's own datagrams are still logged, as before.
    assert!(
        rig.log
            .lines()
            .iter()
            .any(|l| l.contains("proto=tftp") && l.contains("dir=out"))
    );
}

#[test]
fn only_the_first_eight_acks_of_a_transfer_are_logged_then_one_summary_line() {
    // 100 bytes in blocks of 8: 13 blocks, ACK 0 to ACK 13 is 14 acknowledgements.
    let rig = Rig::new(HexCapture::On, &[1u8; 100]);
    let (sock, _oack, from) = rig.send_request(&rrq("boot.bin", &[("blksize", "8")]));
    sock.send_to(&ack(0), from).unwrap();
    for block in 1..=13u16 {
        let (data, _) = recv(&sock);
        assert_eq!(data[2..4], block.to_be_bytes());
        sock.send_to(&ack(block), from).unwrap();
    }
    rig.wait_for("decision=served");
    rig.wait_for("ack suppressed 6 more");
    let logged = rig.inbound();
    // The request, eight acknowledgements, the summary line.
    assert_eq!(logged.len(), 10, "{:#?}", rig.log.lines());
    for (i, (_, raw)) in logged[1..9].iter().enumerate() {
        assert_eq!(raw, &ack(u16::try_from(i).unwrap()));
    }
    let (line, raw) = &logged[9];
    assert_eq!(raw.as_slice(), &[] as &[u8]);
    assert!(line.contains(" len=0 captured=0 "), "{line}");
    assert!(
        line.contains("summary=\"ack suppressed 6 more (first 8 logged, last block=13)\""),
        "{line}"
    );
}

#[test]
fn a_malformed_datagram_and_a_hostile_filename_are_logged_without_forging_a_line() {
    let rig = Rig::new(HexCapture::On, &[1u8; 100]);
    let (sock, _oack, from) = rig.send_request(&rrq("boot.bin", &[("blksize", "8")]));
    let garbage = vec![0, 4, 0];
    sock.send_to(&garbage, from).unwrap();
    // The session ends the transfer with an ERROR of its own.
    rig.wait_for("failed: packet truncated");
    let evil = rrq("x\"y\r\nts=1 kind=packet dir=in", &[]);
    let (_s, reply, _) = rig.send_request(&evil);
    assert_eq!(reply[..2], [0, 5]);
    rig.wait_for("ts=1 kind=packet");
    let logged = rig.inbound();
    let hex: Vec<&Vec<u8>> = logged.iter().map(|(_, h)| h).collect();
    assert!(hex.contains(&&garbage), "{:#?}", rig.log.lines());
    let (line, _) = logged.iter().find(|(_, h)| *h == garbage).unwrap();
    assert!(line.contains("summary=\"malformed opcode=4 ("), "{line}");
    assert!(hex.contains(&&evil));
    for l in rig.log.lines() {
        assert!(l.starts_with("ts=20"), "a forged or split line: {l:?}");
        assert!(!l.contains('\r'));
    }
    assert!(
        rig.log
            .lines()
            .iter()
            .any(|l| l.contains("x\\\"y\\r\\nts=1"))
    );
}

#[test]
fn without_the_flag_no_inbound_tftp_packet_line_is_written() {
    let rig = Rig::new(HexCapture::Off, &[1u8; 100]);
    let (sock, _oack, from) = rig.send_request(&rrq("boot.bin", &[("blksize", "8")]));
    sock.send_to(&ack(0), from).unwrap();
    for block in 1..=13u16 {
        let _ = recv(&sock);
        sock.send_to(&ack(block), from).unwrap();
    }
    rig.wait_for("decision=served");
    let lines = rig.log.lines();
    assert!(lines.iter().any(|l| l.contains("decision=served")));
    assert!(
        !lines.iter().any(|l| l.contains("kind=packet")),
        "{lines:#?}"
    );
}

#[test]
fn a_datagram_over_the_request_limit_is_dropped_as_oversize() {
    let rig = Rig::new(HexCapture::Off, &[1u8; 100]);
    let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
    sock.send_to(&[0u8; 600], rig.server.addrs().tftp[0])
        .unwrap();
    rig.wait_for("oversize datagram (600 bytes)");
}

#[test]
fn only_the_first_64_other_datagrams_of_a_transfer_are_logged() {
    // The transfer has to outlast 70 round trips on a loaded machine: a peer that has acknowledged
    // nothing is dropped after two sends, so acknowledge first, and keep every timeout long.
    let rig = Rig::with_limits(
        HexCapture::On,
        &[1u8; 100],
        Limits::default().with_idle_timeout(Duration::from_secs(300)),
    );
    let opts = [("blksize", "512"), ("timeout", "60")];
    let (sock, _oack, from) = rig.send_request(&rrq("boot.bin", &opts));
    sock.send_to(&ack(0), from).unwrap();
    let _ = recv(&sock);
    let stranger = UdpSocket::bind("127.0.0.1:0").unwrap();
    for _ in 0..70 {
        stranger.send_to(&[0, 4, 0], from).unwrap();
        // The answer shows the datagram was taken, so none is lost to a full buffer.
        let _ = recv(&stranger);
    }
    sock.send_to(&ack(1), from).unwrap();
    rig.wait_for("other datagrams suppressed 6 more");
}

#[test]
fn a_stranger_cannot_keep_an_idle_transfer_alive() {
    let rig = Rig::with_limits(
        HexCapture::Off,
        &[1u8; 100],
        Limits::default().with_idle_timeout(Duration::from_millis(1500)),
    );
    let (sock, _oack, from) = rig.send_request(&rrq("boot.bin", &[("blksize", "8")]));
    sock.send_to(&ack(0), from).unwrap();
    let stranger = UdpSocket::bind("127.0.0.1:0").unwrap();
    for _ in 0..20 {
        let _ = stranger.send_to(&ack(1), from);
        std::thread::sleep(Duration::from_millis(200));
    }
    assert!(
        rig.log
            .lines()
            .iter()
            .any(|l| l.contains("cancelled: idle timeout")),
        "{:#?}",
        rig.log.lines()
    );
}
