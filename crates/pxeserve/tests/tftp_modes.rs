//! ROADMAP `tftp.modes` and `tftp.rollover`, end to end through `pxeserve`: what the server's
//! TFTP port does with each transfer mode, and with a transfer past block 65535.

use std::collections::BTreeMap;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, UdpSocket};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use pxeserve::config::{Config, Mode, Ports};
use pxeserve::limits::{Limits, SystemClock};
use pxeserve::logging::{HexCapture, PacketLog};
use pxeserve::server::{RunningServer, Server};
use pxeserve::udp::recv_within;
use tftpkit::{ClientAction, ClientConfig, ClientEvent, ClientSession, Outcome, Packet};

const WAIT: Duration = Duration::from_secs(60);

/// Line endings and NULs that a netascii conversion would rewrite.
const TEXT: &[u8] = b"a\nb\r\nc\rd\0e\r\0f";

static COUNTER: AtomicUsize = AtomicUsize::new(0);

struct Rig {
    server: RunningServer,
    base: PathBuf,
}

impl Rig {
    fn new(file: &[u8]) -> Self {
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let base = std::env::temp_dir().join(format!("pxeserve-modes-{}-{n}", std::process::id()));
        fs::create_dir_all(&base).unwrap();
        fs::write(base.join("f"), file).unwrap();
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
        let server = Server::start(&config, log, Limits::default()).expect("server starts");
        Self { server, base }
    }

    /// Send one raw request and return the first datagram that comes back.
    fn first_reply(&self, opcode: u8, mode: &str) -> Vec<u8> {
        let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        let mut request = vec![0, opcode, b'f', 0];
        request.extend_from_slice(mode.as_bytes());
        request.push(0);
        sock.send_to(&request, self.server.addrs().tftp[0]).unwrap();
        let mut buf = [0u8; 600];
        let (n, _) = recv_within(&sock, &mut buf, WAIT).expect("a reply");
        buf[..n].to_vec()
    }
}

impl Drop for Rig {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.base);
    }
}

#[test]
fn octet_is_served_byte_for_byte_whatever_the_case_of_the_mode() {
    let rig = Rig::new(TEXT);
    for mode in ["octet", "OcTeT", "OCTET"] {
        let reply = rig.first_reply(1, mode);
        assert_eq!(reply[..4], [0, 3, 0, 1], "DATA 1 for {mode}");
        assert_eq!(&reply[4..], TEXT, "{mode}");
    }
}

#[test]
fn netascii_and_mail_are_refused_with_error_4_and_no_data() {
    let rig = Rig::new(TEXT);
    for mode in ["netascii", "NetASCII", "mail"] {
        let reply = rig.first_reply(1, mode);
        assert_eq!(reply[..4], [0, 5, 0, 4], "ERROR 4 for {mode}: {reply:?}");
    }
}

#[test]
fn a_transfer_past_block_65535_wraps_and_arrives_whole() {
    // 8-octet blocks, so that 70000 blocks are a 560 kB file.
    let file: Vec<u8> = (0..8 * 70_000 + 3u32)
        .map(|i| u8::try_from(i % 251).unwrap())
        .collect();
    let rig = Rig::new(&file);
    let mut cfg = ClientConfig::new("f");
    cfg.blksize = Some(8);
    cfg.windowsize = Some(8);

    let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
    let (mut session, mut pending) = ClientSession::start(cfg, rig.server.addrs().tftp[0]);
    let mut data = Vec::new();
    let mut block_zero_seen = false;
    let mut buf = [0u8; 600];
    // Reset by every delivery: a loaded machine is slow, a stuck transfer delivers nothing.
    let mut end = Instant::now() + WAIT;
    let outcome = 'transfer: loop {
        for action in pending.drain(..) {
            match action {
                ClientAction::Send { to, packet } => {
                    sock.send_to(&packet.encode().unwrap(), to).unwrap();
                }
                ClientAction::Deliver { offset, data: d } => {
                    assert_eq!(usize::try_from(offset).unwrap(), data.len(), "gap");
                    data.extend_from_slice(&d);
                    end = Instant::now() + WAIT;
                }
                ClientAction::Finish(o) => break 'transfer o,
                ClientAction::SetTimer(_) => {}
            }
        }
        assert!(Instant::now() < end, "no progress");
        let event = match recv_within(&sock, &mut buf, Duration::from_millis(500)) {
            Ok((n, from)) => {
                let packet = Packet::decode(&buf[..n]).expect("a TFTP packet");
                block_zero_seen |= matches!(packet, Packet::Data { block: 0, .. });
                ClientEvent::Packet { from, packet }
            }
            Err(_) => ClientEvent::Timeout,
        };
        pending = session.handle(event);
    };
    assert_eq!(outcome, Outcome::Completed);
    assert!(block_zero_seen, "the block after 65535 is 0 on the wire");
    assert!(data == file, "{} of {} octets", data.len(), file.len());
}
