//! The two diagnostic switches, end to end through the built binary: `--log-packets` and
//! `--pxe-vendor-option`, in full DHCP mode on loopback.
//!
//! A client socket stands in for the DHCP client port; the requests carry `ciaddr` 127.0.0.1 (the
//! loopback concession of `full_dhcp.rs`) so that the replies are unicast to it. Each test reads
//! the replies from the socket (what really went on the wire) and the `kind=packet` lines of the
//! log file (what the log says went on the wire), and decodes both.

use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::net::{Ipv4Addr, TcpListener, UdpSocket};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use pxekit_dhcp::pxe::{Arch, PxeVendorOptions, discovery, encode_arch_list};
use pxekit_dhcp::v4::{Message, MessageType, Op, code};
use pxeserve::udp::recv_within;

const BIN: &str = env!("CARGO_BIN_EXE_pxeserve");
const WAIT: Duration = Duration::from_secs(20);

static COUNTER: AtomicUsize = AtomicUsize::new(0);

/// A `PXE_DISCOVERY_CONTROL` sub-option 6, value 8 ("use the boot file"), then `PXE_END`.
const USE_BOOTFILE_43: [u8; 4] = [6, 1, 8, 255];

struct Dir(PathBuf);

impl Dir {
    fn new() -> Self {
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let d = std::env::temp_dir().join(format!("pxeserve-diag-{}-{n}", std::process::id()));
        fs::create_dir_all(d.join("root")).unwrap();
        fs::write(d.join("root").join("boot.bin"), b"x").unwrap();
        Self(d)
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// What a run of the binary left behind.
struct Run {
    /// The replies as they arrived on the client socket, in order.
    wire: Vec<Message>,
    /// The log file.
    log: Vec<String>,
}

fn unhex(text: &str) -> Vec<u8> {
    text.trim()
        .as_bytes()
        .chunks_exact(2)
        .map(|c| u8::from_str_radix(std::str::from_utf8(c).unwrap(), 16).unwrap())
        .collect()
}

impl Run {
    /// `(summary line, decoded datagram)` of the `kind=packet` lines in one direction.
    fn packets(&self, dir: &str) -> Vec<(String, Message)> {
        let tag = format!(" dir={dir} ");
        self.log
            .iter()
            .filter(|l| l.contains("kind=packet") && l.contains(&tag))
            .map(|l| {
                let (head, hex) = l.split_once(" hex=").expect("hex field");
                (head.to_owned(), Message::decode(&unhex(hex)).unwrap())
            })
            .collect()
    }
}

fn request(kind: MessageType, xid: u32) -> Message {
    let mut m = Message::new(Op::Request);
    m.xid = xid;
    m.htype = 1;
    m.hlen = 6;
    m.chaddr[..6].copy_from_slice(&[0x02, 0x50, 0x58, 0x00, 0x00, 0x07]);
    m.flags = 0x8000;
    m.ciaddr = Ipv4Addr::LOCALHOST;
    m.options.set(code::MESSAGE_TYPE, [kind.to_u8()]);
    m.options
        .set(code::VENDOR_CLASS, b"PXEClient:Arch:00000:UNDI:002001");
    m.options
        .set(code::CLIENT_ARCH, encode_arch_list(&[Arch(0)]));
    m
}

/// Start the binary in full DHCP mode with `flags`, take one lease (DISCOVER, REQUEST), stop it.
fn run_with(flags: &[&str]) -> Run {
    let dir = Dir::new();
    let client = UdpSocket::bind("127.0.0.1:0").unwrap();
    let udp: Vec<UdpSocket> = (0..3)
        .map(|_| UdpSocket::bind("127.0.0.1:0").unwrap())
        .collect();
    let tcp = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = |i: usize| udp[i].local_addr().unwrap().port().to_string();
    let log_path = dir.0.join("pxe.log");
    let mut args: Vec<String> = [
        "--bind",
        "127.0.0.1",
        "--root",
        &dir.0.join("root").display().to_string(),
        "--arch",
        "0=boot.bin",
        "--mode",
        "dhcp",
        "--switch",
        "pxelab",
        "--i-am-the-only-dhcp-server",
        "no-other-dhcp-server-on-this-switch",
        "--quiet",
        "--log-file",
        &log_path.display().to_string(),
        "--dhcp-port",
        &port(0),
        "--tftp-port",
        &port(1),
        "--proxy-port",
        &port(2),
        "--http-port",
        &tcp.local_addr().unwrap().port().to_string(),
        "--dhcp-client-port",
        &client.local_addr().unwrap().port().to_string(),
    ]
    .map(str::to_owned)
    .to_vec();
    args.extend(flags.iter().map(|s| (*s).to_owned()));
    let dhcp_port: u16 = port(0).parse().unwrap();
    // Free the ports the server is about to bind.
    drop(udp);
    drop(tcp);

    let mut child: Child = Command::new(BIN)
        .args(&args)
        .env_remove("PXESERVE_STOP_FILE")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn pxeserve");
    let out = child.stdout.take().unwrap();
    let (tx, lines) = mpsc::channel();
    std::thread::spawn(move || {
        for line in BufReader::new(out).lines() {
            let Ok(line) = line else { break };
            if tx.send(line).is_err() {
                break;
            }
        }
    });
    let first = lines.recv_timeout(WAIT).expect("a line on standard output");
    assert!(first.contains("\"event\":\"ready\""), "{first}");

    let exchange = |m: &Message| {
        client
            .send_to(&m.encode(1500).unwrap(), ("127.0.0.1", dhcp_port))
            .unwrap();
        let mut buf = vec![0u8; 2000];
        let (n, _) = recv_within(&client, &mut buf, WAIT).expect("a reply");
        Message::decode(&buf[..n]).unwrap()
    };
    let offer = exchange(&request(MessageType::Discover, 0x1001));
    let mut select = request(MessageType::Request, 0x1002);
    select.options.set_ipv4(
        code::SERVER_ID,
        offer.options.get_ipv4(code::SERVER_ID).unwrap(),
    );
    select.options.set_ipv4(code::REQUESTED_IP, offer.yiaddr);
    let ack = exchange(&select);

    child.stdin.as_mut().unwrap().write_all(b"quit\n").unwrap();
    let deadline = Instant::now() + WAIT;
    while child.try_wait().unwrap().is_none() {
        assert!(Instant::now() < deadline, "pxeserve did not exit");
        std::thread::sleep(Duration::from_millis(20));
    }
    let log = fs::read_to_string(&log_path)
        .unwrap_or_default()
        .lines()
        .map(str::to_owned)
        .collect();
    Run {
        wire: vec![offer, ack],
        log,
    }
}

fn option_43(m: &Message) -> Option<&[u8]> {
    m.options.get(code::VENDOR_SPECIFIC)
}

#[test]
fn by_default_the_log_has_no_payload_and_the_replies_have_no_option_43() {
    let run = run_with(&[]);
    assert!(
        run.log.iter().any(|l| l.contains("decision=offered")),
        "the decision lines are there: {:?}",
        run.log
    );
    assert!(
        !run.log.iter().any(|l| l.contains("kind=packet")),
        "no payload without --log-packets: {:?}",
        run.log
    );
    for m in &run.wire {
        assert!(option_43(m).is_none());
    }
}

#[test]
fn log_packets_writes_the_request_and_the_reply_as_hex_with_a_summary() {
    let run = run_with(&["--log-packets"]);
    let ins = run.packets("in");
    let outs = run.packets("out");
    assert_eq!(ins.len(), 2, "{:?}", run.log);
    assert_eq!(outs.len(), 2, "{:?}", run.log);

    // The request: what the client sent, with the flags decoded.
    let (line, m) = &ins[0];
    assert_eq!(m.message_type(), Some(MessageType::Discover));
    assert_eq!(m.xid, 0x1001);
    assert_eq!(m.flags, 0x8000);
    assert!(line.contains("proto=dhcp "), "{line}");
    for want in [
        "request op=1 type=DISCOVER flags=0x8000 broadcast=1 giaddr=0.0.0.0 ciaddr=127.0.0.1",
        "opts=",
    ] {
        assert!(line.contains(want), "{want} in {line}");
    }
    assert_eq!(ins[1].1.message_type(), Some(MessageType::Request));

    // The reply: byte for byte what arrived on the wire, with the destination and options.
    for (i, kind) in [(0, MessageType::Offer), (1, MessageType::Ack)] {
        let (line, m) = &outs[i];
        assert_eq!(m, &run.wire[i]);
        assert_eq!(m.message_type(), Some(kind));
        let want = format!(
            "reply op=2 type={} dst=127.0.0.1:",
            format!("{kind:?}").to_uppercase()
        );
        assert!(line.contains(&want), "{want} in {line}");
        assert!(line.contains(" opts=53,"), "{line}");
        assert!(line.contains(" yiaddr=127.0.0."), "{line}");
        assert!(!line.contains('\n') && !line.contains('\r'));
    }
    // --log-packets alone changes nothing on the wire.
    for m in &run.wire {
        assert!(option_43(m).is_none());
    }
}

#[test]
fn pxe_vendor_option_adds_sub_option_6_use_bootfile_to_offer_and_ack() {
    let run = run_with(&["--pxe-vendor-option", "--log-packets"]);
    assert_eq!(run.wire.len(), 2);
    for m in &run.wire {
        assert_eq!(option_43(m), Some(&USE_BOOTFILE_43[..]));
    }
    // And the log shows the same thing: decode the logged replies.
    let outs = run.packets("out");
    assert_eq!(outs.len(), 2, "{:?}", run.log);
    for (_, m) in &outs {
        let v =
            PxeVendorOptions::decode(option_43(m).expect("option 43 in the logged reply")).unwrap();
        assert_eq!(v.discovery_control, Some(discovery::USE_BOOTFILE));
    }
    // The request carried none.
    for (_, m) in run.packets("in") {
        assert!(option_43(&m).is_none());
    }
}

#[test]
fn without_pxe_vendor_option_the_logged_replies_have_no_option_43() {
    let run = run_with(&["--log-packets"]);
    let outs = run.packets("out");
    assert_eq!(outs.len(), 2);
    for (_, m) in &outs {
        assert!(option_43(m).is_none());
    }
}
