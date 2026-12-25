//! Loopback tests for `pxeserve::server`: a real server on 127.0.0.1 with OS-chosen ports,
//! driven by the TFTP client session of `tftpkit`, `pxekit-dhcp` encoders and plain std
//! sockets. Nothing here depends on a fixed port or on sleeping for a fixed time: waits poll a
//! condition against a generous deadline.

use std::collections::BTreeMap;
use std::fs;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream, UdpSocket};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use pxekit_dhcp::pxe::{Arch, encode_arch_list};
use pxekit_dhcp::v4::{Message, MessageType, Op, code};
use pxeserve::config::{BootFile, Config, Mode, Ports};
use pxeserve::limits::{Limits, ManualClock, SystemClock};
use pxeserve::logging::{HexCapture, PacketLog};
use pxeserve::server::{RunningServer, Server, ServerOptions};
use pxeserve::udp::recv_within;
use tftpkit::{
    ClientAction, ClientConfig, ClientEvent, ClientSession, ErrorCode, Mode as TftpMode, Outcome,
    Packet, Request,
};

const LOCAL: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);
const WAIT: Duration = Duration::from_secs(20);

static COUNTER: AtomicUsize = AtomicUsize::new(0);

fn payload(len: usize, seed: u8) -> Vec<u8> {
    (0..len)
        .map(|i| {
            u8::try_from(i % 251)
                .unwrap()
                .wrapping_mul(7)
                .wrapping_add(seed)
        })
        .collect()
}

/// A scratch tree: `root/` is served, `secret.txt` beside it must never be.
struct Tree {
    base: PathBuf,
    big: Vec<u8>,
    exact: Vec<u8>,
}

impl Tree {
    fn new() -> Self {
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let base = std::env::temp_dir().join(format!("pxeserve-loop-{}-{n}", std::process::id()));
        let root = base.join("root");
        fs::create_dir_all(root.join("boot")).unwrap();
        let big = payload(5000 + 123, 3);
        let exact = payload(1024, 9);
        fs::write(root.join("boot").join("payload.bin"), &big).unwrap();
        fs::write(root.join("boot").join("exact.bin"), &exact).unwrap();
        fs::write(root.join("pxelinux.0"), b"BIOS-NBP").unwrap();
        fs::write(root.join("boot").join("bootx64.efi"), b"UEFI-NBP").unwrap();
        fs::write(base.join("secret.txt"), b"TOP-SECRET-CONTENT").unwrap();
        Self { base, big, exact }
    }

    fn root(&self) -> PathBuf {
        fs::canonicalize(self.base.join("root")).unwrap()
    }

    fn config(&self) -> Config {
        let root = self.root();
        let mut boot_files = BTreeMap::new();
        boot_files.insert(
            0,
            BootFile {
                name: "pxelinux.0".to_owned(),
                path: root.join("pxelinux.0"),
            },
        );
        boot_files.insert(
            7,
            BootFile {
                name: "boot\\bootx64.efi".to_owned(),
                path: root.join("boot").join("bootx64.efi"),
            },
        );
        let mut http_boot_urls = BTreeMap::new();
        http_boot_urls.insert(16, "http://127.0.0.1/boot/bootx64.efi".to_owned());
        Config {
            binds: vec![LOCAL],
            relays: Vec::new(),
            allow_wildcard: false,
            broadcast_listen: false,
            mode: Mode::ProxyDhcp,
            switch: None,
            interface: None,
            root,
            log_file: None,
            ports: Ports {
                dhcp: 0,
                dhcp_client: 68,
                tftp: 0,
                proxy: 0,
                http: 0,
                dhcp6: 0,
            },
            boot_files,
            boot_servers: BTreeMap::new(),
            bootp_file: None,
            bootp_addresses: false,
            log_packets: false,
            pxe_vendor_option: false,
            http_boot_urls,
            ipxe_script: None,
            ipxe_script_url: None,
            limits: Vec::new(),
        }
    }
}

impl Drop for Tree {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.base);
    }
}

fn roomy_limits() -> Limits {
    Limits::default()
        .with_rate_burst(10_000)
        .with_rate_per_sec(10_000)
        .with_unaddressed_burst(10_000)
        .with_unaddressed_per_sec(10_000)
}

fn memory_log() -> Arc<PacketLog> {
    Arc::new(PacketLog::new(Arc::new(SystemClock), HexCapture::Off).with_memory())
}

fn start(tree: &Tree, limits: Limits) -> (RunningServer, Arc<PacketLog>) {
    start_with(&tree.config(), limits)
}

fn start_with(config: &Config, limits: Limits) -> (RunningServer, Arc<PacketLog>) {
    let log = memory_log();
    let sink = Arc::clone(&log);
    let server = with_buffers(move || Server::start(config, Arc::clone(&sink), limits.clone()))
        .expect("server starts");
    (server, log)
}

/// Run `f` again while the system refuses it for want of socket buffers (Winsock error 10055),
/// for at most `WAIT`. A machine that opens and closes sockets by the thousand says that now and
/// then, even to a bind of port 0; it says nothing about the server. `Server::start` keeps only the
/// text of the error, so the text is what is looked at.
fn with_buffers<T>(mut f: impl FnMut() -> std::io::Result<T>) -> std::io::Result<T> {
    let end = Instant::now() + WAIT;
    loop {
        match f() {
            Err(e) if e.to_string().contains("(os error 10055)") && Instant::now() < end => {
                std::thread::sleep(Duration::from_millis(5));
            }
            other => return other,
        }
    }
}

fn client_socket() -> UdpSocket {
    with_buffers(|| UdpSocket::bind("127.0.0.1:0")).unwrap()
}

#[test]
fn what_is_refused_for_want_of_buffers_is_tried_again() {
    let mut calls = 0;
    let got = with_buffers(|| {
        calls += 1;
        if calls < 3 {
            Err(std::io::Error::from_raw_os_error(10055))
        } else {
            Ok(calls)
        }
    });
    assert_eq!(got.unwrap(), 3);
    // Any other error is the caller's at once.
    let mut calls = 0;
    let got: std::io::Result<()> = with_buffers(|| {
        calls += 1;
        Err(std::io::Error::from_raw_os_error(10048))
    });
    assert!(got.is_err());
    assert_eq!(calls, 1);
}

/// Poll until `log` holds a line for which `pred` is true.
fn wait_for_line(log: &PacketLog, what: &str, pred: impl Fn(&str) -> bool) -> String {
    let end = Instant::now() + WAIT;
    loop {
        if let Some(l) = log.lines().into_iter().find(|l| pred(l)) {
            return l;
        }
        assert!(
            Instant::now() < end,
            "no log line for {what}; log was:\n{}",
            log.lines().join("\n")
        );
        std::thread::sleep(Duration::from_millis(5));
    }
}

fn count_lines(log: &PacketLog, pred: impl Fn(&str) -> bool) -> usize {
    log.lines().iter().filter(|l| pred(l)).count()
}

// ------------------------------------------------------------------ TFTP client

struct Fetch {
    outcome: Outcome,
    data: Vec<u8>,
    server_port: u16,
    blksize: u16,
    announced: Option<u64>,
}

fn is_timeout(e: &std::io::Error) -> bool {
    matches!(
        e.kind(),
        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
    )
}

fn tftp_fetch(server: SocketAddr, cfg: ClientConfig) -> Fetch {
    let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
    let (mut session, mut pending) = ClientSession::start(cfg, server);
    let mut data = Vec::new();
    let mut deadline: Option<Instant> = None;
    let mut server_port = 0;
    let overall = Instant::now() + WAIT;
    let mut buf = vec![0u8; 70_000];
    loop {
        let mut finished = None;
        for action in pending.drain(..) {
            match action {
                ClientAction::Send { to, packet } => {
                    sock.send_to(&packet.encode().unwrap(), to).unwrap();
                }
                ClientAction::SetTimer(d) => deadline = Some(Instant::now() + d),
                ClientAction::Deliver { offset, data: d } => {
                    assert_eq!(usize::try_from(offset).unwrap(), data.len(), "gap");
                    data.extend_from_slice(&d);
                }
                ClientAction::Finish(o) => finished = Some(o),
            }
        }
        if let Some(outcome) = finished {
            return Fetch {
                outcome,
                data,
                server_port,
                blksize: session.blksize(),
                announced: session.announced_size(),
            };
        }
        assert!(Instant::now() < overall, "TFTP client made no progress");
        let event = match recv_within(&sock, &mut buf, Duration::from_millis(100)) {
            Ok((n, from)) => {
                if server_port == 0 {
                    server_port = from.port();
                }
                match Packet::decode(&buf[..n]) {
                    Ok(packet) => ClientEvent::Packet { from, packet },
                    Err(error) => ClientEvent::Malformed {
                        from,
                        error,
                        was_error: tftpkit::packet::is_error_datagram(&buf[..n]),
                    },
                }
            }
            Err(e) if is_timeout(&e) => {
                if deadline.is_some_and(|d| Instant::now() >= d) {
                    deadline = None;
                    ClientEvent::Timeout
                } else {
                    continue;
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => continue,
            Err(e) => panic!("tftp client socket: {e}"),
        };
        pending = session.handle(event);
    }
}

fn rrq(name: &str) -> Packet {
    Packet::Rrq(Request {
        filename: name.to_owned(),
        mode: TftpMode::Octet,
        options: tftpkit::Options::new(),
    })
}

// ------------------------------------------------------------------ HTTP client

struct Response {
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl Response {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

fn connect(addr: SocketAddr) -> TcpStream {
    let s = TcpStream::connect_timeout(&addr, WAIT).unwrap();
    s.set_read_timeout(Some(WAIT)).unwrap();
    s
}

/// Read one response; `head_only` for the answer to HEAD (no body whatever the length says).
fn read_response(stream: &mut TcpStream, head_only: bool) -> Response {
    let mut raw = Vec::new();
    let mut byte = [0u8; 1];
    while !raw.ends_with(b"\r\n\r\n") {
        let n = stream.read(&mut byte).expect("read response head");
        assert_eq!(n, 1, "connection closed inside a head: {raw:?}");
        raw.push(byte[0]);
    }
    let text = String::from_utf8(raw).unwrap();
    let mut lines = text.split("\r\n");
    let status = lines
        .next()
        .unwrap()
        .split(' ')
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    let headers: Vec<(String, String)> = lines
        .filter(|l| !l.is_empty())
        .map(|l| {
            let (k, v) = l.split_once(':').unwrap();
            (k.to_owned(), v.trim().to_owned())
        })
        .collect();
    let mut resp = Response {
        status,
        headers,
        body: Vec::new(),
    };
    if !head_only {
        let len: usize = resp
            .header("content-length")
            .map_or(0, |v| v.parse().unwrap());
        resp.body = vec![0u8; len];
        stream.read_exact(&mut resp.body).expect("read body");
    }
    resp
}

fn get(addr: SocketAddr, path: &str, extra: &str) -> Response {
    let mut s = connect(addr);
    write!(
        s,
        "GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n{extra}\r\n"
    )
    .unwrap();
    read_response(&mut s, false)
}

/// [`get`] for a loop that waits for a slot to free: `None` when the connection is closed with no
/// answer, which the server does to a refused client while it is already waiting on as many
/// refusals to that address as it will. A connection left open and unanswered still panics.
fn get_if_answered(addr: SocketAddr, path: &str) -> Option<Response> {
    let closed = |e: &std::io::Error| {
        use std::io::ErrorKind::{BrokenPipe, ConnectionAborted, ConnectionReset};
        matches!(e.kind(), BrokenPipe | ConnectionAborted | ConnectionReset)
    };
    let mut s = connect(addr);
    let request = format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n");
    if let Err(e) = s.write_all(request.as_bytes()) {
        assert!(closed(&e), "request to {addr}: {e}");
    }
    match s.peek(&mut [0u8; 1]) {
        Ok(0) => None,
        Ok(_) => Some(read_response(&mut s, false)),
        Err(e) if closed(&e) => None,
        Err(e) => panic!("no answer from {addr}: {e}"),
    }
}

#[test]
fn a_connection_closed_without_an_answer_is_not_yet_served() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let closes = std::thread::spawn(move || drop(listener.accept().unwrap()));
    assert!(get_if_answered(addr, "/pxelinux.0").is_none());
    closes.join().unwrap();
}

// ------------------------------------------------------------------ DHCP client

fn dhcp_request(kind: MessageType, xid: u32, class: &str, arch: Option<u16>) -> Message {
    let mut m = Message::new(Op::Request);
    m.xid = xid;
    m.chaddr[..6].copy_from_slice(&[0x00, 0x15, 0x5d, 0x01, 0x02, 0x03]);
    m.ciaddr = Ipv4Addr::LOCALHOST;
    m.options.set(code::MESSAGE_TYPE, [kind.to_u8()]);
    m.options.set(code::VENDOR_CLASS, class.as_bytes());
    if let Some(a) = arch {
        m.options
            .set(code::CLIENT_ARCH, encode_arch_list(&[Arch(a)]));
    }
    m
}

fn recv_dhcp(sock: &UdpSocket) -> (Message, usize) {
    let mut buf = vec![0u8; 2000];
    let (n, _) = recv_within(sock, &mut buf, WAIT).expect("a DHCP reply");
    (Message::decode(&buf[..n]).expect("decodable reply"), n)
}

/// A client socket and a config whose client port is that socket's port, so a reply that the
/// core addresses to `ciaddr:68` lands on it.
fn dhcp_rig(tree: &Tree) -> (Config, UdpSocket) {
    let client = UdpSocket::bind("127.0.0.1:0").unwrap();
    let mut config = tree.config();
    config.ports.dhcp_client = client.local_addr().unwrap().port();
    (config, client)
}

fn text(m: &Message, c: u8) -> String {
    String::from_utf8(m.options.get(c).expect("option present").to_vec()).unwrap()
}

// ================================================================== tests

#[test]
fn tftp_download_is_byte_exact_without_options() {
    let tree = Tree::new();
    let (server, log) = start(&tree, roomy_limits());
    let listen = server.addrs().tftp[0];
    let got = tftp_fetch(listen, ClientConfig::new("boot/payload.bin"));
    assert_eq!(got.outcome, Outcome::Completed);
    assert_eq!(got.data, tree.big);
    assert_eq!(got.blksize, 512);
    // Each transfer runs from its own port, not from the listening port.
    assert_ne!(got.server_port, 0);
    assert_ne!(got.server_port, listen.port());
    let line = wait_for_line(&log, "served", |l| l.contains("decision=served"));
    assert!(
        line.contains("proto=tftp") && line.contains("boot/payload.bin"),
        "{line}"
    );
    let report = server.shutdown();
    assert_eq!(report.detached, 0);
}

#[test]
fn each_transfer_gets_a_fresh_port() {
    let tree = Tree::new();
    let (server, _log) = start(&tree, roomy_limits());
    let listen = server.addrs().tftp[0];
    let a = tftp_fetch(listen, ClientConfig::new("pxelinux.0"));
    let b = tftp_fetch(listen, ClientConfig::new("pxelinux.0"));
    assert_eq!(a.data, b"BIOS-NBP");
    assert_eq!(b.data, b"BIOS-NBP");
    assert_ne!(a.server_port, b.server_port);
}

#[test]
fn tftp_download_with_blksize_and_window_options() {
    let tree = Tree::new();
    let (server, _log) = start(&tree, roomy_limits());
    let mut cfg = ClientConfig::new("boot/payload.bin");
    cfg.blksize = Some(1024);
    cfg.windowsize = Some(4);
    cfg.request_tsize = true;
    let got = tftp_fetch(server.addrs().tftp[0], cfg);
    assert_eq!(got.outcome, Outcome::Completed);
    assert_eq!(got.data, tree.big);
    assert_eq!(got.blksize, 1024);
    assert_eq!(got.announced, Some(tree.big.len() as u64));
}

#[test]
fn tftp_exact_multiple_of_the_block_size_ends_with_an_empty_block() {
    let tree = Tree::new();
    let (server, _log) = start(&tree, roomy_limits());
    let got = tftp_fetch(server.addrs().tftp[0], ClientConfig::new("boot/exact.bin"));
    assert_eq!(got.outcome, Outcome::Completed);
    assert_eq!(got.data, tree.exact);
}

#[test]
fn tftp_path_escapes_are_refused_and_never_leak_the_file() {
    let tree = Tree::new();
    let (server, log) = start(&tree, roomy_limits());
    let listen = server.addrs().tftp[0];
    for name in [
        "../secret.txt",
        "boot/../../secret.txt",
        "..\\secret.txt",
        "/secret.txt",
        "C:\\Windows\\win.ini",
        "boot/payload.bin:stream",
        "boot//payload.bin",
    ] {
        let got = tftp_fetch(listen, ClientConfig::new(name));
        assert!(got.data.is_empty(), "{name}: bytes were delivered");
        assert!(
            matches!(
                got.outcome,
                Outcome::PeerError {
                    code: ErrorCode::AccessViolation,
                    ..
                }
            ),
            "{name}: {:?}",
            got.outcome
        );
    }
    let missing = tftp_fetch(listen, ClientConfig::new("boot/nope.bin"));
    assert!(matches!(
        missing.outcome,
        Outcome::PeerError {
            code: ErrorCode::FileNotFound,
            ..
        }
    ));
    wait_for_line(&log, "refused escape", |l| {
        l.contains("proto=tftp") && l.contains("decision=refused") && l.contains("secret.txt")
    });
    assert!(
        !log.lines().iter().any(|l| l.contains("TOP-SECRET")),
        "file content must never reach the log"
    );
}

#[test]
fn tftp_write_request_is_refused() {
    let tree = Tree::new();
    let (server, _log) = start(&tree, roomy_limits());
    let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
    let wrq = Packet::Wrq(Request {
        filename: "boot/new.bin".to_owned(),
        mode: TftpMode::Octet,
        options: tftpkit::Options::new(),
    });
    sock.send_to(&wrq.encode().unwrap(), server.addrs().tftp[0])
        .unwrap();
    let mut buf = [0u8; 600];
    let (n, _) = recv_within(&sock, &mut buf, WAIT).unwrap();
    match Packet::decode(&buf[..n]).unwrap() {
        Packet::Error { code, .. } => assert_eq!(code, ErrorCode::AccessViolation),
        other => panic!("expected an error, got {other:?}"),
    }
    assert!(!tree.root().join("boot").join("new.bin").exists());
}

#[test]
fn tftp_concurrent_transfer_cap_refuses_the_next_request() {
    let tree = Tree::new();
    let (server, log) = start(&tree, roomy_limits().with_max_tftp_transfers(1));
    let listen = server.addrs().tftp[0];
    // The first client asks and never acknowledges, so its transfer stays open.
    let first = UdpSocket::bind("127.0.0.1:0").unwrap();
    first
        .send_to(&rrq("boot/payload.bin").encode().unwrap(), listen)
        .unwrap();
    let mut buf = [0u8; 2048];
    let (n, _) = recv_within(&first, &mut buf, WAIT).unwrap();
    assert!(matches!(
        Packet::decode(&buf[..n]).unwrap(),
        Packet::Data { .. }
    ));
    // The second is told to go away.
    let second = UdpSocket::bind("127.0.0.1:0").unwrap();
    second
        .send_to(&rrq("pxelinux.0").encode().unwrap(), listen)
        .unwrap();
    let (n, _) = recv_within(&second, &mut buf, WAIT).unwrap();
    assert!(matches!(
        Packet::decode(&buf[..n]).unwrap(),
        Packet::Error { .. }
    ));
    wait_for_line(&log, "cap refusal", |l| {
        l.contains("decision=refused") && l.contains("too many concurrent transfers")
    });
    // A retransmitted request from the first client does not start a second transfer.
    first
        .send_to(&rrq("boot/payload.bin").encode().unwrap(), listen)
        .unwrap();
    wait_for_line(&log, "duplicate request", |l| {
        l.contains("decision=dropped") && l.contains("retransmitted request")
    });
}

#[test]
fn http_get_returns_the_same_bytes_with_content_length() {
    let tree = Tree::new();
    let (server, log) = start(&tree, roomy_limits());
    let http = server.addrs().http[0];
    let r = get(http, "/boot/payload.bin", "");
    assert_eq!(r.status, 200);
    assert_eq!(
        r.header("content-length"),
        Some(tree.big.len().to_string().as_str())
    );
    assert_eq!(r.body, tree.big);
    // The same bytes as TFTP gave.
    let t = tftp_fetch(
        server.addrs().tftp[0],
        ClientConfig::new("boot/payload.bin"),
    );
    assert_eq!(t.data, r.body);
    let line = wait_for_line(&log, "http served", |l| {
        l.contains("proto=http") && l.contains("decision=served")
    });
    assert!(
        line.contains("GET /boot/payload.bin") && line.contains("200"),
        "{line}"
    );
}

#[test]
fn http_head_missing_file_and_range() {
    let tree = Tree::new();
    let (server, log) = start(&tree, roomy_limits());
    let http = server.addrs().http[0];

    let mut s = connect(http);
    write!(
        s,
        "HEAD /boot/payload.bin HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n"
    )
    .unwrap();
    let head = read_response(&mut s, true);
    assert_eq!(head.status, 200);
    assert_eq!(
        head.header("content-length"),
        Some(tree.big.len().to_string().as_str())
    );

    assert_eq!(get(http, "/boot/missing.bin", "").status, 404);

    let r = get(http, "/boot/payload.bin", "Range: bytes=100-199\r\n");
    assert_eq!(r.status, 206);
    assert_eq!(r.body, tree.big[100..200]);
    assert_eq!(r.header("content-length"), Some("100"));
    assert_eq!(
        r.header("content-range"),
        Some(format!("bytes 100-199/{}", tree.big.len()).as_str())
    );

    let tail = get(http, "/boot/payload.bin", "Range: bytes=-10\r\n");
    assert_eq!(tail.status, 206);
    assert_eq!(tail.body, tree.big[tree.big.len() - 10..]);

    let bad = get(http, "/boot/payload.bin", "Range: bytes=999999-\r\n");
    assert_eq!(bad.status, 416);

    wait_for_line(&log, "404 logged as refused", |l| {
        l.contains("decision=refused") && l.contains("/boot/missing.bin HTTP/1.1 -> 404")
    });
    wait_for_line(&log, "HEAD logged", |l| {
        l.contains("HEAD /boot/payload.bin HTTP/1.1 -> 200")
    });
}

#[test]
fn http_path_escapes_never_reach_the_file() {
    let tree = Tree::new();
    let (server, _log) = start(&tree, roomy_limits());
    let http = server.addrs().http[0];
    for path in [
        "/../secret.txt",
        "/boot/../../secret.txt",
        "/%2e%2e/secret.txt",
        "/boot/..%2fsecret.txt",
        "/boot%5c..%5c..%5csecret.txt",
        "/secret.txt",
    ] {
        let r = get(http, path, "");
        assert!(
            r.status == 400 || r.status == 404,
            "{path}: status {}",
            r.status
        );
        assert!(
            !String::from_utf8_lossy(&r.body).contains("TOP-SECRET"),
            "{path} leaked"
        );
    }
}

/// `http.target.map`: a dot segment is refused with 400, never removed. Every target below would
/// name the served file `/boot/payload.bin` if RFC 3986 section 5.2.4 were applied to it, so a
/// server that normalised would answer 200 here (the test above accepts a 404 and cannot tell).
#[test]
fn http_dot_segments_are_refused_not_removed() {
    let tree = Tree::new();
    let (server, _log) = start(&tree, roomy_limits());
    let http = server.addrs().http[0];
    for path in [
        "/boot/../boot/payload.bin",
        "/boot/./payload.bin",
        "/./boot/payload.bin",
        "/boot/%2e%2e/boot/payload.bin",
        "/boot/%2E/payload.bin",
        "/boot/.%2e/boot/payload.bin",
    ] {
        let r = get(http, path, "");
        assert_eq!(r.status, 400, "{path}: a dot segment was not refused");
        assert_ne!(r.body, tree.big, "{path}: the file was served");
    }
    // The same file by the plain path, and by a path whose only escape is decoded once into a
    // name, a query that holds dot segments, is served.
    for path in [
        "/boot/payload.bin",
        "/boot/payload%2ebin",
        "/boot/payload.bin?x=/../y",
    ] {
        let r = get(http, path, "");
        assert_eq!(r.status, 200, "{path}");
        assert_eq!(r.body, tree.big, "{path}");
    }
    // A fragment is not part of a request target (RFC 9110 section 7.1), so a `#` that arrives
    // in one is not a legal path character: 400, and the file before it is not selected.
    let r = get(http, "/boot/payload.bin#f", "");
    assert_eq!(r.status, 400);
    assert_ne!(r.body, tree.big);
}

/// Past any number of pipelined requests, each one served still has its own log line, and a
/// `HEAD` among them does not swallow the responses after it.
#[test]
fn http_every_pipelined_request_is_logged() {
    let tree = Tree::new();
    let (server, log) = start(&tree, roomy_limits());
    let mut req = "GET /x HTTP/1.1\r\nHost: a\r\n\r\n".repeat(100);
    req.push_str("HEAD /boot/payload.bin HTTP/1.1\r\nHost: a\r\n\r\n");
    req.push_str("GET /pxelinux.0 HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n");
    let mut s = connect(server.addrs().http[0]);
    s.write_all(req.as_bytes()).unwrap();
    let mut out = Vec::new();
    s.read_to_end(&mut out).unwrap();
    assert!(out.ends_with(b"BIOS-NBP"), "the last request was served");

    wait_for_line(&log, "the last request", |l| {
        l.contains("GET /pxelinux.0") && l.contains("200")
    });
    let logged = |what: &str| count_lines(&log, |l| l.contains("proto=http") && l.contains(what));
    assert_eq!(logged("GET /x HTTP/1.1 -> 404"), 100);
    assert_eq!(logged("HEAD /boot/payload.bin HTTP/1.1 -> 200"), 1);
    assert_eq!(logged("(no request line)"), 0);
}

#[test]
fn http_keep_alive_serves_two_requests_on_one_connection() {
    let tree = Tree::new();
    let (server, _log) = start(&tree, roomy_limits());
    let mut s = connect(server.addrs().http[0]);
    for _ in 0..2 {
        write!(s, "GET /pxelinux.0 HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n").unwrap();
        let r = read_response(&mut s, false);
        assert_eq!(r.status, 200);
        assert_eq!(r.body, b"BIOS-NBP");
    }
}

#[test]
fn hostile_datagrams_are_dropped_and_the_server_survives() {
    let tree = Tree::new();
    let (server, log) = start(&tree, roomy_limits());
    let addrs = server.addrs().clone();
    let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
    let junk = [
        Vec::new(),
        vec![0xff],
        vec![0u8; 600],
        payload(65_000, 1),
        // An RRQ opcode followed by no terminator.
        vec![0, 1, b'a', b'b'],
        // A DHCP-shaped header that cannot be one.
        {
            let mut v = vec![1u8, 1, 200, 0];
            v.extend(vec![0u8; 300]);
            v
        },
    ];
    for target in [addrs.tftp[0], addrs.dhcp[0], addrs.proxy[0]] {
        for dg in &junk {
            sock.send_to(dg, target).unwrap();
        }
    }
    // Every listener logs drops for its own junk.
    for (proto, port) in [
        ("proto=tftp", addrs.tftp[0]),
        ("proto=dhcp", addrs.dhcp[0]),
        ("proto=proxydhcp", addrs.proxy[0]),
    ] {
        let _ = port;
        wait_for_line(&log, proto, |l| {
            l.contains(proto) && l.contains("decision=dropped")
        });
    }
    wait_for_line(&log, "oversize", |l| l.contains("oversize datagram"));
    // Garbage on the HTTP port: no CRLF, far over the head limit.
    let mut s = connect(addrs.http[0]);
    let _ = s.write_all(&vec![b'A'; 40_000]);
    let mut sink = Vec::new();
    let _ = s.read_to_end(&mut sink);
    drop(s);
    // The server still works on every port.
    let t = tftp_fetch(addrs.tftp[0], ClientConfig::new("pxelinux.0"));
    assert_eq!(t.data, b"BIOS-NBP");
    assert_eq!(get(addrs.http[0], "/pxelinux.0", "").body, b"BIOS-NBP");
    let report = server.shutdown();
    assert_eq!(report.detached, 0);
}

#[test]
fn per_peer_rate_limit_drops_excess_datagrams() {
    let tree = Tree::new();
    let limits = Limits::default().with_rate_burst(3).with_rate_per_sec(0);
    let (server, log) = start(&tree, limits);
    let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
    for _ in 0..12 {
        sock.send_to(&[0xff, 0xff], server.addrs().tftp[0]).unwrap();
    }
    wait_for_line(&log, "rate limited", |l| l.contains("rate limited"));
    let malformed = count_lines(&log, |l| {
        l.contains("malformed") || l.contains("not a request")
    });
    assert!(
        malformed <= 3,
        "burst of 3 admits at most 3, saw {malformed}"
    );
}

#[test]
fn http_connection_cap_refuses_past_the_limit() {
    let tree = Tree::new();
    let (server, log) = start(&tree, roomy_limits().with_max_http_connections(2));
    let http = server.addrs().http[0];
    let hold_a = connect(http);
    let hold_b = connect(http);
    // The third is turned away with a 503 while two idle connections hold the slots.
    let mut third = connect(http);
    let r = read_response(&mut third, false);
    assert_eq!(r.status, 503);
    wait_for_line(&log, "cap logged", |l| {
        l.contains("proto=http") && l.contains("decision=refused") && l.contains("connection cap")
    });
    // Free a slot: a new connection is served once the worker has noticed the close.
    drop(hold_a);
    let end = Instant::now() + WAIT;
    loop {
        if let Some(r) = get_if_answered(http, "/pxelinux.0") {
            if r.status == 200 {
                assert_eq!(r.body, b"BIOS-NBP");
                break;
            }
            assert_eq!(r.status, 503);
        }
        assert!(Instant::now() < end, "slot never freed");
        std::thread::sleep(Duration::from_millis(5));
    }
    drop(hold_b);
}

#[test]
fn shutdown_joins_promptly_with_open_connections_and_transfers() {
    let tree = Tree::new();
    let log_path = tree.base.join("server.log");
    let log = Arc::new(
        PacketLog::new(Arc::new(SystemClock), HexCapture::Off)
            .with_file(&log_path)
            .unwrap(),
    );
    // A file that only this server has, to tell it from another one on the same port later.
    let marker = tree.base.file_name().unwrap().to_str().unwrap().to_owned();
    fs::write(tree.root().join(&marker), b"mine").unwrap();
    let server =
        with_buffers(|| Server::start(&tree.config(), Arc::clone(&log), roomy_limits())).unwrap();
    let addrs = server.addrs().clone();
    // An idle HTTP connection and a TFTP transfer that waits for an ACK that never comes.
    let idle = connect(addrs.http[0]);
    let (tftp, _from, first) = tftp_start(addrs.tftp[0], "boot/payload.bin");
    assert!(matches!(first, Packet::Data { .. }), "{first:?}");
    // A connection mid-conversation: the head is half sent.
    let mut half = connect(addrs.http[0]);
    half.write_all(b"GET /pxelinux.0 HTT").unwrap();

    let started = Instant::now();
    let report = server.shutdown();
    assert!(
        started.elapsed() < Duration::from_secs(3),
        "shutdown took {:?}",
        started.elapsed()
    );
    assert_eq!(report.detached, 0, "{report:?}");
    assert!(report.joined >= 5, "{report:?}");
    // The aborted transfer told its client.
    let mut got_error = false;
    let mut buf = [0u8; 2048];
    for _ in 0..16 {
        match recv_within(&tftp, &mut buf, WAIT) {
            Ok((n, _)) => {
                if matches!(Packet::decode(&buf[..n]), Ok(Packet::Error { .. })) {
                    got_error = true;
                    break;
                }
            }
            Err(_) => break,
        }
    }
    assert!(got_error, "the aborted transfer should send an ERROR");
    drop((idle, half));
    // Sockets are closed.
    assert_no_longer_listening(addrs.http[0], &marker);
    // The log reached the file during shutdown, not only at drop.
    let text = fs::read_to_string(&log_path).unwrap();
    assert!(
        text.contains("proto=tftp") && text.contains("server shutting down"),
        "{text}"
    );
}

/// The HTTP server that had the file `marker` no longer listens on `addr`. A refused connection
/// shows that, but an accepted one does not show the opposite: the port is free, and the system may
/// have given it to another server already (the tests run side by side). That one does not have the
/// file. A listener that was left open and unserved gives no answer at all.
fn assert_no_longer_listening(addr: SocketAddr, marker: &str) {
    let Ok(mut stream) = TcpStream::connect_timeout(&addr, Duration::from_secs(2)) else {
        return;
    };
    stream.set_read_timeout(Some(WAIT)).unwrap();
    let request = format!("GET /{marker} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n");
    let mut status = [0u8; 12];
    let answer = stream
        .write_all(request.as_bytes())
        .and_then(|()| stream.read_exact(&mut status));
    match answer {
        Ok(()) => assert_ne!(&status, b"HTTP/1.1 200", "still serving on {addr}"),
        Err(e) => assert!(!is_timeout(&e), "{addr} is still open and unserved"),
    }
}

#[test]
fn a_port_that_another_server_took_is_not_taken_for_an_open_one() {
    let tree = Tree::new();
    let (server, _log) = start(&tree, roomy_limits());
    assert_no_longer_listening(server.addrs().http[0], "a-file-it-does-not-have");
}

#[test]
fn dhcp_discover_to_the_proxy_responder_gets_boot_info() {
    let tree = Tree::new();
    let (config, client) = dhcp_rig(&tree);
    let (server, log) = start_with(&config, roomy_limits());
    let dhcp = server.addrs().dhcp[0];

    // A request that is not a boot client is left unanswered; the next one is answered, so the
    // first reply to arrive tells which of them was.
    let plain = {
        let mut m = Message::new(Op::Request);
        m.xid = 0x1111;
        m.ciaddr = Ipv4Addr::LOCALHOST;
        m.options
            .set(code::MESSAGE_TYPE, [MessageType::Discover.to_u8()]);
        m
    };
    client.send_to(&plain.encode(576).unwrap(), dhcp).unwrap();

    let bios = dhcp_request(
        MessageType::Discover,
        0x2222,
        "PXEClient:Arch:00000:UNDI:002001",
        Some(0),
    );
    let wire = bios.encode(576).unwrap();
    client.send_to(&wire, dhcp).unwrap();
    let (offer, len) = recv_dhcp(&client);
    assert_eq!(offer.xid, 0x2222, "the non-PXE request was answered");
    assert_eq!(offer.message_type(), Some(MessageType::Offer));
    assert_eq!(offer.op, Op::Reply);
    assert_eq!(text(&offer, code::BOOTFILE_NAME), "pxelinux.0");
    assert_eq!(offer.siaddr, Ipv4Addr::LOCALHOST);
    assert_eq!(text(&offer, code::VENDOR_CLASS), "PXEClient");
    assert!(
        offer.yiaddr.is_unspecified(),
        "ProxyDHCP never assigns an address"
    );
    assert!(
        len <= 4 * wire.len(),
        "reply {len} vs request {}",
        wire.len()
    );

    // UEFI x64: the config's backslash name goes out with a forward slash.
    let uefi = dhcp_request(
        MessageType::Discover,
        0x3333,
        "PXEClient:Arch:00007:UNDI:003000",
        Some(7),
    );
    client.send_to(&uefi.encode(576).unwrap(), dhcp).unwrap();
    let (offer, _) = recv_dhcp(&client);
    assert_eq!(offer.xid, 0x3333);
    assert_eq!(text(&offer, code::BOOTFILE_NAME), "boot/bootx64.efi");

    // UEFI HTTP boot: the URL table.
    let http = dhcp_request(
        MessageType::Discover,
        0x4444,
        "HTTPClient:Arch:00016:UNDI:003000",
        Some(16),
    );
    client.send_to(&http.encode(576).unwrap(), dhcp).unwrap();
    let (offer, _) = recv_dhcp(&client);
    assert_eq!(offer.xid, 0x4444);
    assert_eq!(
        text(&offer, code::BOOTFILE_NAME),
        "http://127.0.0.1/boot/bootx64.efi"
    );
    assert_eq!(text(&offer, code::VENDOR_CLASS), "HTTPClient");

    let line = wait_for_line(&log, "offer logged", |l| {
        l.contains("proto=dhcp") && l.contains("decision=offered") && l.contains("xid=0x00002222")
    });
    assert!(
        line.contains("mac=\"00:15:5d:01:02:03\"") && line.contains("arch=\"0\""),
        "{line}"
    );
    wait_for_line(&log, "plain request dropped", |l| {
        l.contains("xid=0x00001111") && l.contains("decision=dropped")
    });
}

#[test]
fn proxy_boot_server_port_answers_a_request_with_an_ack() {
    let tree = Tree::new();
    let (config, client) = dhcp_rig(&tree);
    let (server, log) = start_with(&config, roomy_limits());
    let mut req = dhcp_request(
        MessageType::Request,
        0x5555,
        "PXEClient:Arch:00007:UNDI:003000",
        Some(7),
    );
    req.ciaddr = Ipv4Addr::UNSPECIFIED;
    let wire = req.encode(576).unwrap();
    client.send_to(&wire, server.addrs().proxy[0]).unwrap();
    let (ack, len) = recv_dhcp(&client);
    assert_eq!(ack.message_type(), Some(MessageType::Ack));
    assert_eq!(ack.xid, 0x5555);
    assert_eq!(text(&ack, code::BOOTFILE_NAME), "boot/bootx64.efi");
    assert!(len <= 4 * wire.len());
    wait_for_line(&log, "proxy ack", |l| {
        l.contains("proto=proxydhcp") && l.contains("decision=offered") && l.contains("ACK")
    });
}

#[test]
fn full_dhcp_mode_binds_no_proxy_port() {
    let tree = Tree::new();
    let mut config = tree.config();
    config.mode = Mode::Dhcp {
        switch: "labswitch".to_owned(),
    };
    config.switch = Some("labswitch".to_owned());
    let (server, _log) = start_with(&config, roomy_limits());
    assert_eq!(server.addrs().dhcp.len(), 1);
    assert_eq!(server.addrs().proxy, Vec::<SocketAddr>::new());
}

#[test]
fn only_the_named_addresses_are_bound_and_a_wildcard_gets_no_dhcp() {
    let tree = Tree::new();
    let (server, _log) = start(&tree, roomy_limits());
    let a = server.addrs();
    for addr in a.dhcp.iter().chain(&a.proxy).chain(&a.tftp).chain(&a.http) {
        assert_eq!(addr.ip(), LOCAL);
        assert_ne!(addr.port(), 0, "the actual port is reported");
    }
    drop(server);

    let mut config = tree.config();
    config.binds = vec![IpAddr::V4(Ipv4Addr::UNSPECIFIED)];
    config.allow_wildcard = true;
    let (wild, _log) = start_with(&config, roomy_limits());
    assert_eq!(wild.addrs().dhcp, Vec::<SocketAddr>::new());
    assert!(wild.notes().iter().any(|n| n.contains("no DHCP responder")));
    // And it still serves, and still shuts down (the accept loop is woken through loopback).
    let port = wild.addrs().tftp[0].port();
    let got = tftp_fetch(
        SocketAddr::new(LOCAL, port),
        ClientConfig::new("pxelinux.0"),
    );
    assert_eq!(got.data, b"BIOS-NBP");
    assert_eq!(wild.shutdown().detached, 0);
}

#[test]
fn a_port_that_is_taken_fails_with_a_message_naming_it() {
    let tree = Tree::new();
    let (first, _log) = start(&tree, roomy_limits());
    let taken = first.addrs().tftp[0].port();
    let mut config = tree.config();
    config.ports.tftp = taken;
    let err = Server::start(&config, memory_log(), roomy_limits())
        .err()
        .expect("binding a taken port must fail");
    let text = err.to_string();
    assert!(
        text.contains("TFTP") && text.contains(&taken.to_string()),
        "{text}"
    );
    // The failed start left nothing of its own running or bound: the first server is unharmed.
    let got = tftp_fetch(first.addrs().tftp[0], ClientConfig::new("pxelinux.0"));
    assert_eq!(got.data, b"BIOS-NBP");
}

// ================================================================== time limits (`srv.limits`)
//
// The limits are real durations on the real clock, set to tens of milliseconds so the tests
// take well under a second each; every wait polls against `WAIT`, so a slow machine only makes
// a test slower, never wrong.

/// Read from `stream` until it ends (EOF or a reset); `true` if that happened within `within`.
fn closes_within(stream: &mut TcpStream, within: Duration) -> bool {
    stream
        .set_read_timeout(Some(Duration::from_millis(20)))
        .unwrap();
    let end = Instant::now() + within;
    let mut buf = [0u8; 512];
    while Instant::now() < end {
        match stream.read(&mut buf) {
            Ok(0) => return true,
            Ok(_) => {}
            Err(e) if is_timeout(&e) => {}
            Err(_) => return true,
        }
    }
    false
}

#[test]
fn http_connection_idle_past_the_limit_is_closed_and_frees_its_slot() {
    let tree = Tree::new();
    let limits = roomy_limits()
        .with_max_http_connections(1)
        .with_idle_timeout(Duration::from_millis(150));
    let (server, log) = start(&tree, limits);
    let http = server.addrs().http[0];
    let mut idle = connect(http);
    let started = Instant::now();
    let mut said = Vec::new();
    idle.read_to_end(&mut said)
        .expect("an idle connection was never closed");
    // No request was begun, so there is nothing to answer: no 408.
    assert_eq!(String::from_utf8_lossy(&said), "");
    assert!(
        started.elapsed() >= Duration::from_millis(100),
        "closed after {:?}, before the idle limit",
        started.elapsed()
    );
    wait_for_line(&log, "idle close", |l| {
        l.contains("proto=http") && l.contains("idle timeout")
    });
    // The single slot is free again.
    let end = Instant::now() + WAIT;
    loop {
        if let Some(r) = get_if_answered(http, "/pxelinux.0") {
            if r.status == 200 {
                break;
            }
            assert_eq!(r.status, 503);
        }
        assert!(Instant::now() < end, "slot never freed");
        std::thread::sleep(Duration::from_millis(5));
    }
}

#[test]
fn http_slow_head_is_cut_although_every_byte_is_progress() {
    let tree = Tree::new();
    let limits = roomy_limits().with_idle_timeout(Duration::from_millis(300));
    let (server, log) = start(&tree, limits);
    let mut slow = connect(server.addrs().http[0]);
    // One byte every 30 ms never leaves the idle window, and the head never ends.
    let started = Instant::now();
    let mut head = b"GET /pxelinux.0 HTTP/1.1\r\nX-Slow: ".to_vec();
    head.resize(head.len() + 4000, b'a');
    // Each read doubles as the 30 ms pause between bytes.
    slow.set_read_timeout(Some(Duration::from_millis(30)))
        .unwrap();
    let mut reply = Vec::new();
    let mut buf = [0u8; 512];
    for b in head {
        // A write can fail once the server is done; the reply is still there to be read.
        let _ = slow.write_all(&[b]);
        match slow.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => reply.extend_from_slice(&buf[..n]),
            Err(e) if is_timeout(&e) => {}
            Err(e) => panic!("reset instead of the reply: {e}"),
        }
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "a trickled head held the connection for {:?}",
            started.elapsed()
        );
    }
    let text = String::from_utf8_lossy(&reply);
    assert!(
        text.starts_with("HTTP/1.1 408 Request Timeout\r\n"),
        "{text:?}"
    );
    assert!(started.elapsed() >= Duration::from_millis(300));
    wait_for_line(&log, "408 logged", |l| l.contains("-> 408"));
    wait_for_line(&log, "slow head", |l| {
        l.contains("proto=http") && l.contains("request head too slow")
    });
}

#[test]
fn http_head_left_unfinished_is_answered_408_and_closed_in_stages() {
    let tree = Tree::new();
    let limits = roomy_limits().with_idle_timeout(Duration::from_millis(300));
    let (server, _log) = start(&tree, limits);
    let http = server.addrs().http[0];
    // Silent after the bytes, inside the request line and after it. The helper goes on writing
    // once it has the reply, which a full close would answer with a reset.
    for partial in ["GET /pxe", "GET /pxelinux.0 HTTP/1.1\r\nHost: x\r\n"] {
        assert_answered_and_closed_without_reset(http, partial.as_bytes(), "408");
    }
    // A HEAD gets the status without content.
    let mut s = connect(http);
    s.write_all(b"HEAD /pxelinux.0 HTTP/1.1\r\n").unwrap();
    let mut reply = String::new();
    s.read_to_string(&mut reply).unwrap();
    assert!(reply.starts_with("HTTP/1.1 408 "), "{reply:?}");
    assert!(reply.contains("Connection: close\r\n"), "{reply:?}");
    assert!(reply.ends_with("\r\n\r\n"), "{reply:?}");
}

#[test]
fn http_408_is_for_a_begun_request_not_for_a_quiet_kept_alive_connection() {
    let tree = Tree::new();
    let limits = roomy_limits().with_idle_timeout(Duration::from_millis(300));
    let (server, log) = start(&tree, limits);
    let http = server.addrs().http[0];
    let request = "GET /pxelinux.0 HTTP/1.1\r\nHost: x\r\n\r\n";

    // Answered, then quiet: closed with nothing more said.
    let mut quiet = connect(http);
    quiet.write_all(request.as_bytes()).unwrap();
    assert_eq!(read_response(&mut quiet, false).status, 200);
    let mut said = Vec::new();
    quiet.read_to_end(&mut said).unwrap();
    assert_eq!(String::from_utf8_lossy(&said), "");
    wait_for_line(&log, "idle close", |l| l.contains("idle timeout"));
    assert_eq!(count_lines(&log, |l| l.contains("408")), 0);

    // Answered, with the start of a second request behind the first in the same write.
    let mut begun = connect(http);
    write!(begun, "{request}GET /pxe").unwrap();
    assert_eq!(read_response(&mut begun, false).status, 200);
    assert_eq!(read_response(&mut begun, false).status, 408);
}

#[test]
fn http_slot_is_freed_after_a_408_although_the_client_never_closes() {
    let tree = Tree::new();
    let limits = roomy_limits()
        .with_max_http_connections(1)
        .with_idle_timeout(Duration::from_millis(200));
    let (server, _log) = start(&tree, limits);
    let http = server.addrs().http[0];
    let mut held = connect(http);
    held.write_all(b"GET /pxe").unwrap();
    assert_eq!(read_response(&mut held, false).status, 408);
    // `held` stays open. The staged close lasts a second at most.
    let end = Instant::now() + Duration::from_secs(5);
    loop {
        if get_if_answered(http, "/pxelinux.0").is_some_and(|r| r.status == 200) {
            break;
        }
        assert!(Instant::now() < end, "slot never freed");
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn http_response_that_outlasts_the_total_time_is_cut_even_while_the_client_reads() {
    let tree = Tree::new();
    // Far more than loopback buffers in a quarter of a second, so the response cannot be handed
    // over before the limit; the client keeps reading, so idle never fires (10 s) and only the
    // total time can end it.
    let size = 24 << 20;
    fs::write(
        tree.root().join("boot").join("huge.bin"),
        vec![0x5a_u8; size],
    )
    .unwrap();
    let limits = roomy_limits()
        .with_idle_timeout(Duration::from_secs(10))
        .with_total_transfer_time(Duration::from_millis(250));
    let (server, log) = start(&tree, limits);
    let mut s = connect(server.addrs().http[0]);
    write!(
        s,
        "GET /boot/huge.bin HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"
    )
    .unwrap();
    let started = Instant::now();
    let mut chunk = [0u8; 16 * 1024];
    let mut got = 0usize;
    loop {
        assert!(
            started.elapsed() < Duration::from_secs(10),
            "the response was never cut ({got} bytes read)"
        );
        match s.read(&mut chunk) {
            Ok(0) | Err(_) => break,
            Ok(n) => got += n,
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(got > 0, "nothing was sent before the cut");
    assert!(got < size, "the whole file was delivered ({got} bytes)");
    wait_for_line(&log, "total time cut", |l| {
        l.contains("proto=http") && l.contains("total transfer time exceeded")
    });
}

#[test]
fn http_keep_alive_client_that_keeps_asking_is_not_cut_by_the_head_limit() {
    let tree = Tree::new();
    let limits = roomy_limits().with_idle_timeout(Duration::from_millis(300));
    let (server, log) = start(&tree, limits);
    let mut s = connect(server.addrs().http[0]);
    // Ten requests 80 ms apart span 800 ms, well past the 300 ms limit; each is complete at
    // once, so none is slow.
    for _ in 0..10 {
        write!(s, "GET /pxelinux.0 HTTP/1.1\r\nHost: x\r\n\r\n").unwrap();
        let r = read_response(&mut s, false);
        assert_eq!(r.status, 200);
        std::thread::sleep(Duration::from_millis(80));
    }
    assert_eq!(
        count_lines(&log, |l| l.contains("too slow")
            || l.contains("idle timeout")),
        0
    );
}

#[test]
fn http_head_over_the_size_limit_is_answered_431_and_closed() {
    let tree = Tree::new();
    let (server, log) = start(&tree, roomy_limits().with_max_http_head_bytes(256));
    let http = server.addrs().http[0];
    // Many short lines: no single line is long, so only the cap on the whole head can refuse.
    let lines = |n: usize| {
        (0..n).fold(String::new(), |acc, i| {
            format!("{acc}X-{i:02}: aaaaaaaaaaaa\r\n")
        })
    };
    // 5 lines (about 120 bytes with the request line) are served.
    let r = get(http, "/pxelinux.0", &lines(5));
    assert_eq!(r.status, 200);
    // 20 lines (about 400 bytes) are refused, and the connection ends.
    let mut s = connect(http);
    write!(
        s,
        "GET /pxelinux.0 HTTP/1.1\r\nHost: x\r\n{}\r\n",
        lines(20)
    )
    .unwrap();
    let r = read_response(&mut s, false);
    assert_eq!(r.status, 431);
    assert!(closes_within(&mut s, WAIT));
    wait_for_line(&log, "431 logged", |l| l.contains("-> 431"));
    // One long line is refused too.
    let r = get(
        http,
        "/pxelinux.0",
        &format!("X-Pad: {}\r\n", "a".repeat(1000)),
    );
    assert!(r.status == 431 || r.status == 414, "{}", r.status);
}

/// Send `request` in one write, with more behind what the server needs to answer it, and check
/// the close is staged (RFC 9112 section 9.6): the whole reply arrives and ends in a clean end of
/// stream, not a reset, and the server still takes what the client had yet to send.
fn assert_answered_and_closed_without_reset(addr: SocketAddr, request: &[u8], status: &str) {
    let mut s = connect(addr);
    s.write_all(request).unwrap();
    let mut reply = Vec::new();
    s.read_to_end(&mut reply)
        .unwrap_or_else(|e| panic!("{status}: reset instead of the end of the reply: {e}"));
    let text = String::from_utf8_lossy(&reply);
    assert!(
        text.starts_with(&format!("HTTP/1.1 {status} ")),
        "{status}: {text:?}"
    );
    // A server that had fully closed answers this with a reset, which the next call reports.
    s.write_all(b"X-Late: 1\r\n")
        .unwrap_or_else(|e| panic!("{status}: first late write: {e}"));
    std::thread::sleep(Duration::from_millis(50));
    s.write_all(b"\r\n")
        .unwrap_or_else(|e| panic!("{status}: the server stopped reading: {e}"));
    let error = s.take_error().unwrap();
    assert!(error.is_none(), "{status}: {error:?}");
}

#[test]
fn http_replies_that_close_reach_a_client_that_is_still_sending() {
    let tree = Tree::new();
    let (server, _log) = start(&tree, roomy_limits().with_max_http_head_bytes(256));
    let http = server.addrs().http[0];
    // More than the server reads in one call (16 KiB), so some is unread when it answers.
    let more = "a".repeat(32 * 1024);
    let lines = "X-A: aaaaaaaaaaaaaaaaaaaaaaaa\r\n".repeat(1100);
    let cases = [
        ("431", format!("GET / HTTP/1.1\r\nHost: x\r\n{lines}\r\n")),
        ("414", format!("GET /{more} HTTP/1.1\r\nHost: x\r\n\r\n")),
        ("400", format!("GET / HTTP/1.1\nHost: x\n\n{more}")),
        (
            "405",
            format!("PUT /a HTTP/1.1\r\nHost: x\r\nContent-Length: 32768\r\n\r\n{more}"),
        ),
        // Not an error, but closed by the same code.
        (
            "200",
            format!("GET /pxelinux.0 HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n{more}"),
        ),
    ];
    for (status, request) in cases {
        assert_answered_and_closed_without_reset(http, request.as_bytes(), status);
    }
}

/// The wait for the client to finish is bounded in time: one that never closes, silent or still
/// trickling, loses the connection and its slot.
#[test]
fn http_client_that_never_closes_after_a_refusal_loses_the_connection() {
    let tree = Tree::new();
    let (server, _log) = start(&tree, roomy_limits().with_max_http_connections(1));
    let http = server.addrs().http[0];
    let mut hold = connect(http);
    hold.write_all(b"BAD\r\n\r\n").unwrap();
    assert_eq!(read_response(&mut hold, false).status, 400);
    let started = Instant::now();
    // Trickle until the server has closed and a write fails.
    while hold.write_all(b"a").is_ok() {
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "a trickling client still holds the connection"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
    let end = Instant::now() + WAIT;
    while get_if_answered(http, "/pxelinux.0").is_none_or(|r| r.status != 200) {
        assert!(Instant::now() < end, "slot never freed");
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// Write `request` only now, to a connection the server has already answered and finished with,
/// and check that the reply is still there, ending in a clean end of stream and not a reset.
fn assert_reply_survives_a_late_request(s: &mut TcpStream, request: &str, status: &str) {
    s.write_all(request.as_bytes()).unwrap();
    // Time for a reset, if the server had fully closed, to arrive and discard the reply.
    std::thread::sleep(Duration::from_millis(50));
    let mut reply = Vec::new();
    s.read_to_end(&mut reply)
        .unwrap_or_else(|e| panic!("{status}: reset instead of the reply: {e}"));
    let text = String::from_utf8_lossy(&reply);
    assert!(
        text.starts_with(&format!("HTTP/1.1 {status} ")),
        "{status}: {text:?}"
    );
}

#[test]
fn http_busy_refusal_reaches_a_client_that_sends_its_request_late() {
    let tree = Tree::new();
    let (server, log) = start(&tree, roomy_limits().with_max_http_connections(1));
    let http = server.addrs().http[0];
    let _hold = connect(http);
    let mut late = connect(http);
    wait_for_line(&log, "cap logged", |l| l.contains("connection cap reached"));
    std::thread::sleep(Duration::from_millis(400));
    let request = "GET /pxelinux.0 HTTP/1.1\r\nHost: x\r\n\r\n";
    assert_reply_survives_a_late_request(&mut late, request, "503");
}

#[test]
fn http_reply_before_the_lifetime_cap_reaches_a_client_that_sends_again() {
    let tree = Tree::new();
    // Long enough that a loaded machine still answers the first request inside it.
    let limits = roomy_limits().with_http_connection_time(Duration::from_secs(1));
    let (server, log) = start(&tree, limits);
    let mut s = connect(server.addrs().http[0]);
    let request = "GET /pxelinux.0 HTTP/1.1\r\nHost: x\r\n\r\n";
    s.write_all(request.as_bytes()).unwrap();
    // The reply has arrived, and is left unread until the connection has outlived its cap.
    assert_eq!(s.peek(&mut [0u8; 1]).unwrap(), 1, "closed with no reply");
    wait_for_line(&log, "lifetime", |l| {
        l.contains("connection lifetime exceeded")
    });
    std::thread::sleep(Duration::from_millis(20));
    assert_reply_survives_a_late_request(&mut s, request, "200");
}

/// Refused clients that never close are waited for only so many at a time from one address, and
/// only for so long: the rest are closed at once, and the accept loop goes on.
#[test]
fn http_refused_clients_that_never_close_are_bounded() {
    let tree = Tree::new();
    let (server, _log) = start(&tree, roomy_limits().with_max_http_connections(1));
    let http = server.addrs().http[0];
    let _hold = connect(http);
    let mut silent: Vec<TcpStream> = (0..2).map(|_| connect(http)).collect();
    for s in &mut silent {
        assert_eq!(read_response(s, false).status, 503);
    }
    // Closed with nothing to say; nothing was sent, so there is nothing for a reset to destroy.
    let reply_to_one_more = || {
        let mut reply = Vec::new();
        connect(http).read_to_end(&mut reply).unwrap();
        String::from_utf8_lossy(&reply).into_owned()
    };
    assert_eq!(reply_to_one_more(), "");
    // The two neither close nor send anything, yet are given up on and their slots serve again.
    let end = Instant::now() + WAIT;
    while !reply_to_one_more().starts_with("HTTP/1.1 503 ") {
        assert!(
            Instant::now() < end,
            "silent refused clients kept their slots"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// Ask for `name`; return the socket, the sender of the first reply and that reply. The request is
/// sent again after each second of silence, as a TFTP client does (RFC 1350 section 2): the server
/// says nothing to a request that it cannot open a port for.
fn tftp_start(listen: SocketAddr, name: &str) -> (UdpSocket, SocketAddr, Packet) {
    let sock = client_socket();
    let request = rrq(name).encode().unwrap();
    let mut buf = [0u8; 2048];
    let end = Instant::now() + WAIT;
    loop {
        with_buffers(|| sock.send_to(&request, listen)).unwrap();
        match recv_within(&sock, &mut buf, Duration::from_secs(1)) {
            Ok((n, from)) => return (sock, from, Packet::decode(&buf[..n]).unwrap()),
            Err(e) if is_timeout(&e) && Instant::now() < end => {}
            Err(e) => panic!("no reply to the request for {name}: {e}"),
        }
    }
}

#[test]
fn a_request_that_got_no_reply_is_sent_again() {
    let server = UdpSocket::bind("127.0.0.1:0").unwrap();
    let listen = server.local_addr().unwrap();
    let deaf_once = std::thread::spawn(move || {
        let mut buf = [0u8; 512];
        recv_within(&server, &mut buf, WAIT).unwrap();
        let (_, client) = recv_within(&server, &mut buf, WAIT).expect("a second request");
        let reply = Packet::Ack { block: 7 }.encode().unwrap();
        server.send_to(&reply, client).unwrap();
    });
    let (_sock, from, reply) = tftp_start(listen, "pxelinux.0");
    assert_eq!(from, listen);
    assert!(matches!(reply, Packet::Ack { block: 7 }), "{reply:?}");
    deaf_once.join().unwrap();
}

/// Read datagrams until an ERROR arrives or `within` passes.
fn error_within(sock: &UdpSocket, within: Duration) -> bool {
    let end = Instant::now() + within;
    let mut buf = [0u8; 2048];
    while Instant::now() < end {
        if let Ok((n, _)) = recv_within(sock, &mut buf, Duration::from_millis(20)) {
            if matches!(Packet::decode(&buf[..n]), Ok(Packet::Error { .. })) {
                return true;
            }
        }
    }
    false
}

#[test]
fn tftp_transfer_with_no_traffic_past_the_idle_limit_is_aborted_and_logged() {
    let tree = Tree::new();
    let limits = roomy_limits()
        .with_max_tftp_transfers(1)
        .with_idle_timeout(Duration::from_millis(150));
    let (server, log) = start(&tree, limits);
    let listen = server.addrs().tftp[0];
    let (sock, _from, first) = tftp_start(listen, "boot/payload.bin");
    assert!(matches!(first, Packet::Data { block: 1, .. }));
    // The client goes silent.
    wait_for_line(&log, "idle abort", |l| {
        l.contains("proto=tftp") && l.contains("cancelled: idle timeout")
    });
    assert!(error_within(&sock, WAIT), "the aborted client is told");
    // The only slot was released: a new request is served, not refused as busy.
    let end = Instant::now() + WAIT;
    loop {
        let (_s, _from, p) = tftp_start(listen, "pxelinux.0");
        if matches!(p, Packet::Data { .. }) {
            break;
        }
        assert!(Instant::now() < end, "slot never freed: {p:?}");
        std::thread::sleep(Duration::from_millis(5));
    }
}

#[test]
fn tftp_transfer_that_outlasts_the_total_time_is_aborted_even_while_the_client_acks() {
    let tree = Tree::new();
    // Idle is long, so only the total time can end this transfer: the client keeps acknowledging.
    let limits = roomy_limits()
        .with_idle_timeout(Duration::from_secs(10))
        .with_total_transfer_time(Duration::from_millis(250));
    let (server, log) = start(&tree, limits);
    let (sock, from, mut packet) = tftp_start(server.addrs().tftp[0], "boot/payload.bin");
    let started = Instant::now();
    let mut buf = [0u8; 2048];
    let mut blocks = 0u32;
    let aborted = loop {
        assert!(started.elapsed() < WAIT, "the transfer was never aborted");
        match packet {
            Packet::Data { block, .. } => {
                blocks += 1;
                // 11 blocks at 60 ms each cannot finish inside 250 ms.
                std::thread::sleep(Duration::from_millis(60));
                sock.send_to(&Packet::Ack { block }.encode().unwrap(), from)
                    .unwrap();
            }
            Packet::Error { .. } => break true,
            ref other => panic!("unexpected {other:?}"),
        }
        let (n, _) = recv_within(&sock, &mut buf, WAIT).unwrap();
        packet = Packet::decode(&buf[..n]).unwrap();
    };
    assert!(aborted);
    assert!(blocks < 11, "all {blocks} blocks were sent");
    wait_for_line(&log, "total time abort", |l| {
        l.contains("proto=tftp") && l.contains("cancelled: total transfer time exceeded")
    });
    assert_eq!(
        count_lines(&log, |l| l.contains("decision=served")
            && l.contains("payload.bin")),
        0
    );
}

// ================================================================== hostile peers
//
// One guest on the segment must not be able to spin a worker, hold every slot, fill the log
// disk or use a forged source address as a target.

fn huge_file(tree: &Tree) -> usize {
    let size = 24 << 20;
    fs::write(
        tree.root().join("boot").join("huge.bin"),
        vec![0x5a_u8; size],
    )
    .unwrap();
    size
}

/// Ask for `path`, wait for the answer to start, then close with it unread: that sends a reset.
fn reset_mid_response(addr: SocketAddr, path: &str) {
    let mut s = connect(addr);
    write!(s, "GET {path} HTTP/1.1\r\nHost: x\r\n\r\n").unwrap();
    s.set_read_timeout(Some(WAIT)).unwrap();
    s.peek(&mut [0u8; 1]).unwrap();
}

fn reset_frees_the_slot(path: &str) {
    let tree = Tree::new();
    huge_file(&tree);
    // The idle limit is the default 30 s, longer than the wait: only the reset can end it.
    let (server, log) = start(&tree, roomy_limits().with_max_http_connections(1));
    let http = server.addrs().http[0];
    let started = Instant::now();
    reset_mid_response(http, path);
    wait_for_line(&log, "reset", |l| {
        l.contains("proto=http")
            && l.contains("decision=dropped")
            && (l.contains("connection reset")
                || l.contains("connection aborted")
                || l.contains("connection error"))
    });
    assert!(
        started.elapsed() < Duration::from_secs(10),
        "the reset was noticed after {:?}",
        started.elapsed()
    );
    let end = Instant::now() + WAIT;
    loop {
        if get_if_answered(http, "/pxelinux.0").is_some_and(|r| r.status == 200) {
            break;
        }
        assert!(Instant::now() < end, "slot never freed");
        std::thread::sleep(Duration::from_millis(5));
    }
}

#[test]
fn http_reset_while_waiting_for_a_request_ends_the_connection_and_frees_its_slot() {
    reset_frees_the_slot("/pxelinux.0");
}

#[test]
fn http_reset_while_a_response_is_being_written_ends_the_connection_and_frees_its_slot() {
    reset_frees_the_slot("/boot/huge.bin");
}

#[test]
fn http_one_address_cannot_hold_more_than_its_share_of_connections() {
    let tree = Tree::new();
    let (server, log) = start(&tree, roomy_limits());
    let http = server.addrs().http[0];
    let mut held: Vec<TcpStream> = (0..4).map(|_| connect(http)).collect();
    let mut fifth = connect(http);
    assert_eq!(read_response(&mut fifth, false).status, 503);
    wait_for_line(&log, "per-address cap", |l| {
        l.contains("proto=http") && l.contains("connection cap for this address")
    });
    drop(held.pop());
    let end = Instant::now() + WAIT;
    loop {
        if get_if_answered(http, "/pxelinux.0").is_some_and(|r| r.status == 200) {
            break;
        }
        assert!(Instant::now() < end, "slot never freed");
        std::thread::sleep(Duration::from_millis(5));
    }
}

#[test]
fn http_quiet_connection_past_its_lifetime_is_closed() {
    let tree = Tree::new();
    let limits = roomy_limits()
        .with_idle_timeout(Duration::from_secs(10))
        .with_http_connection_time(Duration::from_millis(200));
    let (server, log) = start(&tree, limits);
    let mut s = connect(server.addrs().http[0]);
    assert!(closes_within(&mut s, Duration::from_secs(5)));
    wait_for_line(&log, "lifetime", |l| {
        l.contains("proto=http") && l.contains("connection lifetime exceeded")
    });
}

#[test]
fn http_response_past_the_connection_lifetime_is_cut_even_while_the_client_reads() {
    let tree = Tree::new();
    let size = huge_file(&tree);
    // Neither the idle nor the transfer limit can fire first.
    let limits = roomy_limits()
        .with_idle_timeout(Duration::from_secs(10))
        .with_http_connection_time(Duration::from_millis(250));
    let (server, log) = start(&tree, limits);
    let mut s = connect(server.addrs().http[0]);
    write!(
        s,
        "GET /boot/huge.bin HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"
    )
    .unwrap();
    let started = Instant::now();
    let mut chunk = [0u8; 16 * 1024];
    let mut got = 0usize;
    loop {
        assert!(
            started.elapsed() < Duration::from_secs(10),
            "the response was never cut ({got} bytes read)"
        );
        match s.read(&mut chunk) {
            Ok(0) | Err(_) => break,
            Ok(n) => got += n,
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(got < size, "the whole file was delivered ({got} bytes)");
    wait_for_line(&log, "lifetime cut", |l| {
        l.contains("proto=http") && l.contains("connection lifetime exceeded")
    });
}

/// Every datagram that arrives at `sock` within `window`.
fn datagrams_for(sock: &UdpSocket, window: Duration) -> Vec<Packet> {
    let end = Instant::now() + window;
    let mut buf = [0u8; 2048];
    let mut got = Vec::new();
    loop {
        let left = end.saturating_duration_since(Instant::now());
        if left.is_zero() {
            break;
        }
        if let Ok((n, _)) = recv_within(sock, &mut buf, left) {
            got.push(Packet::decode(&buf[..n]).unwrap());
        }
    }
    got
}

/// The first datagram that arrives at `sock`. How soon a server answers depends on the machine (a
/// file open or a thread start can take most of a second under load), so this waits as long as
/// every other wait here: only what is answered is under test.
fn first_datagram(sock: &UdpSocket) -> Option<Packet> {
    let mut buf = [0u8; 2048];
    let (n, _) = recv_within(sock, &mut buf, WAIT).ok()?;
    Some(Packet::decode(&buf[..n]).unwrap())
}

/// A reply that is more than half a second late is still the reply.
#[test]
fn a_late_first_reply_is_not_taken_for_silence() {
    let client = UdpSocket::bind("127.0.0.1:0").unwrap();
    let server = UdpSocket::bind("127.0.0.1:0").unwrap();
    let to = client.local_addr().unwrap();
    let late = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(900));
        let reply = Packet::Ack { block: 7 }.encode().unwrap();
        server.send_to(&reply, to).unwrap();
    });
    let got = first_datagram(&client);
    assert!(matches!(got, Some(Packet::Ack { block: 7 })), "{got:?}");
    late.join().unwrap();
}

/// Send one request from a socket that will never acknowledge anything.
fn unacked(listen: SocketAddr, from: &str, request: &Packet) -> std::io::Result<UdpSocket> {
    let sock = with_buffers(|| UdpSocket::bind(from))?;
    let request = request.encode().unwrap();
    with_buffers(|| sock.send_to(&request, listen))?;
    Ok(sock)
}

#[test]
fn tftp_one_address_cannot_hold_more_than_its_share_of_transfers() {
    let tree = Tree::new();
    let (server, log) = start(&tree, roomy_limits().with_max_tftp_transfers_per_ip(2));
    let listen = server.addrs().tftp[0];
    let request = rrq("boot/payload.bin");
    let held: Vec<UdpSocket> = (0..2)
        .map(|_| unacked(listen, "127.0.0.1:0", &request).unwrap())
        .collect();
    let third = unacked(listen, "127.0.0.1:0", &request).unwrap();
    assert!(error_within(&third, WAIT), "the third was not turned away");
    wait_for_line(&log, "per-address cap", |l| {
        l.contains("proto=tftp") && l.contains("too many concurrent transfers for this address")
    });
    // Another address is still served (where the system gives loopback more than one).
    if let Ok(other) = unacked(listen, "127.0.0.2:0", &request) {
        let got = first_datagram(&other);
        assert!(
            matches!(got, Some(Packet::Data { .. })),
            "another address got {got:?}; server log:\n{}",
            log.lines().join("\n")
        );
    }
    drop(held);
}

#[test]
fn tftp_unacknowledged_data_is_sent_at_most_twice() {
    let tree = Tree::new();
    let (server, log) = start(&tree, roomy_limits());
    let sock = unacked(
        server.addrs().tftp[0],
        "127.0.0.1:0",
        &rrq("boot/payload.bin"),
    )
    .unwrap();
    // The default retransmission timeout is a second: six would fit in here.
    let got = datagrams_for(&sock, Duration::from_millis(4500));
    assert_eq!(got.len(), 2, "{got:?}");
    assert!(
        got.iter()
            .all(|p| matches!(p, Packet::Data { block: 1, .. }))
    );
    wait_for_line(&log, "given up", |l| {
        l.contains("proto=tftp") && l.contains("no acknowledgement from peer")
    });
}

#[test]
fn tftp_unacknowledged_oack_is_dropped_within_seconds_whatever_timeout_it_asked_for() {
    let tree = Tree::new();
    let limits = roomy_limits()
        .with_max_tftp_transfers(1)
        .with_tftp_first_ack_time(Duration::from_millis(600));
    let (server, log) = start(&tree, limits);
    let listen = server.addrs().tftp[0];
    let mut options = tftpkit::Options::new();
    options.push("timeout", "60");
    let request = Packet::Rrq(Request {
        filename: "boot/payload.bin".to_owned(),
        mode: TftpMode::Octet,
        options,
    });
    let sock = unacked(listen, "127.0.0.1:0", &request).unwrap();
    let got = datagrams_for(&sock, Duration::from_millis(2000));
    assert_eq!(got.len(), 2, "{got:?}");
    assert!(got.iter().all(|p| matches!(p, Packet::Oack(_))), "{got:?}");
    wait_for_line(&log, "given up", |l| {
        l.contains("proto=tftp") && l.contains("no acknowledgement from peer")
    });
    // The only slot is free again.
    let end = Instant::now() + WAIT;
    loop {
        let (_s, _from, p) = tftp_start(listen, "pxelinux.0");
        if matches!(p, Packet::Data { .. }) {
            break;
        }
        assert!(Instant::now() < end, "slot never freed: {p:?}");
        std::thread::sleep(Duration::from_millis(5));
    }
}

#[test]
fn tftp_after_the_first_acknowledgement_the_usual_retries_apply() {
    let tree = Tree::new();
    let (server, _log) = start(&tree, roomy_limits());
    let (sock, from, first) = tftp_start(server.addrs().tftp[0], "boot/payload.bin");
    assert!(matches!(first, Packet::Data { block: 1, .. }));
    sock.send_to(&Packet::Ack { block: 1 }.encode().unwrap(), from)
        .unwrap();
    let got = datagrams_for(&sock, Duration::from_millis(3500));
    let repeats = got
        .iter()
        .filter(|p| matches!(p, Packet::Data { block: 2, .. }))
        .count();
    assert!(repeats >= 3, "block 2 was sent {repeats} times: {got:?}");
}

#[test]
fn a_datagram_flood_is_summed_in_the_log_and_every_drop_is_counted() {
    const FLOOD: u64 = 200;
    let tree = Tree::new();
    let (server, log) = start(&tree, roomy_limits());
    let listen = server.addrs().tftp[0];
    let flooder = UdpSocket::bind("127.0.0.1:0").unwrap();
    let ack = Packet::Ack { block: 0 }.encode().unwrap();
    for n in 0..FLOOD {
        flooder.send_to(&ack, listen).unwrap();
        if n % 20 == 19 {
            std::thread::sleep(Duration::from_millis(2));
        }
    }
    // The listener takes datagrams in order: once this is answered the flood has been read.
    let (_sock, _from, _first) = tftp_start(listen, "pxelinux.0");
    let _ = server.shutdown();
    let lines: Vec<String> = log
        .lines()
        .into_iter()
        .filter(|l| l.contains("not a request on the listening port"))
        .collect();
    assert!(lines.len() <= 8, "{} lines", lines.len());
    let counted: u64 = lines
        .iter()
        .map(|l| {
            l.split_once(" more dropped: ").map_or(1, |(head, _)| {
                head.rsplit('"').next().unwrap().parse().unwrap()
            })
        })
        .sum();
    assert_eq!(counted, FLOOD, "{lines:?}");
}

// ------------------------------------------------------------------ HTTP Date and methods

/// The instant of the RFC 9110 section 5.6.7 examples, and its IMF-fixdate.
const EPOCH_MS: u64 = 784_111_777_000;
const DATE: &str = "Sun, 06 Nov 1994 08:49:37 GMT";
/// 63 seconds later.
const LATER_MS: u64 = EPOCH_MS + 63_000;
const LATER_DATE: &str = "Sun, 06 Nov 1994 08:50:40 GMT";

fn start_at(tree: &Tree, limits: Limits, ms: u64) -> (RunningServer, Arc<ManualClock>) {
    let clock = Arc::new(ManualClock::new(ms));
    let options = ServerOptions {
        clock: clock.clone(),
        ..ServerOptions::default()
    };
    let server =
        Server::start_with(&tree.config(), memory_log(), limits, &options).expect("server starts");
    (server, clock)
}

/// Every `Date` value of `r`.
fn dates(r: &Response) -> Vec<&str> {
    r.headers
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case("date"))
        .map(|(_, v)| v.as_str())
        .collect()
}

fn exchange(addr: SocketAddr, request: &str) -> Response {
    let mut s = connect(addr);
    s.write_all(request.as_bytes()).unwrap();
    read_response(&mut s, request.starts_with("HEAD "))
}

#[test]
fn http_every_response_carries_the_date_of_the_server_clock() {
    let tree = Tree::new();
    let (server, _clock) = start_at(
        &tree,
        roomy_limits().with_max_http_head_bytes(256),
        EPOCH_MS,
    );
    let http = server.addrs().http[0];
    let long = "a".repeat(300);
    let file = "/boot/payload.bin HTTP/1.1\r\nHost: x\r\n";
    let cases = [
        (200, format!("GET {file}\r\n")),
        (200, format!("HEAD {file}\r\n")),
        (206, format!("GET {file}Range: bytes=0-9\r\n\r\n")),
        (416, format!("GET {file}Range: bytes=999999-\r\n\r\n")),
        (404, "GET /missing HTTP/1.1\r\nHost: x\r\n\r\n".to_owned()),
        (400, "BAD\r\n\r\n".to_owned()),
        (405, "PUT /a HTTP/1.1\r\nHost: x\r\n\r\n".to_owned()),
        (414, format!("GET /{long} HTTP/1.1\r\nHost: x\r\n\r\n")),
        (
            431,
            format!("GET / HTTP/1.1\r\nHost: x\r\nX-A: {long}\r\n\r\n"),
        ),
        (501, "BREW /a HTTP/1.1\r\nHost: x\r\n\r\n".to_owned()),
        (505, "GET /a HTTP/2.0\r\nHost: x\r\n\r\n".to_owned()),
    ];
    for (status, request) in &cases {
        let r = exchange(http, request);
        assert_eq!(r.status, *status, "{request:?}");
        assert_eq!(dates(&r), [DATE], "{status}");
    }
    // HEAD has the header section of GET.
    let get = exchange(http, &cases[0].1);
    let head = exchange(http, &cases[1].1);
    assert_eq!(get.headers, head.headers);
}

/// The 408 is made long after the last bytes, so it takes the time of its own sending.
#[test]
fn http_408_is_dated_when_it_is_sent() {
    let tree = Tree::new();
    let limits = roomy_limits().with_idle_timeout(Duration::from_secs(1));
    let (server, clock) = start_at(&tree, limits, EPOCH_MS);
    let mut s = connect(server.addrs().http[0]);
    s.write_all(b"GET /pxe").unwrap();
    // Let the server read them first; nothing on the wire says when it has.
    std::thread::sleep(Duration::from_millis(300));
    clock.set(LATER_MS);
    let r = read_response(&mut s, false);
    assert_eq!(r.status, 408);
    assert_eq!(dates(&r), [LATER_DATE]);
}

#[test]
fn http_503_over_the_connection_cap_carries_the_date() {
    let tree = Tree::new();
    let limits = roomy_limits().with_max_http_connections(1);
    let (server, _clock) = start_at(&tree, limits, EPOCH_MS);
    let http = server.addrs().http[0];
    let _hold = connect(http);
    let r = read_response(&mut connect(http), false);
    assert_eq!(r.status, 503);
    assert_eq!(dates(&r), [DATE]);
}

/// A pipelined request is answered when the response before it has gone, which may be much later
/// than when it arrived.
#[test]
fn http_pipelined_response_is_dated_when_it_is_made() {
    let tree = Tree::new();
    // Far more than the socket buffers hold, so the server is still writing when the clock moves.
    let len = 32 << 20;
    fs::write(tree.root().join("huge.bin"), vec![0u8; len]).unwrap();
    let (server, clock) = start_at(&tree, roomy_limits(), EPOCH_MS);
    let mut s = connect(server.addrs().http[0]);
    s.write_all(
        b"GET /huge.bin HTTP/1.1\r\nHost: x\r\n\r\nGET /pxelinux.0 HTTP/1.1\r\nHost: x\r\n\r\n",
    )
    .unwrap();
    let first = read_response(&mut s, true);
    assert_eq!(dates(&first), [DATE]);
    clock.set(LATER_MS);
    s.read_exact(&mut vec![0u8; len]).unwrap();
    let second = read_response(&mut s, false);
    assert_eq!(second.body, b"BIOS-NBP");
    assert_eq!(dates(&second), [LATER_DATE]);
}

/// A clock reading 0 is a system time before the epoch, which is no clock: no `Date` then
/// (RFC 9110 section 6.6.1).
#[test]
fn http_without_a_clock_there_is_no_date() {
    let tree = Tree::new();
    let limits = roomy_limits().with_max_http_connections(1);
    let (server, _clock) = start_at(&tree, limits, 0);
    let http = server.addrs().http[0];
    let mut hold = connect(http);
    let refused = read_response(&mut connect(http), false);
    assert_eq!(refused.status, 503);
    assert_eq!(dates(&refused), [""; 0]);
    hold.write_all(b"GET /pxelinux.0 HTTP/1.1\r\nHost: x\r\n\r\n")
        .unwrap();
    let answered = read_response(&mut hold, false);
    assert_eq!(answered.status, 200);
    assert_eq!(dates(&answered), [""; 0]);
}

/// `OPTIONS` is answered by `httpkit`, whose checkouts differ: from commit 269b76e it is 200 with
/// `Allow` and no content; before it, 405 like the other methods that are not served. Either is
/// accepted, and every `Allow` of the run has to agree with whichever it is.
#[test]
fn http_methods_other_than_get_and_head() {
    let tree = Tree::new();
    let (server, _log) = start(&tree, roomy_limits());
    let http = server.addrs().http[0];
    let send = |method: &str| {
        exchange(
            http,
            &format!("{method} /pxelinux.0 HTTP/1.1\r\nHost: x\r\n\r\n"),
        )
    };
    let options = send("OPTIONS");
    let allow = match options.status {
        200 => {
            assert_eq!(options.header("content-length"), Some("0"));
            "GET, HEAD, OPTIONS"
        }
        405 => "GET, HEAD",
        other => panic!("OPTIONS answered {other}"),
    };
    assert_eq!(options.header("allow"), Some(allow));
    for method in ["POST", "PUT", "DELETE", "CONNECT", "TRACE", "PATCH"] {
        let r = send(method);
        assert_eq!(r.status, 405, "{method}");
        assert_eq!(r.header("allow"), Some(allow), "{method}");
    }
    for method in ["BREW", "get"] {
        assert_eq!(send(method).status, 501, "{method}");
    }
}
