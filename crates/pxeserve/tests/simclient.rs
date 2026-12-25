//! End-to-end tests of the simulated clients of `pxeserve::simclient` against a real server on
//! loopback with OS-chosen ports.
//!
//! These prove the server's sockets and cores work together for the three client flows. They say
//! nothing about what a real Hyper-V guest sends: the clients are written from the
//! specifications (see the module docs of `pxeserve::simclient`).

use std::collections::BTreeMap;
use std::fs;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, UdpSocket};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use pxekit_dhcp::pxe::{Arch, BootItem, PxeVendorOptions};
use pxekit_dhcp::v4::{Message, MessageType, Op, code};
use pxekit_fixtures::{Provenance, parse};
use pxeserve::config::{BootFile, Config, ConfigError, Mode, Ports, RawConfig};
use pxeserve::limits::{Limits, SystemClock};
use pxeserve::logging::{HexCapture, PacketLog};
use pxeserve::server::{RunningServer, Server};
use pxeserve::simclient::{Direction, Flow, Profile, Proto, SimClient, SimError, Targets};
use tftpkit::{ErrorCode, Outcome};

use Direction::{ClientToServer as C2S, ServerToClient as S2C};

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

/// A scratch tree: `root/` is served, `secret.txt` beside it must never be. The boot files are
/// not multiples of any block size, and several blocks long.
struct Tree {
    base: PathBuf,
    bios: Vec<u8>,
    uefi: Vec<u8>,
    http: Vec<u8>,
}

impl Tree {
    fn new() -> Self {
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let base = std::env::temp_dir().join(format!("pxeserve-sim-{}-{n}", std::process::id()));
        let root = base.join("root");
        fs::create_dir_all(root.join("boot")).unwrap();
        let bios = payload(5123, 1);
        let uefi = payload(3 * 1024 + 17, 2);
        let http = payload(40_000, 3);
        fs::write(root.join("pxelinux.0"), &bios).unwrap();
        fs::write(root.join("boot").join("bootx64.efi"), &uefi).unwrap();
        fs::write(root.join("boot").join("httpboot.efi"), &http).unwrap();
        fs::write(base.join("secret.txt"), b"TOP-SECRET-CONTENT").unwrap();
        Self {
            base,
            bios,
            uefi,
            http,
        }
    }

    fn root(&self) -> PathBuf {
        fs::canonicalize(self.base.join("root")).unwrap()
    }

    fn config(&self, client_port: u16) -> Config {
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
        http_boot_urls.insert(16, "http://127.0.0.1/boot/httpboot.efi".to_owned());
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
                dhcp_client: client_port,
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

struct Rig {
    server: RunningServer,
    log: Arc<PacketLog>,
    targets: Targets,
}

fn start(config: &Config) -> Rig {
    let log = Arc::new(PacketLog::new(Arc::new(SystemClock), HexCapture::Off).with_memory());
    let limits = Limits::default()
        .with_rate_burst(10_000)
        .with_rate_per_sec(10_000)
        .with_unaddressed_burst(10_000)
        .with_unaddressed_per_sec(10_000);
    let server = Server::start(config, Arc::clone(&log), limits).expect("server starts");
    let targets = Targets::from_addrs(server.addrs()).expect("every socket kind is bound");
    Rig {
        server,
        log,
        targets,
    }
}

/// Run `client` against a server configured by `adjust(tree.config(..))`.
fn rig_for(tree: &Tree, client: &SimClient, adjust: impl FnOnce(&mut Config)) -> Rig {
    let mut config = tree.config(client.dhcp_client_port());
    adjust(&mut config);
    start(&config)
}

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

/// The DHCP frames of the transcript, as `(direction, port of the server end)`.
fn dhcp_shape(client: &SimClient) -> Vec<(Direction, u16)> {
    client
        .exchange()
        .frames()
        .iter()
        .filter(|f| f.proto == Proto::Dhcp4)
        .map(|f| {
            let server = if f.direction == Direction::ClientToServer {
                f.dst
            } else {
                f.src
            };
            (f.direction, server.port())
        })
        .collect()
}

// ================================================================== end to end

#[test]
fn bios_pxe_downloads_the_boot_file_byte_for_byte() {
    let tree = Tree::new();
    let mut client = SimClient::bios().unwrap();
    let rig = rig_for(&tree, &client, |_| {});
    let booted = client.boot(&rig.targets).unwrap();

    assert_eq!(booted.flow, Flow::Pxe);
    assert_eq!(booted.boot_file, "pxelinux.0");
    assert_eq!(booted.bytes, tree.bios);
    assert!(
        booted.offer.yiaddr.is_unspecified(),
        "ProxyDHCP assigns no address"
    );
    assert!(booted.ack.is_some());

    // The transcript: DISCOVER to the DHCP port, OFFER, REQUEST to 4011's socket, ACK, then TFTP.
    let proxy_port = rig.targets.proxy.port();
    let dhcp_port = rig.targets.dhcp.port();
    assert_eq!(
        dhcp_shape(&client),
        vec![
            (C2S, dhcp_port),
            (S2C, dhcp_port),
            (C2S, proxy_port),
            (S2C, proxy_port)
        ]
    );
    let x = client.exchange();
    // 5123 bytes at the default 512-byte block: 11 DATA packets (the last one short).
    let blocks = x
        .frames()
        .iter()
        .filter(|f| f.proto == Proto::Tftp && f.direction == S2C && f.data[..2] == [0, 3])
        .count();
    assert_eq!(blocks, 11, "5123 bytes is ten full blocks and a short one");
    assert_eq!(
        x.count(Proto::Tftp, C2S) - 1,
        blocks,
        "one RRQ, then one ACK per block"
    );
    assert!(
        x.frames().windows(2).all(|w| w[0].at <= w[1].at),
        "frames are in time order"
    );

    // The decisions the server logged.
    let offer = wait_for_line(&rig.log, "offer", |l| {
        l.contains("proto=dhcp ") && l.contains("decision=offered") && l.contains("OFFER")
    });
    assert!(offer.contains("boot file pxelinux.0"), "{offer}");
    assert!(offer.contains("arch=\"0\""), "{offer}");
    wait_for_line(&rig.log, "ack", |l| {
        l.contains("proto=proxydhcp") && l.contains("decision=offered") && l.contains("ACK")
    });
    wait_for_line(&rig.log, "tftp served", |l| {
        l.contains("proto=tftp")
            && l.contains("decision=served")
            && l.contains("pxelinux.0 (5123 bytes)")
    });
}

#[test]
fn uefi_x64_pxe_downloads_the_boot_file_byte_for_byte() {
    let tree = Tree::new();
    // A negotiated block size too: 3089 bytes in 1024-byte blocks is four DATA packets.
    let mut client = SimClient::uefi_x64().unwrap().with_tftp_blksize(1024);
    let rig = rig_for(&tree, &client, |_| {});
    let booted = client.boot(&rig.targets).unwrap();

    // The config says `boot\bootx64.efi`; the wire form is TFTP's forward slash.
    assert_eq!(booted.boot_file, "boot/bootx64.efi");
    assert_eq!(booted.bytes, tree.uefi);
    let data = client
        .exchange()
        .frames()
        .iter()
        .filter(|f| {
            f.proto == Proto::Tftp
                && f.direction == Direction::ServerToClient
                && f.data[..2] == [0, 3]
        })
        .count();
    assert_eq!(data, 4);

    let offer = wait_for_line(&rig.log, "offer", |l| {
        l.contains("proto=dhcp ") && l.contains("OFFER")
    });
    assert!(offer.contains("arch=\"7\""), "{offer}");
    assert!(offer.contains("boot file boot/bootx64.efi"), "{offer}");
    wait_for_line(&rig.log, "tftp served", |l| {
        l.contains("proto=tftp") && l.contains("decision=served") && l.contains("(3089 bytes)")
    });
}

#[test]
fn uefi_http_boot_gets_the_url_and_downloads_the_file() {
    let tree = Tree::new();
    let mut client = SimClient::uefi_http().unwrap();
    let rig = rig_for(&tree, &client, |_| {});
    let booted = client.boot(&rig.targets).unwrap();

    assert_eq!(booted.flow, Flow::HttpBoot);
    assert_eq!(booted.boot_file, "http://127.0.0.1/boot/httpboot.efi");
    assert_eq!(booted.bytes, tree.http);
    assert_eq!(booted.content_length, Some(tree.http.len()));
    assert!(booted.ack.is_none());
    // One DISCOVER, one OFFER and no TFTP at all.
    assert_eq!(
        dhcp_shape(&client),
        vec![
            (C2S, rig.targets.dhcp.port()),
            (S2C, rig.targets.dhcp.port())
        ]
    );
    assert_eq!(client.exchange().count(Proto::Tftp, C2S), 0);
    // 40 000 bytes arrive over more than one read.
    assert!(client.exchange().count(Proto::Http, S2C) > 1);

    let offer = wait_for_line(&rig.log, "offer", |l| {
        l.contains("proto=dhcp ") && l.contains("OFFER")
    });
    assert!(offer.contains("arch=\"16\""), "{offer}");
    assert!(
        offer.contains("http://127.0.0.1/boot/httpboot.efi"),
        "{offer}"
    );
    let served = wait_for_line(&rig.log, "http served", |l| {
        l.contains("proto=http") && l.contains("decision=served")
    });
    assert!(served.contains("GET /boot/httpboot.efi"), "{served}");
    drop(rig.server);
}

// ================================================================== negative paths

#[test]
fn an_architecture_with_no_boot_file_gets_no_offer_and_a_logged_drop() {
    let tree = Tree::new();
    // 9 is EBC in the IANA registry; the table has 0, 7 and 16 only.
    let mut client = SimClient::new(Profile::uefi_x64().with_arch(Arch::EFI_BC))
        .unwrap()
        .with_timeout(Duration::from_millis(1500));
    let rig = rig_for(&tree, &client, |_| {});
    let err = client.boot(&rig.targets).unwrap_err();
    assert!(matches!(err, SimError::NoReply("the OFFER")), "{err}");

    let line = wait_for_line(&rig.log, "drop", |l| {
        l.contains("proto=dhcp ") && l.contains("decision=dropped") && l.contains("arch=\"9\"")
    });
    assert!(
        line.contains("no boot file for this architecture"),
        "no default image is offered: {line}"
    );
    assert!(
        !rig.log
            .lines()
            .iter()
            .any(|l| l.contains("decision=offered")),
        "nothing was offered"
    );
    assert_eq!(
        client
            .exchange()
            .count(Proto::Dhcp4, Direction::ServerToClient),
        0
    );
    assert_eq!(
        client
            .exchange()
            .count(Proto::Tftp, Direction::ClientToServer),
        0
    );
}

#[test]
fn a_boot_file_missing_from_the_root_is_a_tftp_error_not_empty_success() {
    let tree = Tree::new();
    let mut client = SimClient::bios().unwrap();
    let rig = rig_for(&tree, &client, |c| {
        c.boot_files.insert(
            0,
            BootFile {
                name: "gone.0".to_owned(),
                path: c.root.join("gone.0"),
            },
        );
    });
    let err = client.boot(&rig.targets).unwrap_err();
    assert!(
        matches!(
            err,
            SimError::Tftp(Outcome::PeerError {
                code: ErrorCode::FileNotFound,
                ..
            })
        ),
        "{err}"
    );
    // The DHCP half worked: the offer named the file.
    wait_for_line(&rig.log, "offer for the missing file", |l| {
        l.contains("OFFER") && l.contains("boot file gone.0")
    });
    wait_for_line(&rig.log, "tftp dropped", |l| {
        l.contains("proto=tftp") && l.contains("gone.0") && !l.contains("decision=served")
    });
}

#[test]
fn an_http_boot_url_for_a_missing_file_is_a_404() {
    let tree = Tree::new();
    let mut client = SimClient::uefi_http().unwrap();
    let rig = rig_for(&tree, &client, |c| {
        c.http_boot_urls
            .insert(16, "http://127.0.0.1/boot/absent.efi".to_owned());
    });
    let err = client.boot(&rig.targets).unwrap_err();
    assert!(matches!(err, SimError::HttpStatus(404)), "{err}");
    wait_for_line(&rig.log, "http refused", |l| {
        l.contains("proto=http") && l.contains("decision=refused") && l.contains("absent.efi")
    });
}

#[test]
fn a_boot_file_name_that_escapes_the_root_is_rejected_before_any_socket_opens() {
    let tree = Tree::new();
    // A drive prefix leaves the root only on Windows; elsewhere `C:` is an ordinary file name.
    let drive = cfg!(windows).then_some("C:/secret.txt");
    for escape in ["../secret.txt", "boot/../../secret.txt", "/secret.txt"]
        .into_iter()
        .chain(drive)
    {
        let text = format!(
            "bind = 127.0.0.1\nroot = {}\n[arch]\n0 = {escape}\n",
            tree.root().display()
        );
        let raw = RawConfig::parse(&text, "test").unwrap();
        // `validate` is the only way to a `Config` from text and `Server::start` takes a
        // `Config`, so a refusal here means no server and no socket exist for it.
        let err = raw.validate().expect_err(escape);
        assert!(
            matches!(err, ConfigError::PathEscapesRoot { .. }),
            "{escape}: {err}"
        );
    }
}

#[test]
fn an_escaping_name_forced_past_validation_still_cannot_leak_the_file() {
    // Defence in depth: a `Config` built by hand skips `validate`. The TFTP sandbox is the
    // second wall.
    let tree = Tree::new();
    let mut client = SimClient::bios().unwrap();
    let rig = rig_for(&tree, &client, |c| {
        c.boot_files.insert(
            0,
            BootFile {
                name: "../secret.txt".to_owned(),
                path: c.root.join("pxelinux.0"),
            },
        );
    });
    let err = client.boot(&rig.targets).unwrap_err();
    assert!(
        matches!(
            err,
            SimError::Tftp(Outcome::PeerError {
                code: ErrorCode::AccessViolation,
                ..
            })
        ),
        "{err}"
    );
    let wire: Vec<u8> = client
        .exchange()
        .frames()
        .iter()
        .flat_map(|f| f.data.clone())
        .collect();
    assert!(
        !wire.windows(10).any(|w| w == b"TOP-SECRET"),
        "the secret reached the wire"
    );
}

// ================================================================== fixtures

#[test]
fn a_transcript_round_trips_through_the_fixture_format_as_synthetic() {
    let tree = Tree::new();
    let mut client = SimClient::uefi_x64().unwrap();
    let rig = rig_for(&tree, &client, |_| {});
    client.boot(&rig.targets).unwrap();

    let x = client.exchange();
    let text = x
        .to_fixture_text(
            "sim-uefi-x64-roundtrip",
            "pxeserve simclient integration test",
        )
        .unwrap();
    let parsed = parse(text.as_bytes()).expect("the writer's output parses");

    assert_eq!(parsed.meta.provenance, Provenance::Synthetic);
    assert!(parsed.meta.capture_date.is_none() && parsed.meta.guest_generation.is_none());
    assert!(parsed.meta.sources[0].starts_with("SYNTHETIC:"));
    assert_eq!(
        parsed,
        x.to_fixture(
            "sim-uefi-x64-roundtrip",
            "pxeserve simclient integration test"
        )
    );
    // Same packets, same bytes, same order as the transcript.
    assert_eq!(parsed.packets.len(), x.frames().len());
    for (p, f) in parsed.packets.iter().zip(x.frames()) {
        assert_eq!(
            (p.proto, p.direction, &p.data),
            (f.proto, f.direction, &f.data)
        );
        assert_eq!((p.src, p.dst), (f.src, f.dst));
    }
    assert_eq!(
        parsed.packets[0].time_us, 0,
        "times are re-based to the first packet"
    );
    // The first packet is the DISCOVER: DHCP, client to server, with the BOOTP request opcode.
    assert_eq!(parsed.packets[0].proto, Proto::Dhcp4);
    assert_eq!(parsed.packets[0].data[0], 1);

    // And through a file.
    let path = tree.base.join("t.fixture");
    x.write_fixture(
        &path,
        "sim-uefi-x64-roundtrip",
        "pxeserve simclient integration test",
    )
    .unwrap();
    assert_eq!(fs::read_to_string(&path).unwrap(), text);
}

/// A scripted peer on loopback: it answers one DHCP message with whatever `build` makes of it.
fn peer(build: impl FnOnce(&Message) -> Message + Send + 'static) -> SocketAddr {
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    socket.set_read_timeout(Some(WAIT)).unwrap();
    let addr = socket.local_addr().unwrap();
    std::thread::spawn(move || {
        let mut buf = [0u8; 2048];
        let (n, from) = socket.recv_from(&mut buf).unwrap();
        let reply = build(&Message::decode(&buf[..n]).unwrap());
        socket.send_to(&reply.encode(576).unwrap(), from).unwrap();
    });
    addr
}

fn reply(request: &Message, kind: MessageType, class: &str) -> Message {
    let mut m = Message::new(Op::Reply);
    m.xid = request.xid;
    m.options.set(code::MESSAGE_TYPE, [kind.to_u8()]);
    m.options.set(code::VENDOR_CLASS, class.as_bytes());
    m
}

/// Targets for a scripted peer; the listeners the flow under test never reaches are unused.
fn scripted(dhcp: SocketAddr, proxy: SocketAddr, other: SocketAddr) -> Targets {
    Targets {
        dhcp,
        proxy,
        tftp: other,
        http: other,
    }
}

fn client(profile: Profile) -> SimClient {
    SimClient::new(profile).unwrap().with_timeout(WAIT)
}

fn protocol_error<T: std::fmt::Debug>(result: Result<T, SimError>) -> String {
    match result {
        Err(SimError::Protocol(s)) => s,
        other => panic!("expected a protocol error, got {other:?}"),
    }
}

#[test]
fn an_offer_with_the_wrong_class_identifier_is_refused() {
    let dhcp = peer(|d| reply(d, MessageType::Offer, "HTTPClient"));
    let e = protocol_error(client(Profile::bios()).discover(dhcp));
    assert!(e.contains("class identifier"), "{e}");
}

#[test]
fn a_proxy_offer_that_assigns_an_address_is_refused() {
    let dhcp = peer(|d| {
        let mut o = reply(d, MessageType::Offer, "PXEClient");
        o.yiaddr = Ipv4Addr::new(192, 0, 2, 9);
        o
    });
    let e = protocol_error(client(Profile::bios()).discover(dhcp));
    assert!(e.contains("must not assign an address"), "{e}");
}

#[test]
fn a_reply_to_another_transaction_is_passed_over() {
    let server = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    server.set_read_timeout(Some(WAIT)).unwrap();
    let dhcp = server.local_addr().unwrap();
    let peer = std::thread::spawn(move || {
        let mut buf = [0u8; 2048];
        let (n, from) = server.recv_from(&mut buf).unwrap();
        let discover = Message::decode(&buf[..n]).unwrap();
        // Somebody else's reply first, then ours.
        for flip in [1, 0] {
            let mut offer = reply(&discover, MessageType::Offer, "PXEClient");
            offer.xid ^= flip;
            server.send_to(&offer.encode(576).unwrap(), from).unwrap();
        }
    });
    let mut c = client(Profile::bios());
    let offer = c.discover(dhcp).unwrap();
    peer.join().unwrap();
    assert_eq!(offer.xid, c.profile().xid);
}

#[test]
fn an_ack_naming_another_next_server_is_refused() {
    let dhcp = peer(|d| reply(d, MessageType::Offer, "PXEClient"));
    let proxy = peer(|r| {
        let mut a = reply(r, MessageType::Ack, "PXEClient");
        a.siaddr = Ipv4Addr::new(192, 0, 2, 1);
        a.options.set(code::BOOTFILE_NAME, b"boot.bin".as_slice());
        a
    });
    let targets = scripted(dhcp, proxy, "127.0.0.1:9".parse().unwrap());
    let e = protocol_error(client(Profile::bios()).boot(&targets));
    assert!(e.contains("next server"), "{e}");
}

#[test]
fn the_boot_item_the_offer_chose_is_the_one_requested() {
    let item = BootItem { kind: 2, layer: 1 };
    let dhcp = peer(move |d| {
        let mut o = reply(d, MessageType::Offer, "PXEClient");
        let v = PxeVendorOptions {
            boot_item: Some(item),
            ..PxeVendorOptions::default()
        };
        o.options.set(code::VENDOR_SPECIFIC, v.encode().unwrap());
        o
    });
    let (tx, rx) = std::sync::mpsc::channel();
    let proxy = peer(move |r| {
        let v = r.options.get(code::VENDOR_SPECIFIC).unwrap();
        tx.send(PxeVendorOptions::decode(v).unwrap().boot_item)
            .unwrap();
        reply(r, MessageType::Ack, "PXEClient")
    });
    let mut c = client(Profile::bios());
    let offer = c.discover(dhcp).unwrap();
    c.boot_server_request(proxy, &offer).unwrap();
    assert_eq!(rx.recv_timeout(WAIT).unwrap(), Some(item));
}

/// An HTTP peer that reads one request and answers `response`.
fn http_peer(response: &'static [u8]) -> SocketAddr {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let addr = listener.local_addr().unwrap();
    std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut buf = [0u8; 2048];
        let _ = stream.read(&mut buf).unwrap();
        stream.write_all(response).unwrap();
    });
    addr
}

#[test]
fn a_url_in_the_file_field_and_a_lower_case_length_header_are_understood() {
    let dhcp = peer(|d| {
        let mut o = reply(d, MessageType::Offer, "HTTPClient");
        o.file = b"http://127.0.0.1/x.efi".to_vec();
        o
    });
    let http = http_peer(b"HTTP/1.1 200 OK\r\ncontent-length: 3\r\n\r\nabc");
    let booted = client(Profile::uefi_http())
        .boot(&scripted(dhcp, dhcp, http))
        .unwrap();
    assert_eq!(booted.boot_file, "http://127.0.0.1/x.efi");
    assert_eq!(booted.bytes, b"abc");
}
