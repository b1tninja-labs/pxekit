//! Simulated boot clients built from the captured fixtures, running the FULL exchange against a really
//! running `pxeserve` (full DHCP mode, a lab pool, boot file served over TFTP or HTTP) on loopback.
//! This is `srv.simclient`.
//!
//! Provenance of what each client does:
//!
//! * BIOS PXE (`fixtures/hyperv/gen1-legacy-pxe.fixture`) and UEFI PXE (`gen2-pxe.fixture`): the DISCOVER and
//!   the REQUEST are the REAL datagrams of the Hyper-V runs of 2026-12-15, decoded and re-encoded. The TFTP
//!   requests were not logged by the real runs, so they are RECONSTRUCTED from the real OACKs (the OACK names
//!   exactly the options that were asked for and accepted): option names and values from the OACK, mode
//!   `octet`, and for a request that asked `tsize` the client then sends the ERROR recorded in the run's log
//!   line ("peer sent error 0 TFTP Aborted", Gen 2 code 8), as the firmware did. The served file is the DATA
//!   payload of the fixture; every reply the server sends is compared with the real one.
//! * UEFI HTTP Boot: **SYNTHETIC**. Hyper-V Generation 2 never attempted HTTP Boot (`hv.gen2.http`, run 8),
//!   so there is no capture. The client is the real Gen 2 DISCOVER and REQUEST with option 60 replaced by
//!   `HTTPClient:Arch:00016:UNDI:003000` and option 93 by 16, then an HTTP GET of the URL the OFFER names.
//!   It shows our server's sockets and cores agree with each other; it says nothing about any firmware.
//!
//! Adjustments to the real packets (the only ones): `ciaddr` is set to 127.0.0.1 so the server unicasts its
//! reply to the client's loopback socket (a real client has `ciaddr` 0 and the server broadcasts; loopback
//! cannot do that and the ports 67 and 68 are privileged, so the server's ports are OS-chosen and the
//! client's socket is the "client port"); in the REQUEST, options 50 and 54 are taken from the OFFER this
//! server sent, as a real client does, because the real values name the lab's 192.168.77.x network. `xid` and
//! `chaddr` are NOT changed: the real values go out as captured.

use std::collections::BTreeMap;
use std::fmt;
use std::fs;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream, UdpSocket};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use pxekit_dhcp::v4::{Message, MessageType, PoolConfig, code};
use pxekit_fixtures::{Direction, Fixture, Proto, parse};
use pxeserve::config::{BootFile, Config, Mode, Ports};
use pxeserve::limits::{Limits, SystemClock};
use pxeserve::logging::{HexCapture, PacketLog};
use pxeserve::server::{RunningServer, Server, ServerOptions};
use pxeserve::udp::recv_within;

const LOCAL: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);
const WAIT: Duration = Duration::from_secs(20);
/// Option 43 as the real runs sent it: `PXE_DISCOVERY_CONTROL` (6), length 1, "use the boot file" (8), `PXE_END`.
const OPT43: [u8; 4] = [6, 1, 8, 255];

static COUNTER: AtomicUsize = AtomicUsize::new(0);

// ====================================================================== the harness

/// Why a simulated client stopped. `Diverged` is the harness reporting that the server's reply does not
/// match what the real run's server sent.
#[derive(Debug)]
enum ClientError {
    Diverged {
        step: &'static str,
        what: &'static str,
        want: String,
        got: String,
    },
    Silent(&'static str),
    Protocol(String),
}

impl fmt::Display for ClientError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Diverged {
                step,
                what,
                want,
                got,
            } => write!(
                f,
                "{step}: {what}: the real run had {want}, this server sent {got}"
            ),
            Self::Silent(step) => write!(f, "{step}: no reply within {WAIT:?}"),
            Self::Protocol(s) => f.write_str(s),
        }
    }
}

fn diverged(step: &'static str, what: &'static str, want: &str, got: &str) -> ClientError {
    ClientError::Diverged {
        step,
        what,
        want: want.to_owned(),
        got: got.to_owned(),
    }
}

fn hex(b: &[u8]) -> String {
    if b.is_empty() {
        return "(nothing)".to_owned();
    }
    b.iter()
        .map(|x| format!("{x:02x}"))
        .collect::<Vec<_>>()
        .join(" ")
}

/// Run `f` again while the system refuses it for want of socket buffers (10055) or says the address is in
/// use (10048), for at most `WAIT`: a machine that opens sockets by the thousand says that now and then,
/// even to a bind of port 0. `Server::start` keeps only the text of the error, so the text is looked at.
fn retrying<T>(mut f: impl FnMut() -> std::io::Result<T>) -> std::io::Result<T> {
    let end = Instant::now() + WAIT;
    loop {
        match f() {
            Err(e)
                if (e.to_string().contains("(os error 10055)")
                    || e.to_string().contains("(os error 10048)"))
                    && Instant::now() < end =>
            {
                std::thread::sleep(Duration::from_millis(5));
            }
            other => return other,
        }
    }
}

fn recv(sock: &UdpSocket, step: &'static str) -> Result<(Vec<u8>, SocketAddr), ClientError> {
    let mut buf = vec![0u8; 4096];
    match recv_within(sock, &mut buf, WAIT) {
        Ok((n, from)) => {
            buf.truncate(n);
            Ok((buf, from))
        }
        Err(_) => Err(ClientError::Silent(step)),
    }
}

/// What a fixture says the client did and the server answered.
struct Script {
    name: String,
    discover: Vec<u8>,
    offer: Vec<u8>,
    request: Vec<u8>,
    ack: Vec<u8>,
    /// The server's TFTP replies per transfer (grouped by the client port they went to), in order.
    transfers: Vec<Vec<Vec<u8>>>,
    /// The boot file: the DATA payloads of the last transfer.
    file: Vec<u8>,
    /// The ERROR the client sent after its size probe, from the run's log line recorded in `source:`.
    abort: (u16, String),
}

fn load(name: &str) -> Script {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../fixtures/hyperv")
        .join(name);
    let fx: Fixture = parse(&fs::read(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display())))
        .unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    let dhcp = |dir: Direction| -> Vec<Vec<u8>> {
        fx.packets
            .iter()
            .filter(|p| p.proto == Proto::Dhcp4 && p.direction == dir)
            .map(|p| p.data.clone())
            .collect()
    };
    let c = dhcp(Direction::ClientToServer);
    let s = dhcp(Direction::ServerToClient);
    assert_eq!((c.len(), s.len()), (2, 2), "DISCOVER, OFFER, REQUEST, ACK");
    let mut ports: Vec<u16> = Vec::new();
    let mut transfers: Vec<Vec<Vec<u8>>> = Vec::new();
    for p in fx.packets.iter().filter(|p| p.proto == Proto::Tftp) {
        assert_eq!(p.direction, Direction::ServerToClient);
        let port = p.dst.port();
        let i = ports.iter().position(|x| *x == port).unwrap_or_else(|| {
            ports.push(port);
            transfers.push(Vec::new());
            ports.len() - 1
        });
        transfers[i].push(p.data.clone());
    }
    let last = transfers.last().expect("a download");
    let file: Vec<u8> = last[1..].iter().flat_map(|d| d[4..].to_vec()).collect();
    let abort = fx
        .meta
        .sources
        .iter()
        .find_map(|s| {
            let rest = s.split("peer sent error ").nth(1)?;
            let rest = rest.split('"').next()?;
            let (code, text) = rest.split_once(' ')?;
            Some((code.parse().ok()?, text.to_owned()))
        })
        .expect("the run's ERROR is recorded in a source line");
    Script {
        name: fx.meta.name.clone(),
        discover: c[0].clone(),
        offer: s[0].clone(),
        request: c[1].clone(),
        ack: s[1].clone(),
        transfers,
        file,
        abort,
    }
}

/// Which client to simulate.
enum Kind {
    /// Real DHCP, reconstructed TFTP.
    Pxe,
    /// SYNTHETIC: the real Gen 2 DHCP packets with options 60 and 93 swapped for HTTP Boot, then HTTP.
    HttpBoot,
}

struct Tree(PathBuf);

impl Drop for Tree {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct Booted {
    offer: Message,
    ack: Message,
    bytes: Vec<u8>,
    log: Arc<PacketLog>,
}

fn options_of(m: &Message) -> String {
    m.options
        .iter()
        .map(|(c, _)| c.to_string())
        .collect::<Vec<_>>()
        .join(",")
}

/// Compare a reply of this server with the real server's reply: the same message type, the same boot file,
/// and the same option 43 (the run-5 failure mode is its absence). Yiaddr and addresses differ by design.
fn check_reply(step: &'static str, real: &Message, got: &Message) -> Result<(), ClientError> {
    let (rt, gt) = (real.message_type(), got.message_type());
    if rt != gt {
        return Err(diverged(
            step,
            "message type",
            &format!("{rt:?}"),
            &format!("{gt:?}"),
        ));
    }
    if real.file != got.file {
        return Err(diverged(
            step,
            "boot file name",
            &String::from_utf8_lossy(&real.file),
            &String::from_utf8_lossy(&got.file),
        ));
    }
    let (r43, g43) = (
        real.options.get(code::VENDOR_SPECIFIC),
        got.options.get(code::VENDOR_SPECIFIC),
    );
    if r43 != g43 {
        return Err(diverged(
            step,
            "option 43",
            &hex(r43.unwrap_or_default()),
            &hex(g43.unwrap_or_default()),
        ));
    }
    Ok(())
}

/// What `start_lab` leaves running.
struct Lab {
    server: RunningServer,
    log: Arc<PacketLog>,
    client: UdpSocket,
    /// Held so the directory outlives the server.
    tree: Tree,
}

/// The server: full DHCP mode, lab pool, the boot file under its fixture name.
fn start_lab(
    file_name: &str,
    arch: u16,
    http_boot: bool,
    pxe_vendor_option: bool,
    serve: &[u8],
) -> Lab {
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let base = std::env::temp_dir().join(format!("pxeserve-sc-{}-{n}", std::process::id()));
    let tree = Tree(base.clone());
    fs::create_dir_all(&base).unwrap();
    fs::write(base.join(file_name), serve).unwrap();
    let root = fs::canonicalize(&base).unwrap();
    let client = retrying(|| UdpSocket::bind("127.0.0.1:0")).unwrap();
    let mut boot_files = BTreeMap::new();
    let mut http_boot_urls = BTreeMap::new();
    if http_boot {
        // The URL names a port nothing listens on; the client goes to the HTTP port the server bound.
        http_boot_urls.insert(16, format!("http://127.0.0.1/{file_name}"));
    }
    if !http_boot {
        boot_files.insert(
            arch,
            BootFile {
                name: file_name.to_owned(),
                path: root.join(file_name),
            },
        );
    }
    let config = Config {
        binds: vec![LOCAL],
        relays: Vec::new(),
        allow_wildcard: false,
        broadcast_listen: false,
        mode: Mode::Dhcp {
            switch: "pxelab".to_owned(),
        },
        switch: Some("pxelab".to_owned()),
        interface: None,
        root,
        log_file: None,
        ports: Ports {
            dhcp: 0,
            dhcp_client: client.local_addr().unwrap().port(),
            dhcp6: 0,
            tftp: 0,
            proxy: 0,
            http: 0,
        },
        boot_files,
        boot_servers: BTreeMap::new(),
        bootp_file: None,
        bootp_addresses: false,
        log_packets: false,
        pxe_vendor_option,
        http_boot_urls,
        ipxe_script: None,
        ipxe_script_url: None,
        limits: Vec::new(),
    };
    let log = Arc::new(PacketLog::new(Arc::new(SystemClock), HexCapture::Off).with_memory());
    let options = ServerOptions {
        pool: Some(PoolConfig {
            first: Ipv4Addr::new(127, 0, 0, 50),
            last: Ipv4Addr::new(127, 0, 0, 59),
            subnet_mask: Ipv4Addr::new(255, 255, 255, 0),
            routers: Vec::new(),
            dns: Vec::new(),
            lease_secs: 3600,
            offer_hold_secs: 60,
        }),
        ..ServerOptions::default()
    };
    let limits = Limits::default()
        .with_rate_burst(10_000)
        .with_rate_per_sec(10_000)
        .with_unaddressed_burst(10_000)
        .with_unaddressed_per_sec(10_000);
    let server: RunningServer =
        retrying(|| Server::start_with(&config, Arc::clone(&log), limits.clone(), &options))
            .expect("server starts");

    Lab {
        server,
        log,
        client,
        tree,
    }
}

/// Play the whole exchange of `script` against a fresh server. `pxe_vendor_option` is `--pxe-vendor-option`.
/// `serve` is the file the server has on disk (normally `script.file`; tests alter it to break things).
fn play(
    script: &Script,
    kind: &Kind,
    pxe_vendor_option: bool,
    serve: &[u8],
) -> Result<Booted, ClientError> {
    let offer_real = Message::decode(&script.offer).unwrap();
    let discover = Message::decode(&script.discover).unwrap();
    let arch = {
        let a = discover.options.get(code::CLIENT_ARCH).expect("option 93");
        u16::from_be_bytes([a[0], a[1]])
    };
    let file_name = String::from_utf8(offer_real.file.clone()).unwrap();

    let Lab {
        server,
        log,
        client,
        tree,
    } = start_lab(
        &file_name,
        arch,
        matches!(kind, Kind::HttpBoot),
        pxe_vendor_option,
        serve,
    );
    let dhcp_addr = server.addrs().dhcp[0];

    // ---- the client's DHCP: the real packets, with the two adjustments named in the file header.
    let tweak = |raw: &[u8]| -> Message {
        let mut m = Message::decode(raw).unwrap();
        m.ciaddr = Ipv4Addr::LOCALHOST;
        if matches!(kind, Kind::HttpBoot) {
            m.options.set(
                code::VENDOR_CLASS,
                b"HTTPClient:Arch:00016:UNDI:003000".to_vec(),
            );
            m.options.set(code::CLIENT_ARCH, vec![0u8, 16]);
        }
        m
    };
    let send = |m: &Message| client.send_to(&m.encode(1500).unwrap(), dhcp_addr).unwrap();
    send(&tweak(&script.discover));
    let (raw, _) = recv(&client, "OFFER")?;
    let offer =
        Message::decode(&raw).map_err(|e| ClientError::Protocol(format!("OFFER: {e:?}")))?;
    match kind {
        Kind::Pxe => check_reply("OFFER", &offer_real, &offer)?,
        Kind::HttpBoot => {
            if offer.options.get(code::BOOTFILE_NAME).is_none() && offer.file.is_empty() {
                return Err(diverged("OFFER", "boot URL", "a URL", "none"));
            }
        }
    }

    let mut request = tweak(&script.request);
    request.options.set_ipv4(code::REQUESTED_IP, offer.yiaddr);
    request.options.set_ipv4(
        code::SERVER_ID,
        offer
            .options
            .get_ipv4(code::SERVER_ID)
            .ok_or_else(|| ClientError::Protocol("OFFER has no server identifier".to_owned()))?,
    );
    send(&request);
    let (raw, _) = recv(&client, "ACK")?;
    let ack = Message::decode(&raw).map_err(|e| ClientError::Protocol(format!("ACK: {e:?}")))?;
    match kind {
        Kind::Pxe => check_reply("ACK", &Message::decode(&script.ack).unwrap(), &ack)?,
        Kind::HttpBoot => {}
    }

    // ---- the transfer.
    let bytes = match kind {
        Kind::Pxe => tftp(script, server.addrs().tftp[0], &file_name)?,
        Kind::HttpBoot => http(&ack, server.addrs().http[0])?,
    };
    drop(server);
    drop(tree);
    Ok(Booted {
        offer,
        ack,
        bytes,
        log,
    })
}

fn rrq(name: &str, options: &[(String, String)]) -> Vec<u8> {
    let mut r = vec![0, 1];
    r.extend_from_slice(name.as_bytes());
    r.push(0);
    r.extend_from_slice(b"octet\0");
    for (k, v) in options {
        r.extend_from_slice(k.as_bytes());
        r.push(0);
        r.extend_from_slice(v.as_bytes());
        r.push(0);
    }
    r
}

fn oack_options(oack: &[u8]) -> Vec<(String, String)> {
    assert_eq!(&oack[..2], &[0, 6], "an OACK");
    let parts: Vec<&[u8]> = oack[2..].split(|b| *b == 0).collect();
    parts
        .chunks(2)
        .filter(|c| c.len() == 2)
        .map(|c| {
            (
                String::from_utf8_lossy(c[0]).into_owned(),
                String::from_utf8_lossy(c[1]).into_owned(),
            )
        })
        .collect()
}

/// The TFTP half. Each transfer the real run made is requested again with the options its OACK names; a
/// request that asked `tsize` is a probe (the size must be the file's, then the ERROR the run recorded); the
/// other downloads the file, honouring the negotiated block size and window.
fn tftp(script: &Script, server: SocketAddr, name: &str) -> Result<Vec<u8>, ClientError> {
    let mut downloaded = None;
    for real in &script.transfers {
        let opts: Vec<(String, String)> = oack_options(&real[0])
            .into_iter()
            .map(|(k, v)| {
                if k == "tsize" {
                    (k, "0".to_owned())
                } else {
                    (k, v)
                }
            })
            .collect();
        let sock = retrying(|| UdpSocket::bind("127.0.0.1:0")).unwrap();
        sock.send_to(&rrq(name, &opts), server).unwrap();
        let (oack, from) = recv(&sock, "TFTP OACK")?;
        if oack != real[0] {
            return Err(diverged("TFTP OACK", "bytes", &hex(&real[0]), &hex(&oack)));
        }
        if opts.iter().any(|(k, _)| k == "tsize") {
            // The probe: the OACK carried the size (equal to the real one, checked above); abort.
            let mut e = vec![0, 5, 0, u8::try_from(script.abort.0).unwrap()];
            e.extend_from_slice(script.abort.1.as_bytes());
            e.push(0);
            sock.send_to(&e, from).unwrap();
            continue;
        }
        let blksize: usize = opts
            .iter()
            .find(|(k, _)| k == "blksize")
            .map_or(512, |(_, v)| v.parse().unwrap());
        let window: usize = opts
            .iter()
            .find(|(k, _)| k == "windowsize")
            .map_or(1, |(_, v)| v.parse().unwrap());
        let ack = |b: u16| {
            let mut p = vec![0, 4];
            p.extend_from_slice(&b.to_be_bytes());
            p
        };
        sock.send_to(&ack(0), from).unwrap();
        let mut got = Vec::new();
        let (mut expect, mut in_window) = (1u16, 0usize);
        let mut index = 1;
        loop {
            let (d, _) = recv(&sock, "TFTP DATA")?;
            if d.len() < 4 || d[..2] != [0, 3] {
                return Err(ClientError::Protocol(format!(
                    "TFTP: not DATA: {}",
                    hex(&d)
                )));
            }
            if u16::from_be_bytes([d[2], d[3]]) != expect {
                return Err(ClientError::Protocol(format!(
                    "TFTP: block {expect} out of order"
                )));
            }
            if let Some(r) = real.get(index) {
                if &d != r {
                    return Err(diverged("TFTP DATA", "bytes", &hex(r), &hex(&d)));
                }
            } else {
                return Err(ClientError::Protocol(
                    "TFTP: more DATA than the real run".into(),
                ));
            }
            index += 1;
            let short = d.len() - 4 < blksize;
            got.extend_from_slice(&d[4..]);
            in_window += 1;
            if short || in_window == window {
                sock.send_to(&ack(expect), from).unwrap();
                in_window = 0;
            }
            if short {
                break;
            }
            expect = expect.wrapping_add(1);
        }
        downloaded = Some(got);
    }
    downloaded.ok_or_else(|| ClientError::Protocol("no transfer downloaded the file".into()))
}

/// SYNTHETIC HTTP Boot: GET the path of the URL in the ACK from the server's bound HTTP port.
fn http(ack: &Message, server: SocketAddr) -> Result<Vec<u8>, ClientError> {
    let url = ack
        .options
        .get(code::BOOTFILE_NAME)
        .map(<[u8]>::to_vec)
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| ack.file.clone());
    let url = String::from_utf8_lossy(&url).into_owned();
    let path = url
        .strip_prefix("http://")
        .and_then(|r| r.find('/').map(|i| r[i..].to_owned()))
        .ok_or_else(|| ClientError::Protocol(format!("not an http URL: {url}")))?;
    let mut s = TcpStream::connect(server).map_err(|e| ClientError::Protocol(e.to_string()))?;
    s.set_read_timeout(Some(WAIT)).unwrap();
    s.write_all(
        format!("GET {path} HTTP/1.1\r\nHost: {server}\r\nConnection: close\r\n\r\n").as_bytes(),
    )
    .unwrap();
    let mut all = Vec::new();
    s.read_to_end(&mut all)
        .map_err(|e| ClientError::Protocol(e.to_string()))?;
    let split = all
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| ClientError::Protocol("no HTTP head".into()))?;
    let head = String::from_utf8_lossy(&all[..split]).into_owned();
    if !head.starts_with("HTTP/1.1 200") {
        return Err(ClientError::Protocol(format!(
            "HTTP: {}",
            head.lines().next().unwrap_or("")
        )));
    }
    Ok(all[split + 4..].to_vec())
}

// ============================================================================== the tests

#[test]
fn the_scripts_are_the_real_fixtures() {
    // A guard on the inputs: the real Gen 1 and Gen 2 files, the file sizes of the runs, the real option 43.
    let g1 = load("gen1-legacy-pxe.fixture");
    let g2 = load("gen2-pxe.fixture");
    assert_eq!((g1.file.len(), g2.file.len()), (121, 1536));
    assert_eq!(g1.transfers.len(), 2);
    assert_eq!(g2.transfers.len(), 2);
    assert_eq!(g1.abort, (0, "TFTP Aborted".to_owned()));
    assert_eq!(g2.abort, (8, "User aborted the transfer".to_owned()));
    for s in [&g1, &g2] {
        let offer = Message::decode(&s.offer).unwrap();
        assert_eq!(
            offer.options.get(code::VENDOR_SPECIFIC),
            Some(&OPT43[..]),
            "{}",
            s.name
        );
    }
}

fn boots(name: &str) -> Booted {
    let script = load(name);
    let booted =
        play(&script, &Kind::Pxe, true, &script.file).unwrap_or_else(|e| panic!("{name}: {e}"));
    assert_eq!(booted.bytes, script.file, "{name}: downloaded bytes");
    assert_eq!(booted.offer.message_type(), Some(MessageType::Offer));
    assert_eq!(booted.ack.message_type(), Some(MessageType::Ack));
    booted
}

#[test]
fn bios_pxe_from_the_real_gen1_fixture_runs_the_full_exchange_and_downloads_the_file() {
    let b = boots("gen1-legacy-pxe.fixture");
    assert_eq!(b.bytes.len(), 121);
    assert!(
        b.log
            .lines()
            .iter()
            .any(|l| l.contains("pxekit-nbp-bios.bin (121 bytes)"))
    );
}

#[test]
fn uefi_pxe_from_the_real_gen2_fixture_runs_the_full_exchange_and_downloads_the_file() {
    let b = boots("gen2-pxe.fixture");
    assert_eq!(b.bytes.len(), 1536);
    // Windowsize 4: both blocks of the run came back to back and the log says the whole file was served.
    assert!(
        b.log
            .lines()
            .iter()
            .any(|l| l.contains("pxekit-nbp-uefi.efi (1536 bytes)"))
    );
}

#[test]
fn without_pxe_vendor_option_the_client_sees_no_option_43_and_reports_it() {
    for name in ["gen1-legacy-pxe.fixture", "gen2-pxe.fixture"] {
        let script = load(name);
        let err = play(&script, &Kind::Pxe, false, &script.file)
            .err()
            .expect("must diverge");
        match err {
            ClientError::Diverged {
                step,
                what,
                want,
                got,
            } => {
                assert_eq!((step, what), ("OFFER", "option 43"), "{name}");
                assert_eq!(want, hex(&OPT43), "{name}");
                assert_eq!(got, "(nothing)", "{name}");
            }
            other => panic!("{name}: {other}"),
        }
    }
}

#[test]
fn a_truncated_boot_file_does_not_pass_as_the_real_one() {
    // The server has one octet less than the real run served: the real OACK/DATA no longer match.
    for name in ["gen1-legacy-pxe.fixture", "gen2-pxe.fixture"] {
        let script = load(name);
        let short = &script.file[..script.file.len() - 1];
        let err = play(&script, &Kind::Pxe, true, short)
            .err()
            .expect("must diverge");
        assert!(
            matches!(&err, ClientError::Diverged { step, .. } if step.starts_with("TFTP")),
            "{name}: {err}"
        );
    }
}

/// SYNTHETIC: there is no real HTTP Boot capture (Hyper-V Gen 2 did not attempt it, `hv.gen2.http` run 8).
#[test]
fn synthetic_uefi_http_boot_gets_the_url_in_full_dhcp_mode_and_downloads_the_file() {
    let script = load("gen2-pxe.fixture");
    let b = play(&script, &Kind::HttpBoot, false, &script.file).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(b.bytes, script.file);
    let url = format!(
        "http://127.0.0.1/{}",
        String::from_utf8(Message::decode(&script.offer).unwrap().file).unwrap()
    );
    let named = b
        .ack
        .options
        .get(code::BOOTFILE_NAME)
        .map_or_else(|| b.ack.file.clone(), <[u8]>::to_vec);
    assert_eq!(
        String::from_utf8_lossy(&named),
        url,
        "{}",
        options_of(&b.ack)
    );
    assert!(
        b.log
            .lines()
            .iter()
            .any(|l| l.contains("proto=http") && l.contains("decision=served"))
    );
}
