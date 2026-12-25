//! Loopback tests for the `DHCPv6` boot-options responder of `pxeserve`: a real server bound to
//! `[::1]` with OS-chosen ports, driven by `pxekit-dhcp` v6 encoders and plain std sockets. A
//! host that cannot bind `[::1]` skips every test with a message on stderr.
//!
//! Without `interface` the responder joins no multicast group, so the datagrams of the first
//! tests are unicast. The `multicast_*` tests join `ff02::1:2` on an interface index and skip with
//! a message on stderr when the host will not loop the group back. On Windows they use `[::1]` and
//! loopback (index 1, unless `PXESERVE_TEST_IFINDEX` says otherwise). Linux loopback carries no
//! multicast, so there they bind a link-local address found in `/proc/net/if_inet6`
//! (`PXESERVE_TEST_IFINDEX` picks the interface). `PXESERVE_TEST_LINKLOCAL=<fe80 address>@<index>`
//! names the link-local address instead, and on Windows turns on the link-local bind test. The
//! test of two bind addresses also needs a global or unique-local address on that interface.
//! Real Hyper-V IPv6 behaviour is not exercised and stays unverified.

use std::collections::BTreeMap;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6, UdpSocket};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use pxekit_dhcp::pxe::Arch;
use pxekit_dhcp::v6::MessageArchExt;
use pxekit_dhcp::v6::relay::{RelayKind, RelayLayer, decode_relay, wrap};
use pxekit_dhcp::v6::{Message, MessageType, Opt, code};
use pxeserve::config::{BootFile, Config, Mode, Ports};
use pxeserve::limits::{Limits, SystemClock};
use pxeserve::logging::{HexCapture, PacketLog};
use pxeserve::server::{RunningServer, Server, ServerOptions};
use pxeserve::udp::recv_within;

const LOCAL6: IpAddr = IpAddr::V6(Ipv6Addr::LOCALHOST);
const WAIT: Duration = Duration::from_secs(20);
const QUIET: Duration = Duration::from_millis(400);

static COUNTER: AtomicUsize = AtomicUsize::new(0);

/// A scratch root with the two boot files the config names.
struct Tree(PathBuf);

impl Tree {
    fn new() -> Self {
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let base = std::env::temp_dir().join(format!("pxeserve-d6-{}-{n}", std::process::id()));
        fs::create_dir_all(base.join("boot")).unwrap();
        fs::write(base.join("boot").join("bootx64.efi"), b"UEFI-NBP").unwrap();
        Self(base)
    }

    fn config(&self, binds: Vec<IpAddr>) -> Config {
        let root = fs::canonicalize(&self.0).unwrap();
        let mut boot_files = BTreeMap::new();
        boot_files.insert(
            7,
            BootFile {
                name: "boot\\bootx64.efi".to_owned(),
                path: root.join("boot").join("bootx64.efi"),
            },
        );
        let mut http_boot_urls = BTreeMap::new();
        http_boot_urls.insert(16, "http://[::1]/boot/bootx64.efi".to_owned());
        Config {
            binds,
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
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn ipv6_loopback_works() -> bool {
    let ok = UdpSocket::bind("[::1]:0").is_ok();
    if !ok {
        eprintln!("SKIP: cannot bind [::1] on this host; DHCPv6 loopback test not run");
    }
    ok
}

fn roomy() -> Limits {
    Limits::default()
        .with_rate_burst(10_000)
        .with_rate_per_sec(10_000)
        .with_unaddressed_burst(10_000)
        .with_unaddressed_per_sec(10_000)
}

struct Rig {
    server: RunningServer,
    log: Arc<PacketLog>,
    client: UdpSocket,
    /// Stands for a relay agent's port 547.
    relay: UdpSocket,
    target: SocketAddr,
    _tree: Tree,
}

fn rig(limits: Limits) -> Option<Rig> {
    rig_configured(limits, |_| {})
}

fn rig_configured(limits: Limits, change: impl FnOnce(&mut Config)) -> Option<Rig> {
    if !ipv6_loopback_works() {
        return None;
    }
    let tree = Tree::new();
    let client = UdpSocket::bind("[::1]:0").unwrap();
    let relay = UdpSocket::bind("[::1]:0").unwrap();
    let options = ServerOptions {
        dhcp6_client_port: client.local_addr().unwrap().port(),
        dhcp6_relay_port: relay.local_addr().unwrap().port(),
        ..ServerOptions::default()
    };
    let log = Arc::new(PacketLog::new(Arc::new(SystemClock), HexCapture::Off).with_memory());
    let mut config = tree.config(vec![LOCAL6]);
    change(&mut config);
    let server =
        Server::start_with(&config, Arc::clone(&log), limits, &options).expect("server starts");
    let target = server.addrs().dhcp6[0];
    Some(Rig {
        server,
        log,
        client,
        relay,
        target,
        _tree: tree,
    })
}

fn info_request(xid: [u8; 3], archs: &[u16], oro: &[u16]) -> Message {
    let mut m = Message::new(MessageType::InformationRequest, xid);
    m.set(code::CLIENTID, vec![0, 3, 0, 1, 2, 2, 2, 2, 2, 2]);
    if !oro.is_empty() {
        m.set_oro(oro);
    }
    if !archs.is_empty() {
        let a: Vec<Arch> = archs.iter().map(|&n| Arch(n)).collect();
        m.set_client_arch(&a);
    }
    m
}

impl Rig {
    fn send(&self, bytes: &[u8]) {
        self.client.send_to(bytes, self.target).unwrap();
    }

    /// A reply that has to come. [`Self::recv`] gives up after [`QUIET`], which is for showing
    /// that nothing is sent and is too short for a loaded machine.
    fn reply(&self) -> Message {
        let end = Instant::now() + WAIT;
        loop {
            if let Some(m) = self.recv() {
                return m;
            }
            assert!(
                Instant::now() < end,
                "no reply; log: {:#?}",
                self.log.lines()
            );
        }
    }

    fn recv(&self) -> Option<Message> {
        let mut buf = vec![0u8; 70_000];
        let end = Instant::now() + WAIT;
        loop {
            match recv_within(&self.client, &mut buf, QUIET) {
                Ok((n, from)) => {
                    assert_eq!(from, self.target, "reply comes from the bound address");
                    return Some(Message::decode(&buf[..n]).expect("reply decodes"));
                }
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                    ) =>
                {
                    return None;
                }
                // Windows reports an earlier ICMP error on a UDP socket as a reset.
                Err(_) if Instant::now() < end => {}
                Err(e) => panic!("recv: {e}"),
            }
        }
    }

    fn has_line(&self, pred: impl Fn(&str) -> bool) -> bool {
        self.log.lines().iter().any(|l| pred(l))
    }

    fn wait_line(&self, what: &str, pred: impl Fn(&str) -> bool) -> String {
        let end = Instant::now() + WAIT;
        loop {
            if let Some(l) = self.log.lines().into_iter().find(|l| pred(l)) {
                return l;
            }
            assert!(
                Instant::now() < end,
                "no log line for {what}; log:\n{}",
                self.log.lines().join("\n")
            );
            std::thread::sleep(Duration::from_millis(5));
        }
    }
}

fn url_of(m: &Message) -> Option<String> {
    m.get(code::BOOTFILE_URL)
        .map(|v| String::from_utf8(v.to_vec()).unwrap())
}

#[test]
fn information_request_gets_the_boot_file_url_per_architecture() {
    let Some(r) = rig(roomy()) else { return };
    r.send(
        &info_request([1, 2, 3], &[7], &[code::BOOTFILE_URL])
            .encode()
            .unwrap(),
    );
    let reply = r.reply();
    assert_eq!(reply.msg_type, MessageType::Reply);
    assert_eq!(reply.xid, [1, 2, 3]);
    assert!(reply.server_id().is_some());
    assert_eq!(reply.client_id(), Some(&[0, 3, 0, 1, 2, 2, 2, 2, 2, 2][..]));
    assert_eq!(
        url_of(&reply).as_deref(),
        Some("tftp://[::1]/boot/bootx64.efi")
    );

    r.send(
        &info_request([4, 5, 6], &[16], &[code::BOOTFILE_URL])
            .encode()
            .unwrap(),
    );
    let reply = r.reply();
    assert_eq!(
        url_of(&reply).as_deref(),
        Some("http://[::1]/boot/bootx64.efi")
    );

    let line = r.wait_line("tftp decision", |l| {
        l.contains("proto=dhcp6") && l.contains("tftp://[::1]/boot/bootx64.efi")
    });
    assert!(
        line.contains("decision=offered")
            && line.contains("arch=\"7\"")
            && line.contains("xid=0x00010203"),
        "{line}"
    );
    let line = r.wait_line("http decision", |l| {
        l.contains("proto=dhcp6") && l.contains("http://[::1]/boot")
    });
    assert!(line.contains("arch=\"16\""), "{line}");
}

#[test]
fn no_url_unless_requested_or_for_an_unconfigured_architecture() {
    let Some(r) = rig(roomy()) else { return };
    // Boot options are only sent when the Option Request option asks for them.
    r.send(&info_request([1, 1, 1], &[7], &[]).encode().unwrap());
    let reply = r.reply();
    assert_eq!(url_of(&reply), None);
    // An architecture with no configured file gets a reply without a URL.
    r.send(
        &info_request([2, 2, 2], &[9], &[code::BOOTFILE_URL])
            .encode()
            .unwrap(),
    );
    assert_eq!(url_of(&r.reply()), None);
}

#[test]
fn solicit_is_advertised_without_addresses() {
    let Some(r) = rig(roomy()) else { return };
    let mut m = Message::new(MessageType::Solicit, [9, 9, 9]);
    m.set(code::CLIENTID, vec![0, 3, 0, 1, 2, 2, 2, 2, 2, 2]);
    m.set_oro(&[code::BOOTFILE_URL]);
    m.set_client_arch(&[Arch(7)]);
    r.send(&m.encode().unwrap());
    let reply = r.reply();
    assert_eq!(reply.msg_type, MessageType::Advertise);
    assert!(url_of(&reply).is_some());
    assert_eq!(reply.ia_nas().len(), 0);
}

/// Datagrams one dropped line stands for.
fn drops_in(line: &str) -> u64 {
    line.split_once(" more dropped: ").map_or(1, |(head, _)| {
        let n = head.rsplit('"').next().unwrap_or("");
        n.parse().expect("a count")
    })
}

#[test]
fn hostile_datagrams_are_dropped_and_logged_and_the_server_keeps_answering() {
    let Some(r) = rig(roomy()) else { return };
    let good = info_request([7, 7, 7], &[7], &[code::BOOTFILE_URL])
        .encode()
        .unwrap();

    // Garbage and every prefix shorter than a header.
    r.send(&[]);
    r.send(&[0xff; 3]);
    r.send(&good[..3]);
    // A truncated option.
    r.send(&good[..good.len() - 1]);
    // Oversize datagram.
    r.send(&vec![11u8; 1501]);
    // A Client Identifier over 130 octets: the sweep's reflection case.
    let mut big = Message::new(MessageType::InformationRequest, [8, 8, 8]);
    big.options.push(Opt::new(code::CLIENTID, vec![1u8; 131]));
    big.set_oro(&[code::BOOTFILE_URL]);
    r.send(&big.encode().unwrap());
    // An Information-request with an IA_NA is not a stateless query.
    let mut ia = info_request([6, 6, 6], &[7], &[code::BOOTFILE_URL]);
    ia.options.push(Opt::new(code::IA_NA, vec![0; 12]));
    r.send(&ia.encode().unwrap());
    // A server-only message type and a Reply sent to a server.
    r.send(
        &Message::new(MessageType::Reply, [1, 0, 1])
            .encode()
            .unwrap(),
    );
    // Information-request addressed to some other server.
    let mut other = info_request([5, 5, 5], &[7], &[code::BOOTFILE_URL]);
    other.set(code::SERVERID, vec![0, 2, 9, 9, 9, 9, 1]);
    r.send(&other.encode().unwrap());

    assert!(r.recv().is_none(), "hostile input drew a reply");
    r.wait_line("oversize drop", |l| {
        l.contains("oversize datagram (1501 bytes)")
    });
    r.wait_line("malformed drop", |l| l.contains("malformed"));
    // Repeats are summed into one line; report what is still being counted.
    r.log.flush_all();
    let dropped: u64 = r
        .log
        .lines()
        .iter()
        .filter(|l| l.contains("proto=dhcp6") && l.contains("decision=dropped"))
        .map(|l| drops_in(l))
        .sum();
    assert!(
        dropped >= 8,
        "{dropped} drops logged:\n{}",
        r.log.lines().join("\n")
    );
    assert!(
        !r.has_line(|l| l.contains("offered")),
        "something was offered"
    );

    // Still alive.
    r.send(&good);
    assert_eq!(
        url_of(&r.reply()).as_deref(),
        Some("tftp://[::1]/boot/bootx64.efi")
    );
}

#[test]
fn rate_limit_applies_per_source() {
    let Some(r) = rig(Limits::default().with_rate_burst(2).with_rate_per_sec(1)) else {
        return;
    };
    let good = info_request([3, 3, 3], &[7], &[code::BOOTFILE_URL])
        .encode()
        .unwrap();
    for _ in 0..6 {
        r.send(&good);
    }
    r.wait_line("rate limit", |l| {
        l.contains("proto=dhcp6") && l.contains("rate limited")
    });
    let mut replies = 0;
    while r.recv().is_some() {
        replies += 1;
    }
    assert!((1..6).contains(&replies), "{replies} replies to 6 requests");
}

/// A server whose `DHCPv6` port is below every system's dynamic range, so that no bind to port 0
/// (a parallel test's, or another program's) can be given it once the server has let it go. A
/// port that is in use or reserved fails the start, and the next one is tried.
fn server_on_a_port_of_its_own() -> (RunningServer, Tree) {
    let tree = Tree::new();
    let mut config = tree.config(vec![LOCAL6]);
    // Two runs of this binary at once start their search at different places.
    let first = 20_000 + u16::try_from(std::process::id() % 10_000).unwrap();
    let mut refused = String::new();
    for port in first..first + 100 {
        config.ports.dhcp6 = port;
        let log = Arc::new(PacketLog::new(Arc::new(SystemClock), HexCapture::Off).with_memory());
        match Server::start(&config, log, roomy()) {
            Ok(server) => return (server, tree),
            Err(e) => refused = e.to_string(),
        }
    }
    panic!("no port from {first} on could be served: {refused}");
}

#[test]
fn shutdown_joins_the_responder_and_frees_the_port() {
    if !ipv6_loopback_works() {
        return;
    }
    let (server, _tree) = server_on_a_port_of_its_own();
    let target = server.addrs().dhcp6[0];
    let started = Instant::now();
    let report = server.shutdown();
    assert_eq!(report.detached, 0, "{report:?}");
    assert!(
        report.joined >= 3,
        "dhcp6, tftp and http threads: {report:?}"
    );
    assert!(started.elapsed() < Duration::from_secs(5));
    // The socket is closed: the same port binds again.
    UdpSocket::bind(target).expect("port is free after shutdown");
}

#[test]
fn ipv4_only_binds_start_no_dhcpv6_responder() {
    let tree = Tree::new();
    let log = Arc::new(PacketLog::new(Arc::new(SystemClock), HexCapture::Off).with_memory());
    let cfg = tree.config(vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]);
    let server = Server::start(&cfg, log, roomy()).expect("starts");
    assert_eq!(server.addrs().dhcp6.len(), 0);
    assert!(!server.notes().iter().any(|n| n.contains("DHCPv6")));
    let _ = server.shutdown();
}

#[test]
fn startup_notes_state_the_multicast_gap() {
    let Some(r) = rig(roomy()) else { return };
    assert!(
        r.server
            .notes()
            .iter()
            .any(|n| n.contains("ff02::1:2") && n.contains("unicast only")),
        "{:?}",
        r.server.notes()
    );
}

/// `All_DHCP_Relay_Agents_and_Servers`, written out here on purpose: RFC 9915 section 7.1.
const GROUP: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 1, 2);

fn env_ifindex() -> Option<u32> {
    std::env::var("PXESERVE_TEST_IFINDEX")
        .ok()
        .and_then(|v| v.parse().ok())
}

/// `PXESERVE_TEST_LINKLOCAL=<fe80 address>@<ifIndex>`.
fn env_link_local() -> Option<(Ipv6Addr, u32)> {
    let spec = std::env::var("PXESERVE_TEST_LINKLOCAL").ok()?;
    let parsed = spec
        .split_once('@')
        .and_then(|(a, i)| Some((a.parse::<Ipv6Addr>().ok()?, i.parse::<u32>().ok()?)));
    Some(parsed.expect("PXESERVE_TEST_LINKLOCAL is <fe80 address>@<ifIndex>"))
}

/// The usable addresses of this host and their interface indexes, as Linux lists them; empty
/// elsewhere.
fn if_inet6() -> Vec<(Ipv6Addr, u32)> {
    let table = fs::read_to_string("/proc/net/if_inet6").unwrap_or_default();
    table
        .lines()
        .filter_map(|line| {
            let f: Vec<&str> = line.split_whitespace().collect();
            let ip = Ipv6Addr::from(u128::from_str_radix(f.first()?, 16).ok()?);
            let index = u32::from_str_radix(f.get(1)?, 16).ok()?;
            // Tentative (0x40) and failed (0x08) addresses cannot be bound.
            let flags = u8::from_str_radix(f.get(4)?, 16).ok()?;
            (flags & 0x48 == 0).then_some((ip, index))
        })
        .collect()
}

/// The link-local addresses the multicast tests may use.
fn link_locals() -> Vec<(Ipv6Addr, u32)> {
    if let Some(named) = env_link_local() {
        return vec![named];
    }
    let mut found = if_inet6();
    found.retain(|&(ip, index)| {
        ip.is_unicast_link_local() && env_ifindex().is_none_or(|want| want == index)
    });
    found
}

/// Whether a datagram sent to [`GROUP`] on `index` from `from` reaches a plain socket that joined
/// it: one bound to `from` on Windows, to the group elsewhere. When it does not, the server cannot
/// be expected to hear it either.
fn group_loops_back(from: Ipv6Addr, index: u32) -> bool {
    let scope = if from.is_unicast_link_local() {
        index
    } else {
        0
    };
    let bind = if cfg!(windows) {
        SocketAddrV6::new(from, 0, 0, scope)
    } else {
        SocketAddrV6::new(GROUP, 0, 0, index)
    };
    let Ok(rx) = UdpSocket::bind(bind) else {
        return false;
    };
    if rx.join_multicast_v6(&GROUP, index).is_err() {
        return false;
    }
    let port = rx.local_addr().unwrap().port();
    let Ok(tx) = UdpSocket::bind(SocketAddrV6::new(from, 0, 0, scope)) else {
        return false;
    };
    let dst = SocketAddrV6::new(GROUP, port, 0, index);
    tx.send_to(b"probe", dst).is_ok() && recv_within(&rx, &mut [0u8; 16], QUIET).is_ok()
}

/// The bind address, its scope id and the interface index for a multicast test, or `None` with a
/// message saying why it cannot run.
fn multicast_path() -> Option<(Ipv6Addr, u32, u32)> {
    let paths = if cfg!(windows) {
        vec![(Ipv6Addr::LOCALHOST, 0, env_ifindex().unwrap_or(1))]
    } else {
        link_locals().into_iter().map(|(a, i)| (a, i, i)).collect()
    };
    let path = paths
        .into_iter()
        .find(|&(ip, _, index)| group_loops_back(ip, index));
    if path.is_none() {
        eprintln!(
            "SKIP: this host does not loop ff02::1:2 back (set PXESERVE_TEST_IFINDEX; Linux needs \
             an up, multicast-capable interface with a link-local address); DHCPv6 multicast test \
             not run"
        );
    }
    path
}

/// A server on `binds` with `interface`, and a client socket on `from` (scope id `scope`).
fn mc_server_on(
    binds: Vec<IpAddr>,
    (from, scope): (Ipv6Addr, u32),
    interface: Option<u32>,
    limits: Limits,
    dhcp6_port: u16,
) -> (RunningServer, UdpSocket, Tree) {
    let tree = Tree::new();
    let client = UdpSocket::bind(SocketAddrV6::new(from, 0, 0, scope)).unwrap();
    let options = ServerOptions {
        dhcp6_client_port: client.local_addr().unwrap().port(),
        ..ServerOptions::default()
    };
    let mut config = tree.config(binds);
    config.interface = interface;
    config.ports.dhcp6 = dhcp6_port;
    let log = Arc::new(PacketLog::new(Arc::new(SystemClock), HexCapture::Off).with_memory());
    let server = Server::start_with(&config, log, limits, &options).expect("server starts");
    (server, client, tree)
}

/// A server on `bind` (scope id `scope`) with `interface`, and a client socket on the same address.
fn mc_server(
    bind: Ipv6Addr,
    scope: u32,
    interface: Option<u32>,
) -> (RunningServer, UdpSocket, Tree) {
    mc_server_on(vec![IpAddr::V6(bind)], (bind, scope), interface, roomy(), 0)
}

fn mc_request() -> Vec<u8> {
    info_request([0xab, 0xcd, 0xef], &[7], &[code::BOOTFILE_URL])
        .encode()
        .unwrap()
}

/// Send an Information-request to the group on `index` and return the reply and its source, if one
/// comes.
fn ask_group(
    server: &RunningServer,
    client: &UdpSocket,
    index: u32,
) -> Option<(Message, SocketAddr)> {
    let port = server.addrs().dhcp6[0].port();
    client
        .send_to(&mc_request(), SocketAddrV6::new(GROUP, port, 0, index))
        .unwrap();
    let mut buf = vec![0u8; 2000];
    for _ in 0..3 {
        match recv_within(client, &mut buf, QUIET) {
            Ok((n, from)) => {
                return Some((Message::decode(&buf[..n]).expect("reply decodes"), from));
            }
            // Windows reports an earlier ICMP error on a UDP socket as a reset.
            Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => {}
            Err(_) => return None,
        }
    }
    None
}

#[test]
fn multicast_information_request_is_answered_only_when_the_group_is_joined() {
    let Some((bind, scope, index)) = multicast_path() else {
        return;
    };
    // With the interface: the group is joined and the request to ff02::1:2 is answered.
    let (server, client, _tree) = mc_server(bind, scope, Some(index));
    assert!(
        server
            .notes()
            .iter()
            .any(|n| n.contains("joined ff02::1:2") && n.contains(&format!("index {index}"))),
        "{:?}",
        server.notes()
    );
    assert!(!server.notes().iter().any(|n| n.contains("unicast only")));
    // Ask again if need be: one wait is QUIET, which a loaded machine can overrun.
    let (reply, from) = (0..50)
        .find_map(|_| ask_group(&server, &client, index))
        .expect("a reply to the multicast request");
    assert_eq!(
        from,
        server.addrs().dhcp6[0],
        "reply from the bound address"
    );
    assert_eq!(reply.msg_type, MessageType::Reply);
    assert_eq!(reply.xid, [0xab, 0xcd, 0xef]);
    assert_eq!(
        url_of(&reply),
        Some(format!("tftp://[{bind}]/boot/bootx64.efi"))
    );
    assert_eq!(server.shutdown().detached, 0);

    // Control: without the interface nothing is joined, a datagram to the group is not heard, and
    // the startup note says so. This is what makes the assertion above able to fail. A link-local
    // address cannot be bound without the interface, so elsewhere the server is on `[::1]`.
    let control = if cfg!(windows) {
        bind
    } else {
        Ipv6Addr::LOCALHOST
    };
    let (server, _, _tree) = mc_server(control, 0, None);
    assert!(server.notes().iter().any(|n| n.contains("unicast only")));
    assert!(ask_group(&server, &client, index).is_none());
}

#[test]
fn multicast_and_unicast_requests_spend_from_one_rate_bucket() {
    let Some((bind, scope, index)) = multicast_path() else {
        return;
    };
    let limits = roomy().with_rate_burst(1).with_rate_per_sec(1);
    let (server, client, _tree) = mc_server_on(
        vec![IpAddr::V6(bind)],
        (bind, scope),
        Some(index),
        limits,
        0,
    );
    client
        .send_to(&mc_request(), server.addrs().dhcp6[0])
        .unwrap();
    let mut buf = vec![0u8; 2000];
    recv_within(&client, &mut buf, QUIET).expect("the one request the bucket holds");
    assert!(ask_group(&server, &client, index).is_none());
    assert!(
        server
            .log()
            .lines()
            .iter()
            .any(|l| l.contains("rate limited")),
        "{:?}",
        server.log().lines()
    );
}

#[test]
fn multicast_with_two_binds_on_one_port_is_answered_from_the_routable_one() {
    let Some((link, scope, index)) = multicast_path() else {
        return;
    };
    let routable = if_inet6()
        .into_iter()
        .find(|&(ip, i)| i == index && !ip.is_unicast_link_local() && !ip.is_loopback());
    let (Some((routable, _)), true) = (routable, link.is_unicast_link_local()) else {
        eprintln!(
            "SKIP: interface {index} has no global or unique-local address beside a link-local \
             one; two-bind multicast test not run"
        );
        return;
    };
    // Both binds need the same port, as they have in production.
    let port = UdpSocket::bind("[::]:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let (server, client, _tree) = mc_server_on(
        vec![IpAddr::V6(link), IpAddr::V6(routable)],
        (link, scope),
        Some(index),
        roomy(),
        port,
    );
    let (reply, from) = ask_group(&server, &client, index).expect("a multicast reply");
    assert_eq!(from, server.addrs().dhcp6[1]);
    assert_eq!(
        url_of(&reply),
        Some(format!("tftp://[{routable}]/boot/bootx64.efi"))
    );
    assert!(
        ask_group(&server, &client, index).is_some(),
        "and again, from one responder"
    );
}

#[test]
fn a_join_that_the_host_refuses_stops_startup_and_names_the_key() {
    let tree = Tree::new();
    let mut config = tree.config(vec![LOCAL6]);
    // No host has two billion interfaces.
    config.interface = Some(2_000_000_000);
    let log = Arc::new(PacketLog::new(Arc::new(SystemClock), HexCapture::Off).with_memory());
    match Server::start_with(&config, log, roomy(), &ServerOptions::default()) {
        Err(e) => {
            let m = e.to_string();
            assert!(
                m.contains("`interface`") && m.contains("ff02::1:2") && m.contains("2000000000"),
                "{m}"
            );
        }
        Ok(_) => eprintln!("SKIP: this host joined a group on a nonexistent interface index"),
    }
}

#[test]
fn link_local_bind_takes_its_scope_id_from_the_interface() {
    let Some(&(addr, index)) = link_locals().first() else {
        eprintln!(
            "SKIP: set PXESERVE_TEST_LINKLOCAL=<fe80 address>@<ifIndex> to bind a link-local \
             address; link-local bind test not run"
        );
        return;
    };
    assert!(addr.is_unicast_link_local(), "{addr} is not in fe80::/10");
    let (server, client, _tree) = mc_server(addr, index, Some(index));
    let bound = server.addrs().dhcp6[0];
    assert_eq!(bound.ip(), IpAddr::V6(addr));
    assert!(
        matches!(bound, SocketAddr::V6(v) if v.scope_id() == index),
        "{bound}"
    );
    // Unicast to the scoped address.
    client
        .send_to(
            &info_request([1, 1, 1], &[7], &[code::BOOTFILE_URL])
                .encode()
                .unwrap(),
            bound,
        )
        .unwrap();
    let mut buf = vec![0u8; 2000];
    let (n, _) = recv_within(&client, &mut buf, WAIT).expect("a unicast reply");
    assert_eq!(
        Message::decode(&buf[..n]).unwrap().msg_type,
        MessageType::Reply
    );
    // And to the group, when this host loops it back.
    if group_loops_back(addr, index) {
        let (reply, from) = ask_group(&server, &client, index).expect("a multicast reply");
        assert_eq!(from, bound);
        assert_eq!(reply.msg_type, MessageType::Reply);
    } else {
        eprintln!("SKIP: the group is not looped back on {index}; multicast half not run");
    }
}

// ---------------------------------------------------------------------------------------------
// Relays and boot servers
// ---------------------------------------------------------------------------------------------

/// A Relay-forward around an Information-request for architecture 7.
fn relayed_request() -> Vec<u8> {
    let inner = info_request([7, 7, 7], &[7], &[code::BOOTFILE_URL])
        .encode()
        .unwrap();
    let layer = RelayLayer::forward(0, "fd00::1".parse().unwrap(), "fe80::2".parse().unwrap());
    wrap(&[layer], &inner).unwrap()
}

#[test]
fn a_relay_forward_from_a_source_that_is_not_a_configured_relay_is_dropped() {
    // No relay, and a relay that is not the sender.
    for relays in [Vec::new(), vec!["fd00::9".parse().unwrap()]] {
        let Some(r) = rig_configured(roomy(), |c| c.relays = relays) else {
            return;
        };
        r.send(&relayed_request());
        r.wait_line("drop", |l| {
            l.contains("decision=dropped") && l.contains("not a configured relay")
        });
        r.relay.set_read_timeout(Some(QUIET)).unwrap();
        assert!(r.relay.recv_from(&mut [0u8; 2000]).is_err(), "relay reply");
        assert!(r.recv().is_none(), "client reply");
    }
}

#[test]
fn a_configured_relay_gets_a_relay_reply_on_the_relay_port() {
    let Some(r) = rig_configured(roomy(), |c| c.relays = vec![LOCAL6]) else {
        return;
    };
    r.send(&relayed_request());
    r.relay.set_read_timeout(Some(WAIT)).unwrap();
    let mut buf = vec![0u8; 2000];
    let (n, from) = r.relay.recv_from(&mut buf).expect("a Relay-reply");
    assert_eq!(from, r.target);
    let chain = decode_relay(&buf[..n]).expect("a relay message");
    assert_eq!(chain.layers.len(), 1);
    assert_eq!(chain.layers[0].kind, RelayKind::Reply);
    let reply = Message::decode(chain.inner).unwrap();
    assert_eq!(reply.msg_type, MessageType::Reply);
    assert_eq!(
        url_of(&reply).as_deref(),
        Some("tftp://[::1]/boot/bootx64.efi")
    );
    r.wait_line("relayed reply", |l| {
        l.contains("relayed REPLY to") && l.contains("tftp://[::1]/boot/bootx64.efi")
    });
    assert!(r.recv().is_none(), "nothing for the client port");
}

#[test]
fn a_file_on_another_boot_server_is_not_offered_as_a_url_of_this_one() {
    let other = |c: &mut Config| {
        c.boot_servers.insert(7, Ipv4Addr::new(192, 0, 2, 9));
    };
    let Some(r) = rig_configured(roomy(), other) else {
        return;
    };
    r.send(
        &info_request([8, 8, 8], &[7], &[code::BOOTFILE_URL])
            .encode()
            .unwrap(),
    );
    let reply = r.reply();
    assert_eq!(url_of(&reply), None);
}
