//! End-to-end loopback tests of the full DHCP mode of `pxeserve` (`mode = dhcp`): a real
//! `Server` on 127.0.0.1 with OS-chosen ports and a small address pool, driven by raw
//! `pxekit-dhcp` messages over a plain UDP socket.
//!
//! Loopback concessions, which a real network does not share (see `docs/sweeps/full-dhcp.md`):
//!
//! * the client sends `ciaddr` 127.0.0.1 so that the core unicasts its reply to the client's
//!   socket; a real client has `ciaddr` 0 and the server broadcasts to 255.255.255.255;
//! * the client socket is the configured DHCP client port, not 68.
//!
//! Waits poll the log against a deadline; "no reply" is asserted with a short read timeout only
//! after the log shows the server has decided.

#![allow(clippy::assert_is_empty)]

use std::collections::BTreeMap;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use pxekit_dhcp::pxe::{Arch, encode_arch_list};
use pxekit_dhcp::v4::{Message, MessageType, Op, Options, PoolConfig, code};
use pxeserve::config::{BootFile, Config, DHCP_ACK_TEXT, Mode, Ports, RawConfig};
use pxeserve::limits::{Limits, SystemClock};
use pxeserve::logging::{HexCapture, PacketLog};
use pxeserve::server::{RunningServer, Server, ServerOptions};
use pxeserve::udp::recv_within;

const LOCAL: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);
const WAIT: Duration = Duration::from_secs(20);
const SILENCE: Duration = Duration::from_millis(400);

static COUNTER: AtomicUsize = AtomicUsize::new(0);

struct Tree(PathBuf);

impl Tree {
    fn new() -> Self {
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let base = std::env::temp_dir().join(format!("pxeserve-fdhcp-{}-{n}", std::process::id()));
        fs::create_dir_all(base.join("root").join("boot")).unwrap();
        fs::write(base.join("root").join("pxelinux.0"), b"BIOS-NBP").unwrap();
        fs::write(base.join("root").join("boot").join("bootx64.efi"), b"U").unwrap();
        Self(base)
    }

    fn root(&self) -> PathBuf {
        fs::canonicalize(self.0.join("root")).unwrap()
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
        Config {
            binds: vec![LOCAL],
            relays: Vec::new(),
            allow_wildcard: false,
            broadcast_listen: false,
            mode: Mode::Dhcp {
                switch: "labswitch".to_owned(),
            },
            switch: Some("labswitch".to_owned()),
            interface: None,
            root,
            log_file: None,
            ports: Ports {
                dhcp: 0,
                dhcp_client: 68,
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
            pxe_vendor_option: false,
            http_boot_urls: BTreeMap::new(),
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

fn roomy() -> Limits {
    Limits::default()
        .with_rate_burst(10_000)
        .with_rate_per_sec(10_000)
        .with_unaddressed_burst(10_000)
        .with_unaddressed_per_sec(10_000)
}

fn memory_log() -> Arc<PacketLog> {
    Arc::new(PacketLog::new(Arc::new(SystemClock), HexCapture::Off).with_memory())
}

fn pool(first: u8, last: u8) -> PoolConfig {
    PoolConfig {
        first: Ipv4Addr::new(127, 0, 0, first),
        last: Ipv4Addr::new(127, 0, 0, last),
        subnet_mask: Ipv4Addr::new(255, 255, 255, 0),
        routers: vec![Ipv4Addr::LOCALHOST],
        dns: vec![Ipv4Addr::new(127, 0, 0, 53)],
        lease_secs: 3600,
        offer_hold_secs: 60,
    }
}

/// A running full-DHCP server over `pool`, and a client socket that is its client port.
struct Rig {
    _server: RunningServer,
    log: Arc<PacketLog>,
    client: UdpSocket,
    target: SocketAddr,
    _tree: Tree,
}

/// Where the rig's client listens. The server's broadcasts must reach it: Windows delivers them
/// to a socket bound to 127.0.0.1, Linux only to one bound to the wildcard address. Windows keeps
/// loopback so that the test binary does not ask for a firewall exception.
const CLIENT_BIND: &str = if cfg!(windows) {
    "127.0.0.1:0"
} else {
    "0.0.0.0:0"
};

fn rig_with(pool: PoolConfig, limits: Limits) -> Rig {
    rig_relayed(pool, limits, &[])
}

fn rig_relayed(pool: PoolConfig, limits: Limits, relays: &[Ipv4Addr]) -> Rig {
    rig_configured(pool, limits, |config| {
        config.relays = relays.iter().copied().map(IpAddr::V4).collect();
    })
}

fn rig_configured(pool: PoolConfig, limits: Limits, change: impl FnOnce(&mut Config)) -> Rig {
    let tree = Tree::new();
    let client = UdpSocket::bind(CLIENT_BIND).unwrap();
    let mut config = tree.config();
    change(&mut config);
    config.ports.dhcp_client = client.local_addr().unwrap().port();
    let log = memory_log();
    let options = ServerOptions {
        pool: Some(pool),
        ..ServerOptions::default()
    };
    let server =
        Server::start_with(&config, Arc::clone(&log), limits, &options).expect("server starts");
    let target = server.addrs().dhcp[0];
    Rig {
        _server: server,
        log,
        client,
        target,
        _tree: tree,
    }
}

fn rig(first: u8, last: u8) -> Rig {
    rig_with(pool(first, last), roomy())
}

fn mac(n: u8) -> [u8; 6] {
    [0x02, 0x50, 0x58, 0x00, 0x00, n]
}

/// A request from client `n`. `ciaddr` is 127.0.0.1 (loopback concession) unless `ciaddr` is set.
fn msg(kind: MessageType, n: u8, pxe_arch: Option<u16>) -> Message {
    let mut m = Message::new(Op::Request);
    m.xid = 0x1000 + u32::from(n);
    m.htype = 1;
    m.hlen = 6;
    m.chaddr[..6].copy_from_slice(&mac(n));
    m.ciaddr = Ipv4Addr::LOCALHOST;
    m.options.set(code::MESSAGE_TYPE, [kind.to_u8()]);
    if let Some(a) = pxe_arch {
        m.options.set(
            code::VENDOR_CLASS,
            format!("PXEClient:Arch:{a:05}:UNDI:002001").as_bytes(),
        );
        m.options
            .set(code::CLIENT_ARCH, encode_arch_list(&[Arch(a)]));
    }
    m
}

impl Rig {
    fn send_raw(&self, bytes: &[u8]) {
        self.client.send_to(bytes, self.target).unwrap();
    }

    fn send(&self, m: &Message) {
        self.send_raw(&m.encode(1500).expect("encodes"));
    }

    fn recv(&self) -> Message {
        let mut buf = vec![0u8; 2000];
        let (n, _) = recv_within(&self.client, &mut buf, WAIT).expect("a DHCP reply");
        Message::decode(&buf[..n]).expect("decodable reply")
    }

    /// Nothing arrives within `SILENCE`.
    fn expect_silence(&self) {
        let mut buf = vec![0u8; 2000];
        let got = recv_within(&self.client, &mut buf, SILENCE);
        if let Ok((n, from)) = got {
            panic!("unexpected reply of {n} bytes from {from}");
        }
    }

    fn wait_line(&self, what: &str, pred: impl Fn(&str) -> bool) -> String {
        let end = Instant::now() + WAIT;
        loop {
            if let Some(l) = self.log.lines().into_iter().find(|l| pred(l)) {
                return l;
            }
            assert!(
                Instant::now() < end,
                "no log line for {what}; log was:\n{}",
                self.log.lines().join("\n")
            );
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    fn lines_with(&self, needle: &str) -> usize {
        self.log
            .lines()
            .iter()
            .filter(|l| l.contains(needle))
            .count()
    }

    /// DISCOVER from client `n`; the OFFER.
    fn discover(&self, n: u8, arch: Option<u16>) -> Message {
        self.send(&msg(MessageType::Discover, n, arch));
        let o = self.recv();
        assert_eq!(o.message_type(), Some(MessageType::Offer));
        assert_eq!(o.xid, 0x1000 + u32::from(n));
        o
    }

    /// SELECTING REQUEST for `offer`; the reply.
    fn select(&self, n: u8, arch: Option<u16>, offer: &Message) -> Message {
        let mut r = msg(MessageType::Request, n, arch);
        r.options.set_ipv4(
            code::SERVER_ID,
            offer.options.get_ipv4(code::SERVER_ID).unwrap(),
        );
        r.options.set_ipv4(code::REQUESTED_IP, offer.yiaddr);
        self.send(&r);
        self.recv()
    }

    /// Discover and take the lease; the ACK.
    fn lease(&self, n: u8) -> Message {
        let o = self.discover(n, None);
        let a = self.select(n, None, &o);
        assert_eq!(a.message_type(), Some(MessageType::Ack));
        a
    }
}

fn text(m: &Message, c: u8) -> String {
    String::from_utf8(m.options.get(c).expect("option present").to_vec()).unwrap()
}

fn in_pool(ip: Ipv4Addr, first: u8, last: u8) -> bool {
    let o = ip.octets();
    o[..3] == [127, 0, 0] && (first..=last).contains(&o[3])
}

// ============================================================ the exchange

#[test]
fn discover_offer_request_ack_for_a_bios_client() {
    let rig = rig(50, 52);
    let offer = rig.discover(1, Some(0));
    assert_eq!(offer.op, Op::Reply);
    assert!(in_pool(offer.yiaddr, 50, 52), "{}", offer.yiaddr);
    assert_eq!(
        offer.options.get_ipv4(code::SERVER_ID),
        Some(Ipv4Addr::LOCALHOST)
    );
    assert_eq!(offer.options.get_u32(code::LEASE_TIME), Some(3600));
    assert_eq!(
        offer.options.get_ipv4(code::SUBNET_MASK),
        Some(Ipv4Addr::new(255, 255, 255, 0))
    );
    assert!(offer.options.get(code::ROUTER).is_some());
    assert!(offer.options.get(code::DNS).is_some());
    // The boot file as the core builds it: siaddr, the fixed `file` field, options 66 and 67.
    assert_eq!(offer.siaddr, Ipv4Addr::LOCALHOST);
    assert_eq!(offer.file, b"pxelinux.0");
    assert_eq!(text(&offer, code::TFTP_SERVER_NAME), "127.0.0.1");
    assert_eq!(text(&offer, code::BOOTFILE_NAME), "pxelinux.0");

    let ack = rig.select(1, Some(0), &offer);
    assert_eq!(ack.message_type(), Some(MessageType::Ack));
    assert_eq!(ack.yiaddr, offer.yiaddr);
    assert_eq!(ack.xid, offer.xid);
    assert_eq!(ack.options.get_u32(code::LEASE_TIME), Some(3600));
    assert_eq!(ack.siaddr, Ipv4Addr::LOCALHOST);
    assert_eq!(text(&ack, code::BOOTFILE_NAME), "pxelinux.0");

    let line = rig.wait_line("offer", |l| {
        l.contains("OFFER") && l.contains("decision=offered")
    });
    assert!(
        line.contains("proto=dhcp") && line.contains("pxelinux.0"),
        "{line}"
    );
    rig.wait_line("ack", |l| {
        l.contains("ACK to") && l.contains("decision=offered")
    });
}

#[test]
fn a_uefi_client_gets_the_slash_separated_boot_file() {
    let rig = rig(50, 52);
    let offer = rig.discover(2, Some(7));
    assert_eq!(text(&offer, code::BOOTFILE_NAME), "boot/bootx64.efi");
    assert_eq!(offer.file, b"boot/bootx64.efi");
}

#[test]
fn a_plain_dhcp_client_gets_an_address_and_no_boot_file() {
    let rig = rig(50, 52);
    let offer = rig.discover(3, None);
    assert!(in_pool(offer.yiaddr, 50, 52));
    assert!(offer.options.get(code::BOOTFILE_NAME).is_none());
    assert_eq!(offer.file, Vec::<u8>::new());
    assert_eq!(offer.siaddr, Ipv4Addr::UNSPECIFIED);
    let ack = rig.select(3, None, &offer);
    assert_eq!(ack.message_type(), Some(MessageType::Ack));
}

#[test]
fn an_architecture_with_no_boot_file_still_gets_an_address_but_no_boot_file() {
    let rig = rig(50, 52);
    let offer = rig.discover(4, Some(11));
    assert!(in_pool(offer.yiaddr, 50, 52));
    assert!(offer.options.get(code::BOOTFILE_NAME).is_none());
}

#[test]
fn the_derived_pool_is_used_when_none_is_given() {
    // Server::start without ServerOptions: a pool beside 127.0.0.1 (100..), sized by max_leases.
    let tree = Tree::new();
    let client = UdpSocket::bind("127.0.0.1:0").unwrap();
    let mut config = tree.config();
    config.ports.dhcp_client = client.local_addr().unwrap().port();
    let server = Server::start(&config, memory_log(), roomy().with_max_leases(3)).unwrap();
    let target = server.addrs().dhcp[0];
    let mut seen = Vec::new();
    for n in 1..=3u8 {
        client
            .send_to(
                &msg(MessageType::Discover, n, None).encode(1500).unwrap(),
                target,
            )
            .unwrap();
        let mut buf = [0u8; 2000];
        let (len, _) = recv_within(&client, &mut buf, WAIT).unwrap();
        seen.push(Message::decode(&buf[..len]).unwrap().yiaddr);
    }
    seen.sort();
    assert_eq!(
        seen,
        vec![
            Ipv4Addr::new(127, 0, 0, 100),
            Ipv4Addr::new(127, 0, 0, 101),
            Ipv4Addr::new(127, 0, 0, 102)
        ]
    );
}

// ============================================================ leases

#[test]
fn a_repeated_discover_from_the_same_mac_gets_the_same_address() {
    let rig = rig(50, 59);
    let a = rig.discover(1, None);
    let b = rig.discover(1, None);
    assert_eq!(a.yiaddr, b.yiaddr);
    let other = rig.discover(2, None);
    assert_ne!(other.yiaddr, a.yiaddr);
    // Still the same after the lease is taken.
    let ack = rig.select(1, None, &a);
    assert_eq!(ack.yiaddr, a.yiaddr);
    assert_eq!(rig.discover(1, None).yiaddr, a.yiaddr);
}

#[test]
fn a_client_identifier_keys_the_lease_instead_of_the_mac() {
    let rig = rig(50, 59);
    let mut a = msg(MessageType::Discover, 1, None);
    a.options.set(code::CLIENT_ID, [1u8, 9, 9, 9, 9, 9, 9]);
    rig.send(&a);
    let first = rig.recv();
    // Same identifier from different hardware: same lease.
    let mut b = msg(MessageType::Discover, 2, None);
    b.options.set(code::CLIENT_ID, [1u8, 9, 9, 9, 9, 9, 9]);
    rig.send(&b);
    assert_eq!(rig.recv().yiaddr, first.yiaddr);
}

#[test]
fn the_requested_address_is_honoured_when_free_and_in_the_pool() {
    let rig = rig(50, 59);
    let mut d = msg(MessageType::Discover, 1, None);
    d.options
        .set_ipv4(code::REQUESTED_IP, Ipv4Addr::new(127, 0, 0, 57));
    rig.send(&d);
    assert_eq!(rig.recv().yiaddr, Ipv4Addr::new(127, 0, 0, 57));
    // An address outside the pool is not.
    let mut d = msg(MessageType::Discover, 2, None);
    d.options
        .set_ipv4(code::REQUESTED_IP, Ipv4Addr::new(127, 0, 0, 200));
    rig.send(&d);
    assert!(in_pool(rig.recv().yiaddr, 50, 59));
}

#[test]
fn a_renewal_with_ciaddr_is_acked_with_the_same_address() {
    let rig = rig(50, 52);
    let ack = rig.lease(1);
    let mut renew = msg(MessageType::Request, 1, None);
    renew.ciaddr = ack.yiaddr;
    // RENEWING: the reply is unicast to ciaddr, which is the leased address and not the
    // loopback client's socket, so the log is what shows it.
    rig.send(&renew);
    let want = format!("ACK to {}:", ack.yiaddr);
    rig.wait_line("renewal ack", |l| l.contains(&want));
}

// ============================================================ exhaustion, release, decline

#[test]
fn an_exhausted_pool_gets_no_reply_and_a_refused_line() {
    let rig = rig(50, 51);
    let a = rig.discover(1, None);
    let b = rig.discover(2, None);
    assert_ne!(a.yiaddr, b.yiaddr);
    rig.send(&msg(MessageType::Discover, 3, None));
    rig.wait_line("exhaustion", |l| {
        l.contains("decision=refused") && l.contains("pool")
    });
    rig.expect_silence();
    // A client that already holds an address is still answered.
    assert_eq!(rig.discover(1, None).yiaddr, a.yiaddr);
}

#[test]
fn a_release_frees_the_address_for_the_next_client() {
    let rig = rig(50, 51);
    let a1 = rig.lease(1);
    let _a2 = rig.lease(2);
    rig.send(&msg(MessageType::Discover, 3, None));
    rig.wait_line("exhaustion", |l| l.contains("decision=refused"));
    rig.expect_silence();

    let mut rel = msg(MessageType::Release, 1, None);
    rel.ciaddr = a1.yiaddr;
    rig.send(&rel);
    // No reply to a RELEASE (RFC 2131 4.3.4); the next DISCOVER proves it was processed.
    let o3 = rig.discover(3, None);
    assert_eq!(o3.yiaddr, a1.yiaddr);
}

#[test]
fn a_release_from_a_non_holder_or_with_the_wrong_ciaddr_frees_nothing() {
    let rig = rig(50, 50);
    let a1 = rig.lease(1);
    // Client 2 claims client 1's address.
    let mut rel = msg(MessageType::Release, 2, None);
    rel.ciaddr = a1.yiaddr;
    rig.send(&rel);
    // Client 1 releases with the wrong ciaddr.
    let mut rel = msg(MessageType::Release, 1, None);
    rel.ciaddr = Ipv4Addr::new(127, 0, 0, 99);
    rig.send(&rel);
    rig.send(&msg(MessageType::Discover, 2, None));
    rig.wait_line("exhaustion", |l| l.contains("decision=refused"));
    rig.expect_silence();
    assert_eq!(rig.discover(1, None).yiaddr, a1.yiaddr);
}

#[test]
fn a_decline_quarantines_the_address() {
    let rig = rig(50, 51);
    let o1 = rig.discover(1, None);
    let o2 = rig.discover(2, None);
    // A non-holder cannot decline someone else's address.
    let mut bogus = msg(MessageType::Decline, 2, None);
    bogus.options.set_ipv4(code::REQUESTED_IP, o1.yiaddr);
    rig.send(&bogus);
    assert_eq!(rig.discover(1, None).yiaddr, o1.yiaddr);
    // The holder can, and then nobody gets that address (quarantine), unlike after RELEASE.
    let mut dec = msg(MessageType::Decline, 1, None);
    dec.options.set_ipv4(code::REQUESTED_IP, o1.yiaddr);
    rig.send(&dec);
    rig.send(&msg(MessageType::Discover, 3, None));
    rig.wait_line("exhaustion", |l| l.contains("decision=refused"));
    rig.expect_silence();
    // Client 2 keeps its own address throughout.
    assert_eq!(rig.discover(2, None).yiaddr, o2.yiaddr);
}

// ============================================================ requests that are not for us

#[test]
fn a_selecting_request_for_an_address_not_offered_is_nakked() {
    let rig = rig(50, 52);
    let offer = rig.discover(1, None);
    let mut r = msg(MessageType::Request, 1, None);
    r.options.set_ipv4(code::SERVER_ID, Ipv4Addr::LOCALHOST);
    r.options
        .set_ipv4(code::REQUESTED_IP, Ipv4Addr::new(127, 0, 0, 52));
    assert_ne!(offer.yiaddr, Ipv4Addr::new(127, 0, 0, 52));
    rig.send(&r);
    let line = rig.wait_line("nak", |l| l.contains("NAK"));
    assert!(line.contains("decision=refused"), "{line}");
    // A NAK is always broadcast (RFC 2131 4.3.2); the rig's client receives it.
    let port = rig.client.local_addr().unwrap().port();
    assert!(line.contains(&format!("255.255.255.255:{port}")), "{line}");
    let nak = rig.recv();
    assert_eq!(nak.message_type(), Some(MessageType::Nak));
    assert_eq!(nak.yiaddr, Ipv4Addr::UNSPECIFIED);
    assert!(nak.options.get(code::LEASE_TIME).is_none());
    // The offer is still good afterwards.
    let ack = rig.select(1, None, &offer);
    assert_eq!(ack.message_type(), Some(MessageType::Ack));
}

#[test]
fn a_selecting_request_with_no_requested_address_is_ignored() {
    let rig = rig(50, 52);
    let _ = rig.discover(1, None);
    let mut r = msg(MessageType::Request, 1, None);
    r.options.set_ipv4(code::SERVER_ID, Ipv4Addr::LOCALHOST);
    rig.send(&r);
    rig.wait_line("silence", |l| {
        l.contains("decision=dropped") && l.contains("not answered")
    });
    rig.expect_silence();
}

#[test]
fn init_reboot_with_no_record_is_silent_on_our_subnet_and_nakked_off_it() {
    let rig = rig(50, 52);
    // RFC 2131 4.3.2: no record of the client, right network: MUST remain silent.
    let mut r = msg(MessageType::Request, 1, None);
    r.options
        .set_ipv4(code::REQUESTED_IP, Ipv4Addr::new(127, 0, 0, 77));
    rig.send(&r);
    rig.wait_line("silence", |l| {
        l.contains("decision=dropped") && l.contains("not answered")
    });
    rig.expect_silence();
    assert_eq!(rig.lines_with("NAK"), 0);
    // Wrong network: SHOULD NAK.
    let mut r = msg(MessageType::Request, 1, None);
    r.options
        .set_ipv4(code::REQUESTED_IP, Ipv4Addr::new(10, 9, 9, 9));
    rig.send(&r);
    rig.wait_line("nak", |l| {
        l.contains("NAK") && l.contains("decision=refused")
    });
}

#[test]
fn a_request_naming_another_server_is_silent_and_withdraws_our_offer() {
    let rig = rig(50, 50);
    let o1 = rig.discover(1, None);
    rig.send(&msg(MessageType::Discover, 2, None));
    rig.wait_line("exhaustion", |l| l.contains("decision=refused"));
    rig.expect_silence();
    let mut r = msg(MessageType::Request, 1, None);
    r.options
        .set_ipv4(code::SERVER_ID, Ipv4Addr::new(127, 0, 0, 2));
    r.options.set_ipv4(code::REQUESTED_IP, o1.yiaddr);
    rig.send(&r);
    // The address went back to the pool.
    assert_eq!(rig.discover(2, None).yiaddr, o1.yiaddr);
}

#[test]
fn a_discover_for_another_server_is_ignored() {
    let rig = rig(50, 52);
    let mut d = msg(MessageType::Discover, 1, None);
    d.options
        .set_ipv4(code::SERVER_ID, Ipv4Addr::new(127, 0, 0, 2));
    rig.send(&d);
    rig.wait_line("silence", |l| {
        l.contains("decision=dropped") && l.contains("not answered")
    });
    rig.expect_silence();
}

#[test]
fn an_inform_gets_an_ack_without_an_address_or_a_lease() {
    let rig = rig(50, 50);
    let mut i = msg(MessageType::Inform, 1, Some(0));
    i.ciaddr = Ipv4Addr::LOCALHOST;
    rig.send(&i);
    let ack = rig.recv();
    assert_eq!(ack.message_type(), Some(MessageType::Ack));
    assert_eq!(ack.yiaddr, Ipv4Addr::UNSPECIFIED);
    assert!(ack.options.get(code::LEASE_TIME).is_none());
    assert_eq!(text(&ack, code::BOOTFILE_NAME), "pxelinux.0");
    // The single pool address is still free.
    assert!(in_pool(rig.discover(2, None).yiaddr, 50, 50));
}

// ============================================================ hostile input

#[test]
fn junk_and_truncated_datagrams_are_dropped_and_the_server_keeps_answering() {
    let rig = rig(50, 52);
    rig.send_raw(&[]);
    rig.send_raw(b"GET / HTTP/1.1\r\n\r\n");
    rig.send_raw(&[0xff; 600]);
    let valid = msg(MessageType::Discover, 1, None).encode(1500).unwrap();
    for cut in [1, 28, 235, 240] {
        if cut < valid.len() {
            rig.send_raw(&valid[..cut]);
        }
    }
    // A BOOTREPLY is not a request.
    let mut reply = msg(MessageType::Discover, 1, None);
    reply.op = Op::Reply;
    rig.send(&reply);
    // A request with no DHCP message type is BOOTP, which the core does not answer.
    let mut bootp = msg(MessageType::Discover, 1, None);
    bootp.options.remove(code::MESSAGE_TYPE);
    rig.send(&bootp);
    // It is the last one sent, so once it is logged all the others have been decided.
    rig.wait_line("last of the junk", |l| l.contains("not answered"));
    rig.expect_silence();
    // Repeats of one reason are summed into one line; report what is still being counted.
    rig.log.flush_all();
    assert!(rig.lines_with("malformed") >= 3);
    assert!(in_pool(rig.discover(1, None).yiaddr, 50, 52));
}

#[test]
fn an_oversize_datagram_is_dropped_without_a_reply() {
    let rig = rig(50, 52);
    let mut big = msg(MessageType::Discover, 1, None).encode(1500).unwrap();
    big.resize(1501, 0);
    rig.send_raw(&big);
    rig.wait_line("oversize", |l| l.contains("oversize"));
    rig.expect_silence();
}

#[test]
fn a_client_identifier_over_the_cap_is_not_stored() {
    let rig = rig(50, 51);
    let mut d = msg(MessageType::Discover, 1, None);
    d.options.set(code::CLIENT_ID, vec![7u8; 400]);
    rig.send(&d);
    rig.wait_line("no answer", |l| {
        l.contains("decision=dropped") && l.contains("not answered")
    });
    rig.expect_silence();
    // Nothing was allocated: the single address is still free.
    assert!(in_pool(rig.discover(2, None).yiaddr, 50, 51));
    // Exactly at the cap is accepted.
    let mut d = msg(MessageType::Discover, 3, None);
    d.options.set(code::CLIENT_ID, vec![7u8; 255]);
    rig.send(&d);
    let _ = rig.recv();
}

#[test]
fn a_broadcast_or_multicast_giaddr_is_never_answered() {
    let rig = rig_relayed(pool(50, 52), roomy(), &[Ipv4Addr::LOCALHOST]);
    for g in [Ipv4Addr::BROADCAST, Ipv4Addr::new(224, 0, 0, 251)] {
        let mut d = msg(MessageType::Discover, 1, None);
        d.giaddr = g;
        rig.send(&d);
    }
    rig.wait_line("two drops", |_| {
        rig.lines_with("decision=dropped") >= 2 || rig.lines_with("decision=refused") >= 2
    });
    rig.expect_silence();
    // And no lease leaked beyond the one entry per client: the client still gets a normal answer.
    assert!(in_pool(rig.discover(1, None).yiaddr, 50, 52));
}

#[test]
fn a_giaddr_reply_goes_to_the_relay_on_port_67_not_to_the_client() {
    let rig = rig_relayed(pool(50, 52), roomy(), &[Ipv4Addr::LOCALHOST]);
    let mut d = msg(MessageType::Discover, 1, None);
    d.giaddr = Ipv4Addr::LOCALHOST;
    d.ciaddr = Ipv4Addr::UNSPECIFIED;
    rig.send(&d);
    let line = rig.wait_line("relay offer", |l| {
        l.contains("OFFER to") || l.contains("send to")
    });
    assert!(line.contains("127.0.0.1:67"), "{line}");
    rig.expect_silence();
}

#[test]
fn a_giaddr_from_a_source_that_is_not_a_configured_relay_is_ignored() {
    // No relay, and a relay that is not the sender.
    for relays in [&[][..], &[Ipv4Addr::new(127, 0, 0, 2)]] {
        let rig = rig_relayed(pool(50, 50), roomy(), relays);
        let mut d = msg(MessageType::Discover, 1, None);
        d.giaddr = Ipv4Addr::new(127, 0, 0, 9);
        d.ciaddr = Ipv4Addr::UNSPECIFIED;
        rig.send(&d);
        rig.wait_line("drop", |l| {
            l.contains("decision=dropped") && l.contains("not a configured relay")
        });
        // Nothing was sent to the address the request named, and nothing was allocated: the
        // single pool address goes to the next client.
        assert!(in_pool(rig.discover(2, None).yiaddr, 50, 50));
        assert_eq!(rig.lines_with("127.0.0.9"), 0);
    }
}

#[test]
fn an_unanswerable_client_port_zero_source_cannot_be_forged_over_loopback_so_only_the_helper_is_tested()
 {
    // A datagram from port 0 cannot be produced by a UDP socket; the check is exercised by the
    // unit test in `server/dhcp.rs`. This test pins that a datagram from a real socket works.
    let rig = rig(50, 52);
    assert!(in_pool(rig.discover(1, None).yiaddr, 50, 52));
}

#[test]
fn a_relayed_request_is_answered_with_the_address_it_arrived_on_as_server_identifier() {
    // `dhcp4.relay`: two bound addresses; the server identifier of each relayed offer is the one
    // the request came in on, and the reply goes to `giaddr` port 67. The packet capture of the
    // log is how the offer is read, so that the test does not need to listen on port 67.
    let second = Ipv4Addr::new(127, 0, 0, 2);
    let tree = Tree::new();
    let client = UdpSocket::bind("127.0.0.1:0").unwrap();
    let mut config = tree.config();
    config.binds = vec![LOCAL, IpAddr::V4(second)];
    config.relays = vec![LOCAL];
    let log = Arc::new(PacketLog::new(Arc::new(SystemClock), HexCapture::On).with_memory());
    let options = ServerOptions {
        pool: Some(pool(50, 52)),
        ..ServerOptions::default()
    };
    let server = Server::start_with(&config, Arc::clone(&log), roomy(), &options).unwrap();
    for (n, bound) in [(1u8, server.addrs().dhcp[0]), (2, server.addrs().dhcp[1])] {
        let mut d = msg(MessageType::Discover, n, None);
        d.giaddr = Ipv4Addr::LOCALHOST;
        d.ciaddr = Ipv4Addr::UNSPECIFIED;
        client.send_to(&d.encode(1472).unwrap(), bound).unwrap();
        let xid = format!("{:08x}", d.xid);
        let deadline = Instant::now() + WAIT;
        let offer = loop {
            let sent = log
                .lines()
                .iter()
                .filter(|l| l.contains("kind=packet") && l.contains("dir=out"))
                .filter_map(|l| l.split_once(" hex=").map(|(_, hex)| unhex(hex)))
                .filter_map(|b| Message::decode(&b).ok())
                .find(|m| format!("{:08x}", m.xid) == xid);
            if let Some(m) = sent {
                break m;
            }
            assert!(Instant::now() < deadline, "no offer for client {n}");
            std::thread::sleep(Duration::from_millis(10));
        };
        let SocketAddr::V4(bound) = bound else {
            panic!("an IPv4 bind")
        };
        assert_eq!(offer.message_type(), Some(MessageType::Offer));
        assert_eq!(offer.options.get_ipv4(code::SERVER_ID), Some(*bound.ip()));
        assert!(
            log.lines()
                .iter()
                .any(|l| l.contains("OFFER to 127.0.0.1:67")),
            "relayed replies go to the relay"
        );
    }
    assert_ne!(server.addrs().dhcp[0].ip(), server.addrs().dhcp[1].ip());
}

fn unhex(text: &str) -> Vec<u8> {
    text.trim()
        .as_bytes()
        .chunks_exact(2)
        .map(|c| u8::from_str_radix(std::str::from_utf8(c).unwrap(), 16).unwrap())
        .collect()
}

#[test]
fn a_full_mode_offer_says_that_no_boot_file_was_offered_for_the_architecture() {
    // `pxe.arch-table`: the client still gets an address, the log says the boot file is refused.
    let rig = rig(50, 52);
    rig.send(&msg(MessageType::Discover, 1, Some(11)));
    let line = rig.wait_line("offer", |l| l.contains("OFFER to"));
    assert!(
        line.contains("no boot file for this architecture"),
        "{line}"
    );
    let offer = rig.recv();
    assert!(!offer.options.contains(code::BOOTFILE_NAME));
    assert!(offer.file.is_empty());
    // An architecture with a row is not reported as refused.
    rig.send(&msg(MessageType::Discover, 2, Some(7)));
    let line = rig.wait_line("offer with a file", |l| {
        l.contains("0x00001002") && l.contains("OFFER to")
    });
    assert!(!line.contains("no boot file"), "{line}");
}

// ============================================================ destination

#[test]
fn a_client_with_no_ciaddr_is_answered_by_broadcast_not_by_a_unicast_to_yiaddr() {
    // What a real client looks like: ciaddr 0. The core wants a layer 2 unicast to yiaddr, which
    // std cannot do, so the server broadcasts to 255.255.255.255:<client port> (the real
    // destination logic, `real_destination`). `CLIENT_BIND` is what lets the rig receive it; the
    // send needs a route for the broadcast. Unverified on a real network: no second machine was
    // involved.
    let rig = rig(50, 52);
    let mut d = msg(MessageType::Discover, 1, Some(0));
    d.ciaddr = Ipv4Addr::UNSPECIFIED;
    rig.send(&d);
    let port = rig.client.local_addr().unwrap().port();
    let sent = format!("OFFER to 255.255.255.255:{port}");
    let line = rig.wait_line("broadcast", |l| l.contains(&sent));
    assert!(!line.contains("127.0.0.5"), "no unicast to yiaddr: {line}");
    let offer = rig.recv();
    assert_eq!(offer.message_type(), Some(MessageType::Offer));
    assert!(in_pool(offer.yiaddr, 50, 52));
}

#[test]
fn the_broadcast_flag_is_honoured_and_a_unicast_ciaddr_is_replied_to_directly() {
    let rig = rig(50, 52);
    let mut d = msg(MessageType::Discover, 1, None);
    d.flags = 0x8000;
    d.ciaddr = Ipv4Addr::UNSPECIFIED;
    rig.send(&d);
    let port = rig.client.local_addr().unwrap().port();
    let to_broadcast = format!("to 255.255.255.255:{port}");
    rig.wait_line("broadcast", |l| l.contains(&to_broadcast));
    let mut d = msg(MessageType::Discover, 2, None);
    d.ciaddr = Ipv4Addr::LOCALHOST;
    rig.send(&d);
    rig.wait_line("direct", |l| {
        l.contains("0x00001002") && l.contains(&format!("to 127.0.0.1:{port}"))
    });
}

// ============================================================ limits

#[test]
fn max_leases_caps_the_pool_that_is_derived_from_it() {
    let tree = Tree::new();
    let client = UdpSocket::bind("127.0.0.1:0").unwrap();
    let mut config = tree.config();
    config.ports.dhcp_client = client.local_addr().unwrap().port();
    let log = memory_log();
    let server = Server::start(&config, Arc::clone(&log), roomy().with_max_leases(2)).unwrap();
    let target = server.addrs().dhcp[0];
    let mut answered = 0;
    for n in 1..=4u8 {
        client
            .send_to(
                &msg(MessageType::Discover, n, None).encode(1500).unwrap(),
                target,
            )
            .unwrap();
        let mut buf = [0u8; 2000];
        if recv_within(&client, &mut buf, SILENCE).is_ok() {
            answered += 1;
        }
    }
    assert_eq!(answered, 2);
    assert!(log.lines().iter().any(|l| l.contains("decision=refused")));
}

#[test]
fn the_rate_limiter_drops_a_flood_of_discovers() {
    let rig = rig_with(
        pool(50, 59),
        Limits::default().with_rate_burst(3).with_rate_per_sec(0),
    );
    for _ in 0..10 {
        rig.send(&msg(MessageType::Discover, 1, None));
    }
    rig.wait_line("rate limited", |l| l.contains("rate limited"));
    assert!(rig.lines_with("rate limited") >= 1);
}

#[test]
fn rotating_the_hardware_address_cannot_empty_the_pool() {
    let rig = rig_with(
        pool(50, 79),
        roomy()
            .with_unaddressed_burst(4)
            .with_unaddressed_per_sec(0),
    );
    for n in 1..=4 {
        rig.discover(n, None);
    }
    for n in 5..=20 {
        rig.send(&msg(MessageType::Discover, n, None));
    }
    // An INFORM from an addressed client is not capped. Its ACK comes after whatever the flood
    // drew, so the next datagram being that ACK shows the flood drew nothing.
    rig.send(&msg(MessageType::Inform, 21, None));
    assert_eq!(rig.recv().message_type(), Some(MessageType::Ack));
    assert!(rig.lines_with("all clients without an address") >= 1);
}

#[test]
fn proxydhcp_has_no_pool_so_clients_without_an_address_share_no_cap() {
    let tree = Tree::new();
    let client = UdpSocket::bind("127.0.0.1:0").unwrap();
    let mut config = tree.config();
    config.mode = Mode::ProxyDhcp;
    config.ports.dhcp_client = client.local_addr().unwrap().port();
    let limits = roomy()
        .with_unaddressed_burst(4)
        .with_unaddressed_per_sec(0);
    let server = Server::start(&config, memory_log(), limits).unwrap();
    let mut buf = [0u8; 2000];
    for n in 1..=12 {
        client
            .send_to(
                &msg(MessageType::Discover, n, Some(0)).encode(1500).unwrap(),
                server.addrs().dhcp[0],
            )
            .unwrap();
        let (len, _) = recv_within(&client, &mut buf, WAIT).expect("an offer for every client");
        let offer = Message::decode(&buf[..len]).unwrap();
        assert_eq!(offer.message_type(), Some(MessageType::Offer));
    }
}

// ============================================================ the guard

fn raw(tree: &Tree, extra: &str) -> RawConfig {
    RawConfig::parse(
        &format!(
            "bind = 127.0.0.1\nroot = {}\n{extra}",
            tree.root().display()
        ),
        "test",
    )
    .unwrap()
}

#[test]
fn full_mode_is_refused_without_the_exact_acknowledgement_and_a_switch_and_a_named_bind() {
    let tree = Tree::new();
    let base = "mode = dhcp\nswitch = labswitch\n";
    assert!(raw(&tree, base).validate().is_err());
    let mut wrong = raw(&tree, base);
    wrong.dhcp_ack = Some(format!("{DHCP_ACK_TEXT} "));
    assert!(wrong.validate().is_err());
    wrong.dhcp_ack = Some(DHCP_ACK_TEXT.to_uppercase());
    assert!(wrong.validate().is_err());
    let mut no_switch = raw(&tree, "mode = dhcp\n");
    no_switch.dhcp_ack = Some(DHCP_ACK_TEXT.to_owned());
    assert!(no_switch.validate().is_err());
    let mut wild = raw(&tree, "mode = dhcp\nswitch = s\nallow_wildcard = true\n");
    wild.bind = vec!["0.0.0.0".to_owned()];
    wild.dhcp_ack = Some(DHCP_ACK_TEXT.to_owned());
    let e = wild.validate().unwrap_err().to_string();
    assert!(e.contains("wildcard"), "{e}");
    let mut ok = raw(&tree, base);
    ok.dhcp_ack = Some(DHCP_ACK_TEXT.to_owned());
    let config = ok.validate().unwrap();
    assert!(matches!(config.mode, Mode::Dhcp { .. }));
    assert!(config.startup_message().contains("FULL DHCP"));
    assert!(config.dhcp_warning().is_some());
}

#[test]
fn a_validated_full_config_starts_and_answers_and_a_wildcard_one_binds_no_dhcp_socket() {
    let tree = Tree::new();
    let mut ok = raw(&tree, "mode = dhcp\nswitch = labswitch\n");
    ok.dhcp_ack = Some(DHCP_ACK_TEXT.to_owned());
    let mut config = ok.validate().unwrap();
    config.ports = Ports {
        dhcp: 0,
        dhcp_client: 68,
        dhcp6: 0,
        tftp: 0,
        proxy: 0,
        http: 0,
    };
    let server = Server::start(&config, memory_log(), roomy()).unwrap();
    assert_eq!(server.addrs().dhcp.len(), 1);
    assert_eq!(server.addrs().proxy, Vec::<SocketAddr>::new());
    drop(server);
    // Defence in depth: a hand-built full config on a wildcard bind (which validation refuses)
    // still gets no DHCP responder from the server.
    let mut wild = tree.config();
    wild.binds = vec![IpAddr::V4(Ipv4Addr::UNSPECIFIED)];
    wild.allow_wildcard = true;
    let server = Server::start(&wild, memory_log(), roomy()).unwrap();
    assert_eq!(server.addrs().dhcp, Vec::<SocketAddr>::new());
    assert!(
        server
            .notes()
            .iter()
            .any(|n| n.contains("no DHCP responder"))
    );
}

// ============================================================ ProxyDHCP never assigns

#[test]
fn proxydhcp_responders_never_answer_a_discover_with_a_yiaddr() {
    let tree = Tree::new();
    let client = UdpSocket::bind("127.0.0.1:0").unwrap();
    let mut config = tree.config();
    config.mode = Mode::ProxyDhcp;
    config.ports.dhcp_client = client.local_addr().unwrap().port();
    let server = Server::start(&config, memory_log(), roomy()).unwrap();
    // A plain DHCP client is not answered at all.
    client
        .send_to(
            &msg(MessageType::Discover, 1, None).encode(1500).unwrap(),
            server.addrs().dhcp[0],
        )
        .unwrap();
    let mut buf = [0u8; 2000];
    assert!(
        recv_within(&client, &mut buf, SILENCE).is_err(),
        "a plain client got an answer"
    );
    // A PXE client gets boot information and no address, on the DHCP port.
    client
        .send_to(
            &msg(MessageType::Discover, 2, Some(0)).encode(1500).unwrap(),
            server.addrs().dhcp[0],
        )
        .unwrap();
    let (n, _) = recv_within(&client, &mut buf, WAIT).unwrap();
    let offer = Message::decode(&buf[..n]).unwrap();
    assert_eq!(offer.message_type(), Some(MessageType::Offer));
    assert_eq!(offer.yiaddr, Ipv4Addr::UNSPECIFIED);
    assert!(offer.options.get(code::LEASE_TIME).is_none());
    // And nothing at all is leased: REQUEST on the proxy port yields no address either.
    let mut req = msg(MessageType::Request, 2, Some(0));
    req.ciaddr = Ipv4Addr::UNSPECIFIED;
    req.options
        .set_ipv4(code::REQUESTED_IP, Ipv4Addr::new(127, 0, 0, 100));
    client
        .send_to(&req.encode(1500).unwrap(), server.addrs().dhcp[0])
        .unwrap();
    assert!(recv_within(&client, &mut buf, SILENCE).is_err());
}

// ============================================================ limited broadcast

/// What `srv.bind` leaves deaf on Linux: a DISCOVER sent to 255.255.255.255. The client's two
/// sockets stay on this host: the sender is bound to 127.0.0.1, so Linux sends by loopback.
#[cfg(target_os = "linux")]
mod linux_broadcast {
    use pxeserve::server::BoundAddrs;

    use super::*;

    /// A rig, the socket that broadcasts to it, and what the server said it bound and noted.
    struct Broadcast {
        rig: Rig,
        sender: UdpSocket,
        addrs: BoundAddrs,
        notes: Vec<String>,
    }

    fn start(listen: bool, mode: Option<Mode>) -> Broadcast {
        let tree = Tree::new();
        let client = UdpSocket::bind("0.0.0.0:0").unwrap();
        let mut config = tree.config();
        config.ports.dhcp_client = client.local_addr().unwrap().port();
        config.broadcast_listen = listen;
        if let Some(mode) = mode {
            config.mode = mode;
        }
        let log = memory_log();
        let options = ServerOptions {
            pool: Some(pool(50, 52)),
            ..ServerOptions::default()
        };
        let server = Server::start_with(&config, Arc::clone(&log), roomy(), &options).unwrap();
        let target = server.addrs().dhcp[0];
        let sender = UdpSocket::bind("127.0.0.1:0").unwrap();
        sender.set_broadcast(true).unwrap();
        let (addrs, notes) = (server.addrs().clone(), server.notes().to_vec());
        let rig = Rig {
            _server: server,
            log,
            client,
            target,
            _tree: tree,
        };
        Broadcast {
            rig,
            sender,
            addrs,
            notes,
        }
    }

    fn broadcast(rig: &Rig, sender: &UdpSocket, n: u8) {
        let mut d = msg(MessageType::Discover, n, Some(0));
        d.ciaddr = Ipv4Addr::UNSPECIFIED;
        sender
            .send_to(
                &d.encode(1500).unwrap(),
                (Ipv4Addr::BROADCAST, rig.target.port()),
            )
            .unwrap();
    }

    #[test]
    fn a_broadcast_discover_is_offered_and_shares_the_lease_table() {
        let Broadcast {
            rig, sender, addrs, ..
        } = start(true, None);
        assert_eq!(
            addrs.dhcp_broadcast,
            [SocketAddr::from((Ipv4Addr::BROADCAST, rig.target.port()))]
        );
        broadcast(&rig, &sender, 1);
        let offer = rig.recv();
        assert_eq!(offer.message_type(), Some(MessageType::Offer));
        assert!(in_pool(offer.yiaddr, 50, 52));
        // The REQUEST goes to the bound address, and finds the offer made on the other socket.
        let ack = rig.select(1, Some(0), &offer);
        assert_eq!(ack.message_type(), Some(MessageType::Ack));
        assert_eq!(ack.yiaddr, offer.yiaddr);
        // One datagram, one answer: the bound socket did not hear the broadcast too.
        assert_eq!(rig.lines_with("OFFER to"), 1);
    }

    #[test]
    fn a_broadcast_discover_is_offered_boot_information_in_proxydhcp_mode() {
        let Broadcast {
            rig, sender, addrs, ..
        } = start(true, Some(Mode::ProxyDhcp));
        broadcast(&rig, &sender, 1);
        let offer = rig.recv();
        assert_eq!(offer.message_type(), Some(MessageType::Offer));
        assert_eq!(offer.yiaddr, Ipv4Addr::UNSPECIFIED);
        assert_eq!(text(&offer, code::BOOTFILE_NAME), "pxelinux.0");
        assert_eq!(addrs.dhcp_broadcast.len(), 1);
    }

    #[test]
    fn without_broadcast_listen_nothing_listens_on_the_broadcast_address() {
        let Broadcast {
            rig,
            sender,
            addrs,
            notes,
        } = start(false, None);
        assert_eq!(addrs.dhcp_broadcast, []);
        assert!(
            notes.iter().any(|n| n.contains("--broadcast-listen")),
            "{notes:?}"
        );
        broadcast(&rig, &sender, 1);
        // A unicast DISCOVER sent afterwards is answered; the broadcast one never arrived.
        rig.discover(2, None);
        assert_eq!(rig.lines_with("0x00001001"), 0);
    }

    #[test]
    fn a_taken_broadcast_port_stops_the_start() {
        let tree = Tree::new();
        let holder = UdpSocket::bind("255.255.255.255:0").unwrap();
        let mut config = tree.config();
        config.broadcast_listen = true;
        config.ports.dhcp = holder.local_addr().unwrap().port();
        let e = Server::start(&config, memory_log(), roomy())
            .err()
            .expect("the start fails")
            .to_string();
        assert!(e.contains("DHCP broadcast"), "{e}");
    }
}

#[cfg(not(target_os = "linux"))]
#[test]
fn broadcast_listen_opens_no_socket_off_linux() {
    let tree = Tree::new();
    let mut config = tree.config();
    config.broadcast_listen = true;
    let server = Server::start(&config, memory_log(), roomy()).unwrap();
    assert_eq!(server.addrs().dhcp.len(), 1);
    assert_eq!(server.addrs().dhcp_broadcast, Vec::<SocketAddr>::new());
    assert!(
        !server.notes().iter().any(|n| n.contains("broadcast")),
        "{:?}",
        server.notes()
    );
    assert!(config.broadcast_warning().unwrap().contains("no effect"));
}

#[test]
fn broadcast_listen_needs_exactly_one_specific_ipv4_bind() {
    let tree = Tree::new();
    let check = |binds: &[&str]| {
        let mut r = raw(&tree, "allow_wildcard = true\nbroadcast_listen = true\n");
        r.bind = binds.iter().map(|b| (*b).to_owned()).collect();
        r.validate()
    };
    for bad in [&["127.0.0.1", "127.0.0.2"][..], &["0.0.0.0"], &["::1"]] {
        let e = check(bad).unwrap_err().to_string();
        assert!(e.contains("broadcast_listen"), "{bad:?}: {e}");
    }
    let config = check(&["127.0.0.1", "::1"]).unwrap();
    assert!(config.broadcast_listen);
    assert!(config.broadcast_warning().is_some());
    assert!(config.startup_message().contains("broadcast listen: on"));
    let off = raw(&tree, "").validate().unwrap();
    assert!(!off.broadcast_listen);
    assert_eq!(off.broadcast_warning(), None);
}

// ============================================================ boot server and BOOTP

const ELSEWHERE: Ipv4Addr = Ipv4Addr::new(127, 0, 0, 9);

#[test]
fn an_architecture_with_a_boot_server_is_sent_there_and_the_others_are_not() {
    let rig = rig_configured(pool(50, 52), roomy(), |config| {
        config.boot_servers.insert(7, ELSEWHERE);
    });
    let uefi = rig.discover(1, Some(7));
    assert_eq!(uefi.siaddr, ELSEWHERE);
    assert_eq!(text(&uefi, code::TFTP_SERVER_NAME), "127.0.0.9");
    assert_eq!(text(&uefi, code::BOOTFILE_NAME), "boot/bootx64.efi");
    assert_eq!(
        uefi.options.get_ipv4(code::SERVER_ID),
        Some(Ipv4Addr::LOCALHOST)
    );
    let bios = rig.discover(2, Some(0));
    assert_eq!(bios.siaddr, Ipv4Addr::LOCALHOST);
    assert_eq!(text(&bios, code::TFTP_SERVER_NAME), "127.0.0.1");
}

/// A BOOTREQUEST: no option 53. `ciaddr` is 127.0.0.1 (loopback concession).
fn bootp(n: u8) -> Message {
    let mut m = msg(MessageType::Discover, n, None);
    m.options = Options::default();
    m
}

fn with_bootp(addresses: bool) -> impl FnOnce(&mut Config) {
    move |config| {
        config.bootp_file = Some(BootFile {
            name: "boot\\bootx64.efi".to_owned(),
            path: config.root.join("boot").join("bootx64.efi"),
        });
        config.bootp_addresses = addresses;
    }
}

#[test]
fn a_bootp_request_is_not_answered_unless_a_bootp_file_is_configured() {
    let rig = rig(50, 52);
    rig.send(&bootp(1));
    rig.wait_line("drop", |l| l.contains("decision=dropped"));
    rig.expect_silence();
}

#[test]
fn a_configured_bootp_file_is_given_to_a_bootp_client() {
    let rig = rig_configured(pool(50, 52), roomy(), with_bootp(false));
    rig.send(&bootp(1));
    let reply = rig.recv();
    assert_eq!(reply.op, Op::Reply);
    assert_eq!(reply.message_type(), None);
    assert_eq!(reply.file, b"boot/bootx64.efi");
    assert_eq!(reply.siaddr, Ipv4Addr::LOCALHOST);
    assert!(reply.yiaddr.is_unspecified());
    rig.wait_line("bootreply", |l| {
        l.contains("BOOTREPLY") && l.contains("with boot file boot/bootx64.efi")
    });
}

#[test]
fn a_bootp_client_gets_an_address_only_with_bootp_addresses() {
    // Over loopback the server broadcasts the reply to a client with no address.
    let mut request = bootp(1);
    request.ciaddr = Ipv4Addr::UNSPECIFIED;

    let rig = rig_configured(pool(50, 52), roomy(), with_bootp(false));
    rig.send(&request);
    rig.wait_line("refusal", |l| l.contains("BOOTP request for another"));
    rig.expect_silence();

    let rig = rig_configured(pool(50, 52), roomy(), with_bootp(true));
    rig.send(&request);
    rig.wait_line("bootreply", |l| {
        l.contains("BOOTREPLY to 255.255.255.255") || l.contains("send to 255.255.255.255")
    });
}

#[test]
fn proxydhcp_answers_a_bootp_client_that_has_an_address() {
    let rig = rig_configured(pool(50, 52), roomy(), |config| {
        config.mode = Mode::ProxyDhcp;
        with_bootp(false)(config);
    });
    rig.send(&bootp(1));
    let reply = rig.recv();
    assert_eq!(reply.file, b"boot/bootx64.efi");
    assert!(reply.yiaddr.is_unspecified());
}
