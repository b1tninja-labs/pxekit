//! Loopback test of the iPXE chainload rule: a real `pxeserve` in `ProxyDHCP` mode on 127.0.0.1
//! answers a `PXEClient` request with the architecture's boot file, and the same request carrying
//! user class `iPXE` (option 77) with the configured script. What a real iPXE does with the answer
//! is not tested here.

use std::collections::BTreeMap;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, UdpSocket};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use pxekit_dhcp::pxe::{Arch, encode_arch_list};
use pxekit_dhcp::user_class::UserClasses;
use pxekit_dhcp::v4::{Message, MessageType, Op, code};
use pxeserve::config::{BootFile, Config, Mode, Ports};
use pxeserve::limits::{Limits, SystemClock};
use pxeserve::logging::{HexCapture, PacketLog};
use pxeserve::server::{RunningServer, Server};

const LOCAL: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);
const WAIT: Duration = Duration::from_secs(20);

static COUNTER: AtomicUsize = AtomicUsize::new(0);

struct Tree(PathBuf);

impl Drop for Tree {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn rig(client: &UdpSocket) -> (RunningServer, Tree) {
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let base = std::env::temp_dir().join(format!("pxeserve-ipxe-{}-{n}", std::process::id()));
    fs::create_dir_all(&base).unwrap();
    fs::write(base.join("undionly.kpxe"), b"NBP").unwrap();
    fs::write(base.join("chain.ipxe"), b"#!ipxe\nboot\n").unwrap();
    let root = fs::canonicalize(&base).unwrap();
    let mut boot_files = BTreeMap::new();
    boot_files.insert(
        0,
        BootFile {
            name: "undionly.kpxe".to_owned(),
            path: root.join("undionly.kpxe"),
        },
    );
    let config = Config {
        binds: vec![LOCAL],
        relays: Vec::new(),
        allow_wildcard: false,
        broadcast_listen: false,
        mode: Mode::ProxyDhcp,
        switch: None,
        ipxe_script: Some(BootFile {
            name: "chain.ipxe".to_owned(),
            path: root.join("chain.ipxe"),
        }),
        ipxe_script_url: None,
        interface: None,
        root,
        log_file: None,
        ports: Ports {
            dhcp: 0,
            dhcp_client: client.local_addr().unwrap().port(),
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
        http_boot_urls: BTreeMap::new(),
        limits: Vec::new(),
    };
    let limits = Limits::default()
        .with_rate_burst(10_000)
        .with_rate_per_sec(10_000)
        .with_unaddressed_burst(10_000)
        .with_unaddressed_per_sec(10_000);
    let log = Arc::new(PacketLog::new(Arc::new(SystemClock), HexCapture::Off).with_memory());
    let server = Server::start(&config, log, limits).expect("server starts");
    (server, Tree(base))
}

fn discover(user_class: Option<&[u8]>) -> Message {
    let mut m = Message::new(Op::Request);
    m.xid = 0x4242;
    m.chaddr[..6].copy_from_slice(&[0x00, 0x15, 0x5d, 0x01, 0x02, 0x03]);
    m.ciaddr = Ipv4Addr::LOCALHOST;
    m.options
        .set(code::MESSAGE_TYPE, [MessageType::Discover.to_u8()]);
    m.options
        .set(code::VENDOR_CLASS, b"PXEClient:Arch:00000:UNDI:002001");
    m.options
        .set(code::CLIENT_ARCH, encode_arch_list(&[Arch(0)]));
    if let Some(v) = user_class {
        m.options.set(code::USER_CLASS, v);
    }
    m
}

fn boot_file_for(user_class: Option<&[u8]>) -> String {
    let client = UdpSocket::bind("127.0.0.1:0").unwrap();
    client.set_read_timeout(Some(WAIT)).unwrap();
    let (server, _tree) = rig(&client);
    let target = server.addrs().dhcp[0];
    let wire = discover(user_class).encode(576).unwrap();
    client.send_to(&wire, target).unwrap();
    let mut buf = vec![0u8; 2000];
    let (n, _) = client.recv_from(&mut buf).expect("a DHCP reply");
    let offer = Message::decode(&buf[..n]).unwrap();
    assert_eq!(offer.message_type(), Some(MessageType::Offer));
    let name = String::from_utf8(offer.options.get(code::BOOTFILE_NAME).unwrap().to_vec()).unwrap();
    assert_eq!(
        offer.file,
        name.as_bytes(),
        "file field agrees with option 67"
    );
    name
}

#[test]
fn a_pxe_request_without_option_77_gets_the_boot_program() {
    assert_eq!(boot_file_for(None), "undionly.kpxe");
}

#[test]
fn a_request_with_user_class_ipxe_gets_the_script() {
    // As iPXE sends it (a plain string) and as RFC 3004 lays it out.
    assert_eq!(boot_file_for(Some(b"iPXE")), "chain.ipxe");
    let rfc = UserClasses::encode_rfc3004(&[b"iPXE"]);
    assert_eq!(boot_file_for(Some(&rfc)), "chain.ipxe");
}

#[test]
fn an_unknown_user_class_falls_back_to_the_boot_program() {
    assert_eq!(boot_file_for(Some(b"ipxe")), "undionly.kpxe");
    assert_eq!(boot_file_for(Some(b"somebody-else")), "undionly.kpxe");
}
