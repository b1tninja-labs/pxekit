//! ROADMAP `boot.hostile.fuzz`: a deterministic mutation corpus runs through every parser in the
//! normal test run.
//!
//! The corpus is every packet and every file of `fixtures/`, plus one seed for each protocol the
//! fixtures hold no packet of (`DHCPv6`, a relayed `DHCPv6` message, HTTP). Each seed is flipped
//! one bit at a time and length-edited (every prefix, one octet removed or inserted at each
//! position, each octet set to 0 and to 255, which covers every length field), and every mutant
//! goes to every parser of the workspace and of the sibling codecs, not only to the parser of its
//! own protocol. A parser may refuse; it must not panic. Nothing here draws a random number.

#![allow(clippy::assert_is_empty)]

use std::fs;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddrV4, SocketAddrV6};
use std::path::{Path, PathBuf};

use pxekit_dhcp::pxe::{Arch, ClientUuid, Ndi, PxeVendorOptions, VendorClass, parse_arch_list};
use pxekit_dhcp::user_class::UserClasses;
use pxekit_dhcp::v4::{self, BootOptions};
use pxekit_dhcp::v6::vendor_class::VendorClassOption;
use pxekit_dhcp::v6::{self, Duid, IaAddr, IaNa, StatusCode};
use pxekit_dhcp::{classify, uri};
use pxeserve::config::RawConfig;

/// Call `f` with every mutant of `seed`.
fn mutants(seed: &[u8], mut f: impl FnMut(&[u8])) {
    let mut b = seed.to_vec();
    f(&b);
    for i in 0..b.len() {
        let was = b[i];
        for bit in 0..8 {
            b[i] = was ^ (1 << bit);
            f(&b);
        }
        for v in [0, 255] {
            b[i] = v;
            f(&b);
        }
        b[i] = was;
    }
    for i in 0..seed.len() {
        f(&seed[..i]);
        let mut shorter = seed.to_vec();
        shorter.remove(i);
        f(&shorter);
        let mut longer = seed.to_vec();
        longer.insert(i, seed[i]);
        f(&longer);
    }
}

struct Parsers {
    v4: Vec<v4::Server>,
    v6: v6::Server,
}

impl Parsers {
    fn new() -> Self {
        let ip = Ipv4Addr::new(192, 0, 2, 1);
        let table = v4::BootTable {
            ipxe: None,
            rules: vec![v4::ArchRule {
                archs: vec![Arch(0), Arch(7)],
                tftp_file: Some("boot.0".into()),
                http_url: Some("http://192.0.2.1/x.efi".into()),
                boot_server: None,
            }],
        };
        let server = |mode| {
            v4::Server::new(v4::ServerConfig {
                server_ip: ip,
                next_server: ip,
                mode,
                boot: table.clone(),
                max_reply_len: 1472,
            })
            .unwrap()
        };
        let full = server(v4::Mode::Full(v4::PoolConfig {
            first: Ipv4Addr::new(192, 0, 2, 10),
            last: Ipv4Addr::new(192, 0, 2, 20),
            subnet_mask: Ipv4Addr::new(255, 255, 255, 0),
            routers: vec![ip],
            dns: vec![ip],
            lease_secs: 60,
            offer_hold_secs: 10,
        }))
        .with_bootp(v4::BootpConfig {
            boot_file: "boot.0".into(),
            automatic_addresses: true,
        })
        .unwrap();
        let proxy = server(v4::Mode::Proxy(v4::ProxyConfig {
            answer_http: true,
            menu: None,
        }));
        let v6 = v6::Server::new(v6::ServerConfig {
            server_duid: vec![0, 3, 0, 1, 2, 3],
            boot: v6::V6BootTable {
                rules: Vec::new(),
                default_url: Some("tftp://[2001:db8::1]/x".into()),
            },
            params: vec!["quiet".into()],
            preference: None,
        })
        .unwrap();
        Self {
            v4: vec![full, proxy],
            v6,
        }
    }

    /// Every parser of a byte string.
    fn feed(&mut self, b: &[u8]) {
        if let Ok(m) = v4::Message::decode(b) {
            let o = &m.options;
            let _ = (o.subnet_mask(), o.routers(), o.dns_servers());
            let _ = (o.requested_address(), o.lease_time(), o.server_identifier());
            let _ = (o.parameter_request_list(), o.maximum_message_size());
            let _ = (o.vendor_class_identifier(), o.client_identifier());
            let _ = (o.tftp_server_name(), o.bootfile_name());
            let _ = classify::classify(o.get(60), o.get(93));
            for (_, v) in o.iter() {
                option_values(v);
            }
        }
        for s in &mut self.v4 {
            for local_port in [67, 4011] {
                for d in s.handle(&v4::Received {
                    data: b,
                    src: SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 7), 68),
                    local_port,
                    now: 0,
                }) {
                    v4::Message::decode(&d.payload).expect("the server emitted a bad packet");
                }
            }
        }
        if let Ok(m) = v6::Message::decode(b) {
            let _ = (m.oro(), m.client_id(), m.server_id());
            for o in &m.options {
                option_values(&o.data);
            }
        }
        let src = SocketAddrV6::new(Ipv6Addr::LOCALHOST, 546, 0, 0);
        let _ = self.v6.handle(b, src);
        option_values(b);
        let _ = tftpkit::packet::Packet::decode(b);
        let _ = pxekit_http::parse_head(b, &pxekit_http::Limits::default());
        // The HTTP connection as the server drives it: head, `Range`, conditions and path.
        let mut files = pxekit_http::MemoryFiles::new();
        files.insert("/boot/x.efi", vec![7; 16]);
        let mut session = pxekit_http::Session::new(files, pxekit_http::Config::default());
        let _ = session.feed(b);
        let mut out = [0; 2048];
        let _ = session.poll_transmit(&mut out);
        let _ = pxekit_fixtures::parse(b);
        if let Ok(s) = std::str::from_utf8(b) {
            let _ = uri::parse(s);
            let _ = uri::BootUri::http_boot(s);
            let _ = uri::BootUri::http_boot_long(s);
            let _ = uri::BootUri::boot_file_url(s);
            let _ = pxeserve::cli::parse(s.split_whitespace().map(str::to_owned));
            let _ = RawConfig::parse(s, "mutant");
            let _ = pxekit_http::sanitize_path(s);
            let _ = pxekit_http::evaluate_range(Some(s), 100);
        }
    }
}

/// The parsers that read one option value.
fn option_values(v: &[u8]) {
    let _ = parse_arch_list(v);
    let _ = Ndi::parse(v);
    let _ = ClientUuid::parse(v);
    let _ = VendorClass::parse(v);
    let _ = PxeVendorOptions::decode(v);
    let _ = UserClasses::parse(v);
    let _ = VendorClassOption::decode(v);
    let _ = Duid::decode(v);
    let _ = IaNa::decode(v);
    let _ = IaAddr::decode(v);
    let _ = StatusCode::decode(v);
    let _ = v6::parse_bootfile_params(v);
}

fn fixture_files() -> Vec<PathBuf> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures");
    let mut out = Vec::new();
    for dir in ["hyperv", "qemu", "synthetic"] {
        let Ok(entries) = fs::read_dir(root.join(dir)) else {
            continue;
        };
        for e in entries {
            let p = e.unwrap().path();
            if p.extension().is_some_and(|x| x == "fixture") {
                out.push(p);
            }
        }
    }
    out.sort();
    out
}

/// Distinct packet payloads of the fixtures. A long packet is cut to its first 600 octets so the
/// mutation count stays small: what follows in those packets is TFTP file data.
fn packet_seeds() -> Vec<Vec<u8>> {
    let mut seeds: Vec<Vec<u8>> = Vec::new();
    for path in fixture_files() {
        let fx = pxekit_fixtures::parse(&fs::read(&path).unwrap())
            .unwrap_or_else(|e| panic!("{}: {e:?}", path.display()));
        for p in fx.packets {
            let seed = p.data[..p.data.len().min(600)].to_vec();
            if !seeds.contains(&seed) {
                seeds.push(seed);
            }
        }
    }
    seeds
}

/// Seeds for what no fixture holds yet.
fn other_seeds() -> Vec<Vec<u8>> {
    let mut m = v6::Message::new(v6::MessageType::Solicit, [1, 2, 3]);
    m.set(v6::code::CLIENTID, [0, 3, 0, 1, 2, 3]);
    m.set_oro(&[59, 60]);
    m.set(
        v6::vendor_class::OPTION_VENDOR_CLASS,
        v6::vendor_class::reply_item(343, pxekit_dhcp::pxe::ClientKind::Pxe).unwrap(),
    );
    let solicit = m.encode().unwrap();
    // Two Relay-forward layers (RFC 9915 section 9): type 12, hop count, two addresses, then the
    // Relay Message option (9).
    let mut relayed = solicit.clone();
    for hop in [0, 1] {
        let mut layer = vec![12, hop];
        layer.extend_from_slice(&[Ipv6Addr::LOCALHOST.octets(); 2].concat());
        layer.extend_from_slice(&[0, 9]);
        layer.extend_from_slice(&u16::try_from(relayed.len()).unwrap().to_be_bytes());
        layer.extend_from_slice(&relayed);
        relayed = layer;
    }
    vec![
        solicit,
        relayed,
        b"GET /boot/x.efi?a=%2e HTTP/1.1\r\nHost: [::1]:80\r\nRange: bytes=0-1,-2\r\n\r\n".to_vec(),
        b"http://user@[2001:db8::1]:80/a%20b?c#d".to_vec(),
        b"root = .\nmode = proxydhcp\nbind = 127.0.0.1\nboot.7 = a.efi\n".to_vec(),
        b"--bind 127.0.0.1 --root . --arch 7=a.efi --limit max_leases=2 --print-config".to_vec(),
    ]
}

#[test]
fn every_parser_survives_bit_flips_and_length_edits_of_the_fixtures() {
    let fixtures = packet_seeds();
    assert!(fixtures.len() >= 10, "the fixtures were found");
    let mut parsers = Parsers::new();
    // The relayed seed is well formed: the server answers it.
    let src = SocketAddrV6::new(Ipv6Addr::LOCALHOST, 547, 0, 0);
    assert_eq!(parsers.v6.handle(&other_seeds()[1], src).len(), 1);
    let mut count = 0usize;
    for seed in fixtures.iter().chain(&other_seeds()) {
        mutants(seed, |b| {
            parsers.feed(b);
            count += 1;
        });
    }
    assert!(count > 50_000, "{count}");
}

/// The fixture files themselves are input to a parser too.
#[test]
fn the_fixture_parser_survives_bit_flips_and_length_edits_of_the_files() {
    let files = fixture_files();
    assert!(!files.is_empty());
    for path in files {
        let text = fs::read(&path).unwrap();
        // The header and the first packet: every later packet has the same shape.
        let seed = &text[..text.len().min(1500)];
        mutants(seed, |b| {
            let _ = pxekit_fixtures::parse(b);
        });
    }
}
