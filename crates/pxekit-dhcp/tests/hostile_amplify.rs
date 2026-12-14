//! `boot.hostile.amplify`: a reply is bounded relative to its request and
//! never goes to a broadcast, group or unspecified destination that the
//! request chose for it.

#![allow(clippy::assert_is_empty)]

mod common;

use std::net::{Ipv4Addr, Ipv6Addr, SocketAddrV4, SocketAddrV6};

use common::*;
use pxekit_dhcp::pxe::{Arch, BootItem, PxeVendorOptions};
use pxekit_dhcp::v4::{self, Message, MessageType, ProxyConfig, Received, code};
use pxekit_dhcp::v6;

/// Stated bound for `DHCPv4`: a reply is at most this many times the request,
/// for requests of at least the 240 octets that carry a cookie, and never
/// below the 300 octet BOOTP minimum the reply is padded to.
const V4_FACTOR: usize = 3;
/// Stated bound for `DHCPv6` over and above the fixed answer the
/// configuration implies: this many times the request.
const V6_FACTOR: usize = 3;

fn v4_servers() -> Vec<v4::Server> {
    vec![
        full_server(100, 163),
        proxy_server(ProxyConfig {
            answer_http: true,
            menu: None,
        }),
        proxy_server(ProxyConfig {
            answer_http: true,
            menu: Some(v4::MenuConfig {
                boot_server_type: 1,
                menu_text: "boot menu".into(),
                prompt: "press F8".into(),
                timeout: 3,
            }),
        }),
    ]
}

fn requests() -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    for mt in [
        MessageType::Discover,
        MessageType::Request,
        MessageType::Inform,
        MessageType::Release,
        MessageType::Decline,
    ] {
        for (class, arch) in [("PXEClient", 7u16), ("PXEClient", 0), ("HTTPClient", 16)] {
            let mut m = client(mt, 9);
            as_boot_client(&mut m, class, arch);
            m.options.set_ipv4(code::SERVER_ID, SERVER_IP);
            m.options
                .set_ipv4(code::REQUESTED_IP, Ipv4Addr::new(192, 168, 1, 100));
            m.ciaddr = Ipv4Addr::new(192, 168, 1, 100);
            let v = PxeVendorOptions {
                boot_item: Some(BootItem { kind: 1, layer: 0 }),
                ..Default::default()
            };
            m.options.set(code::VENDOR_SPECIFIC, v.encode().unwrap());
            out.push(m.encode(1472).unwrap());
        }
    }
    out
}

fn src() -> SocketAddrV4 {
    SocketAddrV4::new(Ipv4Addr::new(192, 168, 1, 77), 4011)
}

/// Run `data` through every server and port and return every reply.
fn replies(servers: &mut [v4::Server], data: &[u8], src: SocketAddrV4) -> Vec<v4::Datagram> {
    let mut out = Vec::new();
    for s in servers.iter_mut() {
        for port in [67u16, 4011] {
            out.extend(s.handle(&Received {
                data,
                src,
                local_port: port,
                now: 1,
            }));
        }
    }
    out
}

#[test]
fn v4_reply_is_bounded_by_a_multiple_of_the_request() {
    let mut servers = v4_servers();
    let mut worst = 0usize;
    let mut rng = Xorshift64(0x1234_5678_9ABC_DEF1);
    let mut inputs = requests();
    // Requests trimmed to the least that still reaches the handlers: the
    // header, the cookie, option 53, option 60 and END.
    for base in requests() {
        let m = Message::decode(&base).unwrap();
        let mut tiny = raw_v4(&[53, 1, m.message_type().unwrap().to_u8()]);
        tiny.extend_from_slice(&[60, 9]);
        tiny.extend_from_slice(b"PXEClient");
        tiny.extend_from_slice(&[255]);
        inputs.push(tiny);
    }
    for _ in 0..3000 {
        let mut b = inputs[rng.below(inputs.len())].clone();
        for _ in 0..rng.below(6) {
            let i = rng.below(b.len());
            b[i] = rng.byte();
        }
        inputs.push(b);
    }
    for data in &inputs {
        for d in replies(&mut servers, data, src()) {
            let bound = (V4_FACTOR * data.len()).max(300);
            assert!(
                d.payload.len() <= bound,
                "reply {} for request {}",
                d.payload.len(),
                data.len()
            );
            worst = worst.max(d.payload.len() * 100 / data.len().max(1));
        }
    }
    assert!(worst > 0, "something was answered");
}

#[test]
fn v4_reply_is_bounded_by_the_configured_and_requested_maximum() {
    // A boot target that is as long as option 67 allows for a URL; the reply
    // may use all of max_reply_len but never more, whatever option 57 says.
    let long = format!("http://192.168.1.1/{}", "a".repeat(1100));
    let mut cfg = v4::ServerConfig {
        server_ip: SERVER_IP,
        next_server: SERVER_IP,
        mode: v4::Mode::Proxy(ProxyConfig {
            answer_http: true,
            menu: None,
        }),
        boot: v4::BootTable {
            ipxe: None,
            rules: vec![v4::ArchRule {
                archs: vec![Arch(16)],
                tftp_file: None,
                http_url: Some(long),
                boot_server: None,
            }],
        },
        max_reply_len: 1472,
    };
    let mut s = v4::Server::new(cfg.clone()).unwrap();
    let mut m = client(MessageType::Discover, 3);
    as_boot_client(&mut m, "HTTPClient", 16);
    for asked in [0u16, 575, 576, 1000, 1472, 1473, 9000, 65_535] {
        m.options.set(code::MAX_MESSAGE_SIZE, asked.to_be_bytes());
        let r = send_at(&mut s, &m, from(0), 67, 0);
        // 1100 octets of URL needs 1130+; clients asking for less get nothing
        // rather than a truncated name.
        for d in &r {
            assert!(d.payload.len() <= usize::from(asked).clamp(576, 1472));
        }
        assert_eq!(!r.is_empty(), asked >= 1200, "asked {asked}");
    }
    cfg.max_reply_len = 300;
    let mut s = v4::Server::new(cfg).unwrap();
    m.options
        .set(code::MAX_MESSAGE_SIZE, 65_535u16.to_be_bytes());
    assert!(send_at(&mut s, &m, from(0), 67, 0).is_empty());
}

#[test]
fn a_4011_ack_never_goes_to_a_broadcast_group_or_unspecified_source() {
    let mut s = proxy_server(ProxyConfig {
        answer_http: false,
        menu: None,
    });
    let mut m = pxe_client(MessageType::Request, 1, 7);
    m.options.set_ipv4(code::SERVER_ID, SERVER_IP);
    let ok = SocketAddrV4::new(Ipv4Addr::new(192, 168, 1, 77), 4011);
    assert_eq!(send_at(&mut s, &m, ok, 4011, 0).len(), 1);
    for ip in [
        Ipv4Addr::BROADCAST,
        Ipv4Addr::UNSPECIFIED,
        Ipv4Addr::new(224, 0, 0, 1),
        Ipv4Addr::new(239, 255, 255, 250),
        Ipv4Addr::new(255, 255, 255, 254),
    ] {
        for mt in [MessageType::Request, MessageType::Inform] {
            let mut m = pxe_client(mt, 1, 7);
            m.options.set_ipv4(code::SERVER_ID, SERVER_IP);
            let r = send_at(&mut s, &m, SocketAddrV4::new(ip, 4011), 4011, 0);
            // 255.255.255.254 is reserved class E, not the broadcast.
            let expect = ip == Ipv4Addr::new(255, 255, 255, 254);
            assert_eq!(!r.is_empty(), expect, "{ip} {mt:?}");
        }
    }
    assert!(
        send_at(
            &mut s,
            &m,
            SocketAddrV4::new(ok.ip().to_owned(), 0),
            4011,
            0
        )
        .is_empty()
    );
}

#[test]
fn a_request_cannot_name_a_broadcast_or_group_reply_target() {
    for target in [
        Ipv4Addr::BROADCAST,
        Ipv4Addr::new(224, 0, 0, 251),
        Ipv4Addr::new(239, 1, 1, 1),
    ] {
        // giaddr names the relay the reply goes to.
        let mut s = full_server(100, 103);
        let mut m = pxe_client(MessageType::Discover, 1, 7);
        m.giaddr = target;
        assert!(
            send_at(&mut s, &m, from(0), 67, 0).is_empty(),
            "giaddr {target}"
        );
        // ciaddr names the client a unicast INFORM reply goes to.
        let mut m = pxe_client(MessageType::Inform, 1, 7);
        m.ciaddr = target;
        assert!(
            send_at(&mut s, &m, from(0), 67, 0).is_empty(),
            "ciaddr {target}"
        );
        let mut p = proxy_server(ProxyConfig::default());
        assert!(send_at(&mut p, &m, from(0), 67, 0).is_empty());
    }
    // The same requests with an ordinary target are answered, so the test
    // above is not passing because nothing answers.
    let mut s = full_server(100, 103);
    let mut m = pxe_client(MessageType::Discover, 1, 7);
    m.giaddr = Ipv4Addr::new(10, 0, 0, 1);
    assert_eq!(send_at(&mut s, &m, from(0), 67, 0).len(), 1);
    let mut m = pxe_client(MessageType::Inform, 1, 7);
    m.ciaddr = Ipv4Addr::new(10, 0, 0, 2);
    assert_eq!(send_at(&mut s, &m, from(0), 67, 0).len(), 1);
}

#[test]
fn v4_replies_to_hostile_requests_only_use_expected_destinations() {
    let mut servers = v4_servers();
    let mut rng = Xorshift64(0xCAFE_F00D_DEAD_BEEF);
    let base = requests();
    for _ in 0..4000 {
        let mut b = base[rng.below(base.len())].clone();
        // Randomise the four addresses and the flags: ciaddr, yiaddr,
        // siaddr, giaddr and the broadcast bit.
        for off in [10usize, 11, 12, 13, 14, 15, 24, 25, 26, 27] {
            if rng.below(3) == 0 {
                b[off] = [0, 255, 224, 239, rng.byte()][rng.below(5)];
            }
        }
        for d in replies(&mut servers, &b, src()) {
            let ip = *d.dst.ip();
            if ip.is_broadcast() {
                assert_eq!(d.dst.port(), 68, "broadcast only to the client port");
            } else {
                assert!(!ip.is_multicast(), "reply to group {ip}");
            }
            assert!(!ip.is_unspecified());
            assert!(d.dst.port() != 0);
        }
    }
}

// ----------------------------------------------------------------- DHCPv6

fn v6_server(url: &str) -> v6::Server {
    v6::Server::new(v6::ServerConfig {
        server_duid: vec![0, 3, 0, 1, 2, 3],
        boot: v6::V6BootTable {
            rules: vec![(vec![Arch(7)], url.into())],
            default_url: Some(url.into()),
        },
        params: vec![],
        preference: None,
    })
    .unwrap()
}

fn link_local() -> SocketAddrV6 {
    SocketAddrV6::new(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1), 546, 0, 2)
}

fn ia_na_option(iaid: u32) -> Vec<u8> {
    let mut o = vec![0, 3, 0, 12];
    o.extend_from_slice(&iaid.to_be_bytes());
    o.extend_from_slice(&[0u8; 8]);
    o
}

#[test]
fn v6_reply_to_an_ia_na_flood_is_bounded_by_a_multiple_and_by_one_datagram() {
    let s = v6_server("tftp://h/f");
    for count in [0usize, 1, 10, 100, 1000, 3000, 4090] {
        let mut b = vec![1, 1, 2, 3, 0, 1, 0, 2, 0, 1];
        for i in 0..count {
            b.extend_from_slice(&ia_na_option(u32::try_from(i).unwrap()));
        }
        assert!(b.len() <= 65_507);
        let r = s.handle(&b, link_local());
        for d in &r {
            assert!(d.payload.len() <= 65_507, "{count} IA_NA");
            assert!(
                d.payload.len() <= V6_FACTOR * b.len() + 64,
                "{count} IA_NA: {} for {}",
                d.payload.len(),
                b.len()
            );
        }
        if count <= 1000 {
            assert_eq!(r.len(), 1, "{count}");
        }
    }
}

#[test]
fn v6_reply_to_every_size_of_client_id_is_bounded() {
    let s = v6_server("tftp://h/f");
    for len in (0..=300usize).chain([1000, 20_000, 65_000, 65_500]) {
        let mut b = vec![1, 1, 2, 3, 0, 1];
        let l = u16::try_from(len.min(65_500)).unwrap();
        b.extend_from_slice(&l.to_be_bytes());
        b.extend(std::iter::repeat_n(5u8, len.min(65_500)));
        for d in s.handle(&b, link_local()) {
            assert!(d.payload.len() <= 65_507);
            assert!(d.payload.len() <= b.len() + 64, "len {len}");
        }
        let answered = !s.handle(&b, link_local()).is_empty();
        assert_eq!(answered, len <= 130, "client id of {len}");
    }
}

#[test]
fn v6_reply_with_a_long_boot_url_is_bounded_by_the_configuration() {
    // A small request gets the configured URL back: the multiple is of the
    // configured answer, and that is stated here rather than hidden.
    let url = format!("tftp://h/{}", "u".repeat(1500));
    let s = v6_server(&url);
    let mut b = vec![11, 1, 2, 3, 0, 6, 0, 2, 0, 59];
    b.extend_from_slice(&[0, 61, 0, 2, 0, 7]);
    let r = s.handle(&b, link_local());
    assert_eq!(r.len(), 1);
    let n = r[0].payload.len();
    assert!(n <= url.len() + 64, "{n}");
    assert!(n > url.len());
    // Without the ORO there is no URL at all.
    let b = vec![11, 1, 2, 3];
    let r = s.handle(&b, link_local());
    assert!(r[0].payload.len() <= 4 + 4 + 6);
}

#[test]
fn v6_reply_never_goes_to_a_group_or_unspecified_source() {
    let s = v6_server("tftp://h/f");
    let b = vec![11, 1, 2, 3, 0, 6, 0, 2, 0, 59];
    assert_eq!(s.handle(&b, link_local()).len(), 1);
    for ip in [
        Ipv6Addr::UNSPECIFIED,
        Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 1, 2),
        Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 1),
        Ipv6Addr::new(0xff0e, 0, 0, 0, 0, 0, 0, 1),
    ] {
        assert!(
            s.handle(&b, SocketAddrV6::new(ip, 546, 0, 0)).is_empty(),
            "{ip}"
        );
    }
    let d = &s.handle(&b, link_local())[0];
    assert_eq!(d.dst.port(), 546);
    assert_eq!(d.dst.scope_id(), 2);
}
