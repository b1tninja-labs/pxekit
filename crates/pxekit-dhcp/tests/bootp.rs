//! ROADMAP `dhcp4.bootp`: a request without option 53 is a BOOTP client (RFC 1534 section 2),
//! answered when the administrator switched that on, with `file` and `siaddr` filled and no DHCP
//! message type (RFC 951 section 7.3, RFC 1542 section 5.4).

#![allow(clippy::assert_is_empty)]

mod common;

use std::net::{Ipv4Addr, SocketAddrV4};

use common::*;
use pxekit_dhcp::v4::{
    BootpConfig, Datagram, MAGIC_COOKIE, Message, MessageType, Op, ProxyConfig, Server, code,
};

const FILE: &str = "boot/legacy.0";
/// Option overload (RFC 2132 section 9.3).
const OVERLOAD: u8 = 52;

fn bootp(automatic_addresses: bool) -> BootpConfig {
    BootpConfig {
        boot_file: FILE.into(),
        automatic_addresses,
    }
}

fn server(automatic_addresses: bool) -> Server {
    full_server(100, 101)
        .with_bootp(bootp(automatic_addresses))
        .unwrap()
}

fn proxy() -> Server {
    proxy_server(ProxyConfig {
        answer_http: true,
        menu: None,
    })
    .with_bootp(bootp(false))
    .unwrap()
}

/// A BOOTREQUEST with the magic cookie and no option.
fn request(n: u8) -> Message {
    let mut m = Message::new(Op::Request);
    m.xid = 0x2000 + u32::from(n);
    m.chaddr[..6].copy_from_slice(&mac(n));
    m
}

#[test]
fn a_bootp_client_gets_file_and_siaddr_and_no_message_type() {
    let mut s = server(true);
    let (d, r) = only(send(&mut s, &request(1)));
    assert_eq!(r.op, Op::Reply);
    assert_eq!(r.xid, 0x2001);
    assert_eq!(r.file, FILE.as_bytes());
    assert_eq!(r.siaddr, SERVER_IP);
    assert_eq!(r.yiaddr, Ipv4Addr::new(192, 168, 1, 100));
    for c in [
        code::MESSAGE_TYPE,
        code::SERVER_ID,
        code::LEASE_TIME,
        code::RENEWAL_TIME,
        code::REBINDING_TIME,
        OVERLOAD,
    ] {
        assert!(!r.options.contains(c), "option {c}");
    }
    assert_eq!(
        r.options.get_ipv4(code::SUBNET_MASK),
        Some(Ipv4Addr::new(255, 255, 255, 0))
    );
    assert_eq!(
        r.options.get_ipv4(code::ROUTER),
        Some(Ipv4Addr::new(192, 168, 1, 254))
    );
    assert_eq!(
        r.options.get_ipv4(code::DNS),
        Some(Ipv4Addr::new(192, 168, 1, 53))
    );
    assert_eq!(d.payload.len(), 300, "a BOOTP packet is 300 octets");
    assert_eq!(d.src_port, 67);
}

#[test]
fn a_request_without_the_cookie_is_answered_with_a_zero_vendor_area() {
    let mut s = server(true);
    let mut bytes = request(1).encode(1472).unwrap();
    bytes[236..].fill(0);
    let out = s.handle(&pxekit_dhcp::v4::Received {
        data: &bytes,
        src: from(0),
        local_port: 67,
        now: 0,
    });
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].payload.len(), 300);
    assert!(out[0].payload[236..].iter().all(|b| *b == 0));
    let r = Message::decode(&out[0].payload).unwrap();
    assert_eq!(r.file, FILE.as_bytes());
    assert_eq!(r.yiaddr, Ipv4Addr::new(192, 168, 1, 100));
}

#[test]
fn bootp_is_off_unless_the_administrator_turns_it_on() {
    let mut full = full_server(100, 101);
    assert!(send(&mut full, &request(1)).is_empty());
    let mut proxied = proxy_server(ProxyConfig {
        answer_http: true,
        menu: None,
    });
    let mut m = request(1);
    m.ciaddr = Ipv4Addr::new(192, 168, 1, 7);
    assert!(send(&mut proxied, &m).is_empty());
}

#[test]
fn automatic_addresses_have_their_own_switch_and_the_lease_never_ends() {
    // Off: a client with no address is silently discarded, one with an address is answered.
    let mut off = server(false);
    assert!(send(&mut off, &request(1)).is_empty());
    let mut m = request(1);
    m.ciaddr = Ipv4Addr::new(192, 168, 1, 7);
    let (d, r) = only(send(&mut off, &m));
    assert_eq!(r.yiaddr, Ipv4Addr::UNSPECIFIED);
    assert_eq!(r.ciaddr, m.ciaddr);
    assert_eq!(d.dst, SocketAddrV4::new(m.ciaddr, 68));

    // On: the address stays the client's for good, so a later DHCP client cannot have it.
    let mut s = server(true);
    let (_, first) = only(send(&mut s, &request(1)));
    let much_later = u64::MAX - 1;
    let discover = client(MessageType::Discover, 2);
    let (_, offer) = only(send_at(&mut s, &discover, from(0), 67, much_later));
    assert_ne!(offer.yiaddr, first.yiaddr);
    let (_, again) = only(send_at(&mut s, &request(1), from(0), 67, much_later));
    assert_eq!(again.yiaddr, first.yiaddr);
    // The pool of two is now one BOOTP client and one held offer: no third address.
    assert!(send_at(&mut s, &request(3), from(0), 67, much_later).is_empty());
}

#[test]
fn replies_are_addressed_by_ciaddr_then_giaddr_then_the_broadcast_flag() {
    let to = |m: &Message| -> Datagram { only(send(&mut server(true), m)).0 };
    let relay = Ipv4Addr::new(10, 0, 0, 1);

    let mut m = request(1);
    let d = to(&m);
    assert_eq!(
        d.dst,
        SocketAddrV4::new(Ipv4Addr::new(192, 168, 1, 100), 68)
    );
    assert_eq!(d.dst_hw.as_deref(), Some(&mac(1)[..]));

    m.flags = 0x8000;
    assert_eq!(to(&m).dst, SocketAddrV4::new(Ipv4Addr::BROADCAST, 68));

    m.giaddr = relay;
    assert_eq!(to(&m).dst, SocketAddrV4::new(relay, 67));

    m.ciaddr = Ipv4Addr::new(192, 168, 1, 7);
    assert_eq!(to(&m).dst, SocketAddrV4::new(m.ciaddr, 68));
}

#[test]
fn a_proxy_answers_a_bootp_client_that_has_an_address_and_assigns_none() {
    let mut s = proxy();
    assert!(send(&mut s, &request(1)).is_empty());
    let mut m = request(1);
    m.ciaddr = Ipv4Addr::new(192, 168, 1, 7);
    let (_, r) = only(send(&mut s, &m));
    assert_eq!(r.file, FILE.as_bytes());
    assert_eq!(r.yiaddr, Ipv4Addr::UNSPECIFIED);
    assert!(r.options.is_empty());
}

#[test]
fn a_message_with_option_53_is_never_treated_as_bootp() {
    let mut s = server(true);
    for bad in [&[0u8][..], &[99], &[1, 1], &[]] {
        let mut m = request(1);
        m.options.set(code::MESSAGE_TYPE, bad);
        assert!(send(&mut s, &m).is_empty(), "option 53 = {bad:?}");
    }
}

#[test]
fn requests_that_are_not_for_this_server_are_discarded() {
    let mut s = server(true);
    let mut other_server = request(1);
    other_server.sname = b"elsewhere".to_vec();
    assert!(send(&mut s, &other_server).is_empty());
    let mut other_file = request(1);
    other_file.file = b"vmunix".to_vec();
    assert!(send(&mut s, &other_file).is_empty());
    let mut same_file = request(1);
    same_file.file = FILE.as_bytes().to_vec();
    assert_eq!(send(&mut s, &same_file).len(), 1);
    assert!(send_at(&mut s, &request(1), from(0), 4011, 0).is_empty());
    let mut multicast = request(1);
    multicast.ciaddr = Ipv4Addr::new(224, 0, 0, 1);
    assert!(send(&mut s, &multicast).is_empty());
    let mut relayed = request(1);
    relayed.giaddr = Ipv4Addr::BROADCAST;
    assert!(send(&mut s, &relayed).is_empty());
    let mut reply = request(1);
    reply.op = Op::Reply;
    assert!(send(&mut s, &reply).is_empty());
}

#[test]
fn vendor_extensions_that_do_not_fit_are_left_out_without_overload() {
    let mut p = pool(100, 101);
    p.routers = vec![SERVER_IP; 14];
    p.dns = vec![SERVER_IP; 2];
    let mut s = Server::new(pxekit_dhcp::v4::ServerConfig {
        server_ip: SERVER_IP,
        next_server: SERVER_IP,
        mode: pxekit_dhcp::v4::Mode::Full(p),
        boot: boot_table(),
        max_reply_len: 1472,
    })
    .unwrap()
    .with_bootp(bootp(true))
    .unwrap();
    let (d, r) = only(send(&mut s, &request(1)));
    assert_eq!(d.payload.len(), 300);
    assert_eq!(&d.payload[236..240], &MAGIC_COOKIE);
    assert!(r.options.contains(code::SUBNET_MASK));
    // 59 octets of room: the mask takes 6, 14 routers would take 58, two name servers 10.
    assert!(!r.options.contains(code::ROUTER));
    assert!(r.options.contains(code::DNS));
    assert!(!r.options.contains(OVERLOAD));
    assert_eq!(r.file, FILE.as_bytes());
}

#[test]
fn the_bootp_configuration_is_checked() {
    let with = |file: &str, automatic_addresses| {
        full_server(100, 101).with_bootp(BootpConfig {
            boot_file: file.into(),
            automatic_addresses,
        })
    };
    assert!(with("", false).is_err());
    assert!(with(&"f".repeat(128), false).is_err());
    assert!(with("a\0b", false).is_err());
    assert!(with(&"f".repeat(127), true).is_ok());
    let proxy = proxy_server(ProxyConfig {
        answer_http: true,
        menu: None,
    });
    assert!(proxy.with_bootp(bootp(true)).is_err());
}

#[test]
fn every_prefix_and_bit_flip_of_a_bootp_request_is_safe() {
    let mut m = request(1);
    m.giaddr = Ipv4Addr::new(10, 0, 0, 1);
    let data = m.encode(300).unwrap();
    let mut s = server(true);
    let mut feed = |b: &[u8]| {
        for d in s.handle(&pxekit_dhcp::v4::Received {
            data: b,
            src: from(0),
            local_port: 67,
            now: 0,
        }) {
            assert!(d.payload.len() <= b.len().max(300));
            Message::decode(&d.payload).expect("reply decodes");
        }
    };
    for cut in 0..=data.len() {
        feed(&data[..cut]);
    }
    let mut b = data.clone();
    for i in 0..b.len() {
        for bit in 0..8 {
            b[i] ^= 1 << bit;
            feed(&b);
            b[i] ^= 1 << bit;
        }
    }
}

#[test]
fn a_vendor_extension_is_sized_with_its_code_and_length_octets() {
    // 53 octets are left after the mask: 13 routers need 54, 12 need 50.
    for (routers, fits) in [(12, true), (13, false)] {
        let mut p = pool(100, 101);
        p.routers = vec![SERVER_IP; routers];
        p.dns = Vec::new();
        let mut s = Server::new(pxekit_dhcp::v4::ServerConfig {
            server_ip: SERVER_IP,
            next_server: SERVER_IP,
            mode: pxekit_dhcp::v4::Mode::Full(p),
            boot: boot_table(),
            max_reply_len: 1472,
        })
        .unwrap()
        .with_bootp(bootp(true))
        .unwrap();
        let (_, r) = only(send(&mut s, &request(1)));
        assert_eq!(r.options.contains(code::ROUTER), fits, "{routers} routers");
    }
}

#[test]
fn a_bootp_client_without_a_hardware_address_is_given_no_address() {
    let mut s = server(true);
    let mut m = request(1);
    m.hlen = 0;
    assert!(send(&mut s, &m).is_empty());
}
