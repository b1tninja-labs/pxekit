//! State-machine flows for the `DHCPv4` server, full and proxy modes.
#![allow(
    clippy::many_single_char_names,
    clippy::assert_is_empty,
    clippy::cast_possible_truncation
)]

mod common;

use std::net::{Ipv4Addr, SocketAddrV4};

use common::*;
use pxekit_dhcp::pxe::{BootItem, PxeVendorOptions, discovery, server_type};
use pxekit_dhcp::v4::{MIN_PACKET, MenuConfig};
use pxekit_dhcp::v4::{MessageType, Mode, Op, PROXY_PORT, ProxyConfig, Server, ServerConfig, code};

const BCAST: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::BROADCAST, 68);

// ------------------------------------------------------------ full: offers

#[test]
fn discover_gets_offer_with_bios_boot_file() {
    let mut s = full_server(100, 110);
    let mut d = pxe_client(MessageType::Discover, 1, 0);
    d.flags = 0x8000;
    let (dg, o) = only(send(&mut s, &d));
    assert_eq!(dg.dst, BCAST);
    assert_eq!(dg.src_port, 67);
    assert!(dg.dst_hw.is_none());
    assert!(dg.payload.len() >= MIN_PACKET);
    assert_eq!(o.op, Op::Reply);
    assert_eq!(o.message_type(), Some(MessageType::Offer));
    assert_eq!(o.xid, d.xid);
    assert_eq!(o.chaddr, d.chaddr);
    assert_eq!(o.yiaddr, Ipv4Addr::new(192, 168, 1, 100));
    assert_eq!(o.siaddr, SERVER_IP);
    assert_eq!(o.file, b"undionly.kpxe");
    assert_eq!(
        text(&o, code::BOOTFILE_NAME).as_deref(),
        Some("undionly.kpxe")
    );
    assert_eq!(
        text(&o, code::TFTP_SERVER_NAME).as_deref(),
        Some("192.168.1.1")
    );
    assert_eq!(text(&o, code::VENDOR_CLASS).as_deref(), Some("PXEClient"));
    assert_eq!(o.options.get_ipv4(code::SERVER_ID), Some(SERVER_IP));
    assert_eq!(o.options.get_u32(code::LEASE_TIME), Some(3600));
    assert_eq!(o.options.get_u32(code::RENEWAL_TIME), Some(1800));
    assert_eq!(o.options.get_u32(code::REBINDING_TIME), Some(3150));
    assert_eq!(
        o.options.get_ipv4(code::SUBNET_MASK),
        Some(Ipv4Addr::new(255, 255, 255, 0))
    );
    assert_eq!(o.options.get(code::ROUTER), Some(&[192, 168, 1, 254][..]));
    assert_eq!(o.options.get(code::DNS), Some(&[192, 168, 1, 53][..]));
    // RFC 4578 sections 2.1-2.3: 93, 94 and 97 echoed.
    for c in [code::CLIENT_ARCH, code::CLIENT_NDI, code::CLIENT_UUID] {
        assert_eq!(o.options.get(c), d.options.get(c), "option {c}");
    }
}

#[test]
fn unicast_offer_targets_yiaddr_with_hardware_address() {
    let mut s = full_server(100, 110);
    let (dg, o) = only(send(&mut s, &client(MessageType::Discover, 3)));
    assert_eq!(dg.dst, SocketAddrV4::new(o.yiaddr, 68));
    assert_eq!(dg.dst_hw.as_deref(), Some(&mac(3)[..]));
}

#[test]
fn relayed_discover_is_answered_to_giaddr() {
    let mut s = full_server(100, 110);
    let mut d = client(MessageType::Discover, 1);
    d.giaddr = Ipv4Addr::new(10, 9, 8, 7);
    let (dg, o) = only(send(&mut s, &d));
    assert_eq!(dg.dst, SocketAddrV4::new(d.giaddr, 67));
    assert_eq!(o.giaddr, d.giaddr);
}

#[test]
fn boot_file_follows_client_architecture() {
    let mut s = full_server(100, 120);
    let cases = [
        (0u16, Some("undionly.kpxe")),
        (7, Some("snp.efi")),
        (9, Some("snp.efi")),
        (6, Some("snp32.efi")),
        (11, None),
        (2, None),
    ];
    for (i, (arch, want)) in cases.into_iter().enumerate() {
        let (_, o) = only(send(
            &mut s,
            &pxe_client(MessageType::Discover, 10 + i as u8, arch),
        ));
        assert_eq!(
            text(&o, code::BOOTFILE_NAME).as_deref(),
            want,
            "arch {arch}"
        );
        assert_eq!(o.message_type(), Some(MessageType::Offer), "still an offer");
    }
}

#[test]
fn architecture_list_uses_first_match_in_preference_order() {
    let mut s = full_server(100, 110);
    let mut d = pxe_client(MessageType::Discover, 1, 0);
    // Client prefers 11 (no rule), then 6, then 0.
    d.options.set(code::CLIENT_ARCH, [0, 11, 0, 6, 0, 0]);
    let (_, o) = only(send(&mut s, &d));
    assert_eq!(text(&o, code::BOOTFILE_NAME).as_deref(), Some("snp32.efi"));
}

#[test]
fn missing_arch_option_falls_back_to_vendor_class_then_bios() {
    let mut s = full_server(100, 110);
    let mut d = client(MessageType::Discover, 1);
    d.options
        .set(code::VENDOR_CLASS, "PXEClient:Arch:00007:UNDI:003016");
    let (_, o) = only(send(&mut s, &d));
    assert_eq!(text(&o, code::BOOTFILE_NAME).as_deref(), Some("snp.efi"));
    let mut d = client(MessageType::Discover, 2);
    d.options.set(code::VENDOR_CLASS, "PXEClient");
    let (_, o) = only(send(&mut s, &d));
    assert_eq!(
        text(&o, code::BOOTFILE_NAME).as_deref(),
        Some("undionly.kpxe")
    );
}

#[test]
fn malformed_arch_option_is_ignored_not_fatal() {
    let mut s = full_server(100, 110);
    let mut d = pxe_client(MessageType::Discover, 1, 7);
    d.options.set(code::CLIENT_ARCH, [0, 7, 0]); // odd length
    let (_, o) = only(send(&mut s, &d));
    // Falls back to the Arch field of option 60 (7).
    assert_eq!(text(&o, code::BOOTFILE_NAME).as_deref(), Some("snp.efi"));
}

#[test]
fn http_client_gets_url_and_httpclient_class() {
    let mut s = full_server(100, 110);
    let mut d = client(MessageType::Discover, 1);
    as_boot_client(&mut d, "HTTPClient", 7);
    let (_, o) = only(send(&mut s, &d));
    assert_eq!(
        text(&o, code::BOOTFILE_NAME).as_deref(),
        Some("http://192.168.1.1/boot/x64.efi")
    );
    assert_eq!(text(&o, code::VENDOR_CLASS).as_deref(), Some("HTTPClient"));
    assert!(o.file.is_empty());
    assert_eq!(o.siaddr, Ipv4Addr::UNSPECIFIED);
    assert!(!o.options.contains(code::TFTP_SERVER_NAME));
    // The HTTP-only row is used for arch 16, which has no TFTP file.
    let mut d = client(MessageType::Discover, 2);
    as_boot_client(&mut d, "HTTPClient", 16);
    let (_, o) = only(send(&mut s, &d));
    assert_eq!(
        text(&o, code::BOOTFILE_NAME).as_deref(),
        Some("http://192.168.1.1/boot/x64http.efi")
    );
    // A PXEClient of arch 16 has no TFTP file: plain offer.
    let (_, o) = only(send(&mut s, &pxe_client(MessageType::Discover, 3, 16)));
    assert!(!o.options.contains(code::BOOTFILE_NAME));
    // An HTTPClient of arch 0 has no URL.
    let mut d = client(MessageType::Discover, 4);
    as_boot_client(&mut d, "HTTPClient", 0);
    let (_, o) = only(send(&mut s, &d));
    assert!(!o.options.contains(code::BOOTFILE_NAME));
}

#[test]
fn non_boot_client_gets_plain_lease() {
    let mut s = full_server(100, 110);
    let (_, o) = only(send(&mut s, &client(MessageType::Discover, 1)));
    assert_eq!(o.yiaddr, Ipv4Addr::new(192, 168, 1, 100));
    for c in [
        code::BOOTFILE_NAME,
        code::TFTP_SERVER_NAME,
        code::VENDOR_CLASS,
    ] {
        assert!(!o.options.contains(c));
    }
    assert!(o.file.is_empty());
}

#[test]
fn requested_ip_is_honoured_when_free() {
    let mut s = full_server(100, 110);
    let mut d = client(MessageType::Discover, 1);
    d.options
        .set_ipv4(code::REQUESTED_IP, Ipv4Addr::new(192, 168, 1, 105));
    let (_, o) = only(send(&mut s, &d));
    assert_eq!(o.yiaddr, Ipv4Addr::new(192, 168, 1, 105));
    // Outside the pool: ignored.
    let mut d = client(MessageType::Discover, 2);
    d.options
        .set_ipv4(code::REQUESTED_IP, Ipv4Addr::new(192, 168, 1, 200));
    let (_, o) = only(send(&mut s, &d));
    assert_eq!(o.yiaddr, Ipv4Addr::new(192, 168, 1, 100));
}

#[test]
fn same_client_is_offered_the_same_address() {
    let mut s = full_server(100, 110);
    let (_, a) = only(send(&mut s, &client(MessageType::Discover, 1)));
    let (_, b) = only(send(&mut s, &client(MessageType::Discover, 1)));
    assert_eq!(a.yiaddr, b.yiaddr);
    // A different client identifier on the same MAC is a different client.
    let mut c = client(MessageType::Discover, 1);
    c.options.set(code::CLIENT_ID, [1, 2, 3]);
    let (_, c) = only(send(&mut s, &c));
    assert_ne!(c.yiaddr, a.yiaddr);
}

#[test]
fn pool_exhaustion_is_silent_and_expiry_frees_addresses() {
    let mut s = full_server(100, 101);
    assert_eq!(
        send_at(&mut s, &client(MessageType::Discover, 1), from(0), 67, 0).len(),
        1
    );
    assert_eq!(
        send_at(&mut s, &client(MessageType::Discover, 2), from(0), 67, 0).len(),
        1
    );
    assert!(send_at(&mut s, &client(MessageType::Discover, 3), from(0), 67, 30).is_empty());
    // Offer hold is 60 s.
    assert_eq!(
        send_at(&mut s, &client(MessageType::Discover, 3), from(0), 67, 60).len(),
        1
    );
}

// ------------------------------------------------------------ full: requests

#[test]
fn selecting_request_is_acked_and_lease_is_bound() {
    let mut s = full_server(100, 110);
    let ack = acquire(&mut s, 1, 0);
    assert_eq!(ack.yiaddr, Ipv4Addr::new(192, 168, 1, 100));
    assert_eq!(ack.options.get_u32(code::LEASE_TIME), Some(3600));
    // Bound lease outlives the 60 s offer hold: another client does not get it.
    let (_, o) = only(send_at(
        &mut s,
        &client(MessageType::Discover, 2),
        from(0),
        67,
        1000,
    ));
    assert_ne!(o.yiaddr, ack.yiaddr);
    // And is gone after the lease time.
    let (_, o) = only(send_at(
        &mut s,
        &client(MessageType::Discover, 9),
        from(0),
        67,
        3600,
    ));
    assert_eq!(o.message_type(), Some(MessageType::Offer));
}

#[test]
fn ack_carries_boot_info_for_pxe_clients() {
    let mut s = full_server(100, 110);
    let (_, o) = only(send(&mut s, &pxe_client(MessageType::Discover, 1, 7)));
    let mut r = pxe_client(MessageType::Request, 1, 7);
    r.options.set_ipv4(code::SERVER_ID, SERVER_IP);
    r.options.set_ipv4(code::REQUESTED_IP, o.yiaddr);
    let (_, ack) = only(send(&mut s, &r));
    assert_eq!(ack.message_type(), Some(MessageType::Ack));
    assert_eq!(ack.file, b"snp.efi");
    assert_eq!(text(&ack, code::VENDOR_CLASS).as_deref(), Some("PXEClient"));
}

#[test]
fn request_for_another_server_is_silent_and_drops_our_offer() {
    let mut s = full_server(100, 110);
    let (_, o) = only(send(&mut s, &client(MessageType::Discover, 1)));
    let mut r = client(MessageType::Request, 1);
    r.options
        .set_ipv4(code::SERVER_ID, Ipv4Addr::new(192, 168, 1, 2));
    r.options.set_ipv4(code::REQUESTED_IP, o.yiaddr);
    assert!(send(&mut s, &r).is_empty());
    // Our offer was released: a late request to us is a NAK.
    let mut r = client(MessageType::Request, 1);
    r.options.set_ipv4(code::SERVER_ID, SERVER_IP);
    r.options.set_ipv4(code::REQUESTED_IP, o.yiaddr);
    let (dg, nak) = only(send(&mut s, &r));
    assert_eq!(nak.message_type(), Some(MessageType::Nak));
    assert_eq!(dg.dst, BCAST);
    assert_eq!(nak.yiaddr, Ipv4Addr::UNSPECIFIED);
}

#[test]
fn selecting_request_for_wrong_address_is_nak() {
    let mut s = full_server(100, 110);
    only(send(&mut s, &client(MessageType::Discover, 1)));
    let mut r = client(MessageType::Request, 1);
    r.options.set_ipv4(code::SERVER_ID, SERVER_IP);
    r.options
        .set_ipv4(code::REQUESTED_IP, Ipv4Addr::new(192, 168, 1, 109));
    let (_, nak) = only(send(&mut s, &r));
    assert_eq!(nak.message_type(), Some(MessageType::Nak));
    assert!(nak.options.contains(code::MESSAGE));
    assert_eq!(nak.options.get_ipv4(code::SERVER_ID), Some(SERVER_IP));
}

#[test]
fn nak_via_relay_sets_broadcast_flag_and_goes_to_giaddr() {
    let mut s = full_server(100, 110);
    let mut r = client(MessageType::Request, 1);
    r.giaddr = Ipv4Addr::new(10, 1, 1, 1);
    r.options.set_ipv4(code::SERVER_ID, SERVER_IP);
    r.options
        .set_ipv4(code::REQUESTED_IP, Ipv4Addr::new(192, 168, 1, 100));
    let (dg, nak) = only(send(&mut s, &r));
    assert_eq!(dg.dst, SocketAddrV4::new(r.giaddr, 67));
    assert!(nak.broadcast());
}

#[test]
fn init_reboot_cases() {
    let mut s = full_server(100, 110);
    let ack = acquire(&mut s, 1, 0);
    let reboot = |n: u8, ip: Ipv4Addr| {
        let mut r = client(MessageType::Request, n);
        r.options.set_ipv4(code::REQUESTED_IP, ip);
        r
    };
    // Right address: ACK.
    let (_, a) = only(send_at(&mut s, &reboot(1, ack.yiaddr), from(0), 67, 10));
    assert_eq!(a.message_type(), Some(MessageType::Ack));
    // Different address than our record: NAK.
    let (_, n) = only(send_at(
        &mut s,
        &reboot(1, Ipv4Addr::new(192, 168, 1, 109)),
        from(0),
        67,
        10,
    ));
    assert_eq!(n.message_type(), Some(MessageType::Nak));
    // No record, address on our network: stay silent (RFC 2131 section 4.3.2).
    assert!(
        send_at(
            &mut s,
            &reboot(2, Ipv4Addr::new(192, 168, 1, 50)),
            from(0),
            67,
            10
        )
        .is_empty()
    );
    // No record, wrong network: NAK.
    let (_, n) = only(send_at(
        &mut s,
        &reboot(2, Ipv4Addr::new(10, 0, 0, 5)),
        from(0),
        67,
        10,
    ));
    assert_eq!(n.message_type(), Some(MessageType::Nak));
}

#[test]
fn renewing_request_is_acked_unicast_to_ciaddr() {
    let mut s = full_server(100, 110);
    let ack = acquire(&mut s, 1, 0);
    let mut r = client(MessageType::Request, 1);
    r.ciaddr = ack.yiaddr;
    let (dg, a) = only(send_at(
        &mut s,
        &r,
        SocketAddrV4::new(ack.yiaddr, 68),
        67,
        1800,
    ));
    assert_eq!(dg.dst, SocketAddrV4::new(ack.yiaddr, 68));
    assert_eq!(a.message_type(), Some(MessageType::Ack));
    assert_eq!(a.ciaddr, ack.yiaddr);
    // The lease was extended from the renew time.
    let (_, o) = only(send_at(
        &mut s,
        &client(MessageType::Discover, 2),
        from(0),
        67,
        3700,
    ));
    assert_ne!(o.yiaddr, ack.yiaddr);
    // A renew from a client with no record is silent; with another address, NAK.
    let mut r = client(MessageType::Request, 7);
    r.ciaddr = Ipv4Addr::new(192, 168, 1, 108);
    assert!(send(&mut s, &r).is_empty());
    let mut r = client(MessageType::Request, 1);
    r.ciaddr = Ipv4Addr::new(192, 168, 1, 108);
    let (_, n) = only(send_at(&mut s, &r, from(0), 67, 1801));
    assert_eq!(n.message_type(), Some(MessageType::Nak));
}

#[test]
fn request_without_any_address_hint_is_ignored() {
    let mut s = full_server(100, 110);
    assert!(send(&mut s, &client(MessageType::Request, 1)).is_empty());
}

#[test]
fn release_frees_the_address() {
    let mut s = full_server(100, 100);
    let ack = acquire(&mut s, 1, 0);
    assert!(send_at(&mut s, &client(MessageType::Discover, 2), from(0), 67, 10).is_empty());
    let mut rel = client(MessageType::Release, 1);
    rel.ciaddr = ack.yiaddr;
    rel.options.set_ipv4(code::SERVER_ID, SERVER_IP);
    assert!(send_at(&mut s, &rel, from(0), 67, 10).is_empty());
    let (_, o) = only(send_at(
        &mut s,
        &client(MessageType::Discover, 2),
        from(0),
        67,
        11,
    ));
    assert_eq!(o.yiaddr, ack.yiaddr);
}

#[test]
fn release_from_the_wrong_client_or_address_is_ignored() {
    let mut s = full_server(100, 100);
    let ack = acquire(&mut s, 1, 0);
    let mut rel = client(MessageType::Release, 2);
    rel.ciaddr = ack.yiaddr;
    send_at(&mut s, &rel, from(0), 67, 1);
    let mut rel = client(MessageType::Release, 1);
    rel.ciaddr = Ipv4Addr::new(192, 168, 1, 7);
    send_at(&mut s, &rel, from(0), 67, 1);
    assert!(send_at(&mut s, &client(MessageType::Discover, 2), from(0), 67, 2).is_empty());
}

#[test]
fn decline_quarantines_the_address() {
    let mut s = full_server(100, 100);
    let ack = acquire(&mut s, 1, 0);
    let mut dec = client(MessageType::Decline, 1);
    dec.options.set_ipv4(code::SERVER_ID, SERVER_IP);
    dec.options.set_ipv4(code::REQUESTED_IP, ack.yiaddr);
    assert!(send_at(&mut s, &dec, from(0), 67, 5).is_empty());
    assert!(send_at(&mut s, &client(MessageType::Discover, 2), from(0), 67, 100).is_empty());
    assert_eq!(
        send_at(&mut s, &client(MessageType::Discover, 2), from(0), 67, 305).len(),
        1
    );
}

#[test]
fn inform_gets_ack_without_lease() {
    let mut s = full_server(100, 110);
    let mut i = pxe_client(MessageType::Inform, 1, 0);
    i.ciaddr = Ipv4Addr::new(192, 168, 1, 77);
    let (dg, a) = only(send(&mut s, &i));
    assert_eq!(dg.dst, SocketAddrV4::new(i.ciaddr, 68));
    assert_eq!(a.message_type(), Some(MessageType::Ack));
    assert_eq!(a.yiaddr, Ipv4Addr::UNSPECIFIED);
    assert_eq!(a.ciaddr, i.ciaddr);
    assert!(!a.options.contains(code::LEASE_TIME));
    assert!(a.options.contains(code::SUBNET_MASK));
    assert_eq!(a.file, b"undionly.kpxe");
}

#[test]
fn other_servers_ids_and_junk_are_ignored() {
    let mut s = full_server(100, 110);
    let mut d = client(MessageType::Discover, 1);
    d.options
        .set_ipv4(code::SERVER_ID, Ipv4Addr::new(1, 2, 3, 4));
    assert!(send(&mut s, &d).is_empty());
    // Server-to-client message types sent to us.
    for mt in [MessageType::Offer, MessageType::Ack, MessageType::Nak] {
        assert!(send(&mut s, &client(mt, 1)).is_empty());
    }
    // BOOTREPLY, missing message type, bad bytes, empty, BOOTP.
    let mut r = client(MessageType::Discover, 1);
    r.op = Op::Reply;
    assert!(send(&mut s, &r).is_empty());
    let mut r = client(MessageType::Discover, 1);
    r.options.remove(code::MESSAGE_TYPE);
    assert!(send(&mut s, &r).is_empty());
    let mut r = client(MessageType::Discover, 1);
    r.has_cookie = false;
    let mut raw = r.encode(576).unwrap();
    raw[236..240].fill(0);
    assert!(s.handle(&rx(&raw)).is_empty());
    assert!(s.handle(&rx(&[])).is_empty());
    assert!(s.handle(&rx(&[1; 50])).is_empty());
}

fn rx(data: &[u8]) -> pxekit_dhcp::v4::Received<'_> {
    pxekit_dhcp::v4::Received {
        data,
        src: from(0),
        local_port: 67,
        now: 0,
    }
}

#[test]
fn reply_respects_client_max_message_size() {
    let mut s = Server::new(ServerConfig {
        server_ip: SERVER_IP,
        next_server: SERVER_IP,
        mode: Mode::Full(pool(100, 110)),
        boot: {
            let mut t = boot_table();
            // A very long TFTP name forces options into the file field.
            t.rules[0].tftp_file = Some("x".repeat(120));
            t
        },
        max_reply_len: 1472,
    })
    .unwrap();
    let mut d = pxe_client(MessageType::Discover, 1, 0);
    d.options.set(code::MAX_MESSAGE_SIZE, 576u16.to_be_bytes());
    let (dg, o) = only(send(&mut s, &d));
    assert!(dg.payload.len() <= 576);
    assert_eq!(o.file, "x".repeat(120).as_bytes());
}

#[test]
fn config_validation() {
    let base = |mode| ServerConfig {
        server_ip: SERVER_IP,
        next_server: SERVER_IP,
        mode,
        boot: boot_table(),
        max_reply_len: 1472,
    };
    let mut p = pool(100, 110);
    p.first = Ipv4Addr::new(192, 168, 1, 111);
    assert!(Server::new(base(Mode::Full(p))).is_err());
    let mut p = pool(100, 110);
    p.first = Ipv4Addr::new(10, 0, 0, 0);
    p.last = Ipv4Addr::new(10, 2, 0, 0);
    assert!(Server::new(base(Mode::Full(p))).is_err());
    let mut p = pool(100, 110);
    p.lease_secs = 0;
    assert!(Server::new(base(Mode::Full(p))).is_err());
    let mut c = base(Mode::Proxy(ProxyConfig::default()));
    c.max_reply_len = 100;
    assert!(Server::new(c).is_err());
    assert!(Server::new(base(Mode::Proxy(ProxyConfig::default()))).is_ok());
}

// ------------------------------------------------------------------- proxy

fn proxy() -> Server {
    proxy_server(ProxyConfig::default())
}

#[test]
fn proxy_offer_carries_boot_info_and_no_address() {
    let mut s = proxy();
    let (dg, o) = only(send(&mut s, &pxe_client(MessageType::Discover, 1, 7)));
    assert_eq!(dg.dst, BCAST);
    assert_eq!(dg.src_port, 67);
    assert_eq!(o.message_type(), Some(MessageType::Offer));
    assert_eq!(o.yiaddr, Ipv4Addr::UNSPECIFIED);
    assert_eq!(o.siaddr, SERVER_IP);
    assert_eq!(o.file, b"snp.efi");
    assert_eq!(text(&o, code::VENDOR_CLASS).as_deref(), Some("PXEClient"));
    assert_eq!(o.options.get_ipv4(code::SERVER_ID), Some(SERVER_IP));
    assert!(!o.options.contains(code::LEASE_TIME));
    assert!(!o.options.contains(code::SUBNET_MASK));
    let v = PxeVendorOptions::decode(o.options.get(code::VENDOR_SPECIFIC).unwrap()).unwrap();
    assert_eq!(v.discovery_control, Some(discovery::USE_BOOTFILE));
    for c in [code::CLIENT_ARCH, code::CLIENT_NDI, code::CLIENT_UUID] {
        assert!(o.options.contains(c));
    }
}

#[test]
fn proxy_selects_by_architecture_and_is_silent_without_a_target() {
    let mut s = proxy();
    for (arch, want) in [
        (0u16, Some("undionly.kpxe")),
        (6, Some("snp32.efi")),
        (11, None),
    ] {
        let r = send(&mut s, &pxe_client(MessageType::Discover, 1, arch));
        match want {
            Some(f) => assert_eq!(only(r).1.file, f.as_bytes(), "arch {arch}"),
            None => assert!(r.is_empty(), "arch {arch}"),
        }
    }
}

#[test]
fn proxy_ignores_non_pxe_clients() {
    let mut s = proxy();
    assert!(send(&mut s, &client(MessageType::Discover, 1)).is_empty());
    let mut d = client(MessageType::Discover, 1);
    d.options.set(code::VENDOR_CLASS, "MSFT 5.0");
    assert!(send(&mut s, &d).is_empty());
    // HTTPClient is ignored unless enabled.
    let mut d = client(MessageType::Discover, 1);
    as_boot_client(&mut d, "HTTPClient", 7);
    assert!(send(&mut s, &d).is_empty());
}

#[test]
fn proxy_answers_http_clients_when_enabled() {
    let mut s = proxy_server(ProxyConfig {
        answer_http: true,
        menu: None,
    });
    let mut d = client(MessageType::Discover, 1);
    as_boot_client(&mut d, "HTTPClient", 7);
    let (_, o) = only(send(&mut s, &d));
    assert_eq!(
        text(&o, code::BOOTFILE_NAME).as_deref(),
        Some("http://192.168.1.1/boot/x64.efi")
    );
    assert_eq!(text(&o, code::VENDOR_CLASS).as_deref(), Some("HTTPClient"));
    assert!(!o.options.contains(code::VENDOR_SPECIFIC));
    assert_eq!(o.yiaddr, Ipv4Addr::UNSPECIFIED);
}

#[test]
fn proxy_does_not_answer_requests_on_port_67() {
    let mut s = proxy();
    let mut r = pxe_client(MessageType::Request, 1, 0);
    r.options
        .set_ipv4(code::SERVER_ID, Ipv4Addr::new(192, 168, 1, 2));
    assert!(send(&mut s, &r).is_empty());
    assert!(send(&mut s, &pxe_client(MessageType::Request, 1, 0)).is_empty());
}

#[test]
fn proxy_acks_requests_on_port_4011() {
    let mut s = proxy();
    let client_addr = SocketAddrV4::new(Ipv4Addr::new(192, 168, 1, 77), 4011);
    let mut r = pxe_client(MessageType::Request, 1, 7);
    r.ciaddr = *client_addr.ip();
    let (dg, a) = only(send_at(&mut s, &r, client_addr, PROXY_PORT, 0));
    assert_eq!(dg.dst, client_addr);
    assert_eq!(dg.src_port, PROXY_PORT);
    assert_eq!(a.message_type(), Some(MessageType::Ack));
    assert_eq!(a.yiaddr, Ipv4Addr::UNSPECIFIED);
    // Intel PXE 2.1 Table 2-5 (p.28): the boot server "always sets" ciaddr to
    // 0.0.0.0, whatever the client put in its request.
    assert_eq!(a.ciaddr, Ipv4Addr::UNSPECIFIED);
    assert_eq!(a.siaddr, SERVER_IP);
    assert_eq!(a.file, b"snp.efi");
    assert_eq!(text(&a, code::VENDOR_CLASS).as_deref(), Some("PXEClient"));
    // A request addressed to another server id is ignored.
    r.options
        .set_ipv4(code::SERVER_ID, Ipv4Addr::new(9, 9, 9, 9));
    assert!(send_at(&mut s, &r, client_addr, PROXY_PORT, 0).is_empty());
    // A DISCOVER on 4011 is not part of the flow.
    assert!(
        send_at(
            &mut s,
            &pxe_client(MessageType::Discover, 1, 7),
            client_addr,
            PROXY_PORT,
            0
        )
        .is_empty()
    );
}

#[test]
fn proxy_inform_is_acked_with_boot_info() {
    let mut s = proxy();
    let mut i = pxe_client(MessageType::Inform, 1, 0);
    i.ciaddr = Ipv4Addr::new(192, 168, 1, 77);
    let (dg, a) = only(send(&mut s, &i));
    assert_eq!(dg.dst, SocketAddrV4::new(i.ciaddr, 68));
    assert_eq!(a.file, b"undionly.kpxe");
}

fn menu_proxy() -> Server {
    proxy_server(ProxyConfig {
        answer_http: false,
        menu: Some(MenuConfig {
            boot_server_type: 0x8001,
            menu_text: "Hyper-V test image".into(),
            prompt: "Press F8".into(),
            timeout: 5,
        }),
    })
}

#[test]
fn two_step_proxy_offers_a_menu_then_acks_the_file() {
    let mut s = menu_proxy();
    let (_, o) = only(send(&mut s, &pxe_client(MessageType::Discover, 1, 7)));
    assert!(o.file.is_empty());
    assert!(!o.options.contains(code::BOOTFILE_NAME));
    let v = PxeVendorOptions::decode(o.options.get(code::VENDOR_SPECIFIC).unwrap()).unwrap();
    // Not the bit 3 shortcut: the menu flow wants the 4011 exchange.
    assert_eq!(v.discovery_control.unwrap() & discovery::USE_BOOTFILE, 0);
    assert_eq!(v.boot_servers.len(), 1);
    assert_eq!(v.boot_servers[0].kind, 0x8001);
    assert_eq!(v.boot_servers[0].addrs, vec![SERVER_IP]);
    assert_eq!(v.boot_menu[0].desc, b"Hyper-V test image");
    let p = v.menu_prompt.unwrap();
    assert_eq!((p.timeout, p.prompt), (5, b"Press F8".to_vec()));

    let client_addr = SocketAddrV4::new(Ipv4Addr::new(192, 168, 1, 77), 4011);
    let mut r = pxe_client(MessageType::Request, 1, 7);
    let item = PxeVendorOptions {
        boot_item: Some(BootItem {
            kind: 0x8001,
            layer: 0,
        }),
        ..Default::default()
    };
    r.options.set(code::VENDOR_SPECIFIC, item.encode().unwrap());
    let (_, a) = only(send_at(&mut s, &r, client_addr, PROXY_PORT, 0));
    assert_eq!(a.file, b"snp.efi");

    // A different boot server type is not ours.
    let other = PxeVendorOptions {
        boot_item: Some(BootItem {
            kind: 0x9999,
            layer: 0,
        }),
        ..Default::default()
    };
    r.options
        .set(code::VENDOR_SPECIFIC, other.encode().unwrap());
    assert!(send_at(&mut s, &r, client_addr, PROXY_PORT, 0).is_empty());
    // Garbage in option 43 is ignored rather than served.
    r.options.set(code::VENDOR_SPECIFIC, [71, 9]);
    assert!(send_at(&mut s, &r, client_addr, PROXY_PORT, 0).is_empty());
}

#[test]
fn proxy_state_is_independent_of_time_and_pool() {
    // The proxy keeps no leases: the same request gives the same answer.
    let mut s = proxy();
    let d = pxe_client(MessageType::Discover, 1, 7);
    let a = only(send_at(&mut s, &d, from(0), 67, 0)).1;
    let b = only(send_at(&mut s, &d, from(0), 67, 1_000_000)).1;
    assert_eq!(a, b);
}

// ------------------------------------------- Intel PXE 2.1 boot-server ACK

fn boot_request(layer: Option<u16>, n: u8) -> pxekit_dhcp::v4::Message {
    let mut r = pxe_client(MessageType::Request, n, 7);
    // Intel PXE 2.1 Table 2-4: the boot-server request carries "97 and 61", the same UUID twice.
    let uuid = r.options.get(code::CLIENT_UUID).unwrap().to_vec();
    r.options.set(code::CLIENT_ID, uuid);
    if let Some(layer) = layer {
        let v = PxeVendorOptions {
            boot_item: Some(BootItem { kind: 0, layer }),
            ..Default::default()
        };
        r.options.set(code::VENDOR_SPECIFIC, v.encode().unwrap());
    }
    r
}

const CLIENT_4011: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::new(192, 168, 1, 77), 4011);

#[test]
fn boot_server_ack_carries_boot_item_and_both_uuid_options() {
    // Intel PXE 2.1 Table 2-5 and the text under it (p.28): the ACK must
    // include 53, 54, "97 & 61", 60 "PXEClient" and option 43 holding
    // PXE_BOOT_ITEM (71, type and layer) and PXE_END. The request carries 61
    // (Table 2-4), so RFC 6842 3 returns it unaltered; see
    // `proxy_never_adds_a_client_identifier_the_client_did_not_send`.
    let mut s = proxy();
    let (_, a) = only(send_at(
        &mut s,
        &boot_request(Some(0), 1),
        CLIENT_4011,
        PROXY_PORT,
        0,
    ));
    let v = PxeVendorOptions::decode(a.options.get(code::VENDOR_SPECIFIC).unwrap()).unwrap();
    assert_eq!(
        v.boot_item,
        Some(BootItem {
            kind: server_type::PXE_BOOTSTRAP,
            layer: 0
        })
    );
    assert_eq!(
        a.options.get(code::CLIENT_UUID),
        a.options.get(code::CLIENT_ID)
    );
    assert!(a.options.contains(code::CLIENT_ID));
    assert_eq!(a.options.get_ipv4(code::SERVER_ID), Some(SERVER_IP));
    assert_eq!(text(&a, code::VENDOR_CLASS).as_deref(), Some("PXEClient"));
    // "If this tag is missing, type 0 and layer 0 is assumed" (Table 2-1).
    let (_, a) = only(send_at(
        &mut s,
        &boot_request(None, 1),
        CLIENT_4011,
        PROXY_PORT,
        0,
    ));
    let v = PxeVendorOptions::decode(a.options.get(code::VENDOR_SPECIFIC).unwrap()).unwrap();
    assert_eq!(v.boot_item, Some(BootItem { kind: 0, layer: 0 }));
}

#[test]
fn boot_server_stays_silent_for_layers_and_credentials_it_does_not_have() {
    // Intel PXE 2.1 Table 2-1 Note #6 (p.22): a boot server that cannot
    // provide the requested boot item must not respond. The layer MSB marks a
    // credentials request (2.5.3, p.36); this server has no credentials and
    // only layer 0.
    let mut s = proxy();
    for layer in [1u16, 0x8000, 0x8001] {
        let r = boot_request(Some(layer), 1);
        assert!(
            send_at(&mut s, &r, CLIENT_4011, PROXY_PORT, 0).is_empty(),
            "layer {layer:#x}"
        );
    }
    assert_eq!(
        send_at(
            &mut s,
            &boot_request(Some(0), 1),
            CLIENT_4011,
            PROXY_PORT,
            0
        )
        .len(),
        1
    );
}

#[test]
fn inform_on_4011_is_acked_to_the_client_source_port_from_4011() {
    // Intel PXE 2.1 2.2.1 step 6 and 2.5 (p.14, p.35): the boot service
    // answers DHCPREQUEST and DHCPINFORM alike, and the ACK goes back to the
    // client's source port.
    let mut s = proxy();
    let mut i = pxe_client(MessageType::Inform, 1, 0);
    i.ciaddr = *CLIENT_4011.ip();
    let (dg, a) = only(send_at(&mut s, &i, CLIENT_4011, PROXY_PORT, 0));
    assert_eq!(dg.dst, CLIENT_4011);
    assert_eq!(dg.src_port, PROXY_PORT);
    assert_eq!(a.ciaddr, Ipv4Addr::UNSPECIFIED);
    assert_eq!(a.file, b"undionly.kpxe");
}

#[test]
fn menu_offer_steers_the_client_to_unicast_discovery_of_the_listed_server() {
    // Intel PXE 2.1 Table 2-1 Note #3 (p.22): without discovery-control bits
    // the client also tries broadcast to port 67, where a proxy that does not
    // answer REQUESTs gives it nothing. Disable broadcast and multicast and
    // accept only the listed server so the client unicasts to 4011.
    let mut s = menu_proxy();
    let (_, o) = only(send(&mut s, &pxe_client(MessageType::Discover, 1, 7)));
    let v = PxeVendorOptions::decode(o.options.get(code::VENDOR_SPECIFIC).unwrap()).unwrap();
    assert_eq!(
        v.discovery_control,
        Some(discovery::NO_BROADCAST | discovery::NO_MULTICAST | discovery::ONLY_LISTED_SERVERS)
    );
}

#[test]
fn menu_server_type_must_be_usable_in_a_menu() {
    // Intel PXE 2.1 Table 2-1 (p.20): in PXE_BOOT_MENU type 0 is "local boot",
    // and types 9 to 32767 are reserved.
    for kind in [0u16, 9, 100, 32767] {
        let r = Server::new(ServerConfig {
            server_ip: SERVER_IP,
            next_server: SERVER_IP,
            mode: Mode::Proxy(ProxyConfig {
                answer_http: false,
                menu: Some(MenuConfig {
                    boot_server_type: kind,
                    menu_text: "x".into(),
                    prompt: "y".into(),
                    timeout: 1,
                }),
            }),
            boot: boot_table(),
            max_reply_len: 1472,
        });
        assert!(r.is_err(), "type {kind}");
    }
    for kind in [1u16, 8, 32768, 0x8001, 65535] {
        let r = Server::new(ServerConfig {
            server_ip: SERVER_IP,
            next_server: SERVER_IP,
            mode: Mode::Proxy(ProxyConfig {
                answer_http: false,
                menu: Some(MenuConfig {
                    boot_server_type: kind,
                    menu_text: "x".into(),
                    prompt: "y".into(),
                    timeout: 1,
                }),
            }),
            boot: boot_table(),
            max_reply_len: 1472,
        });
        assert!(r.is_ok(), "type {kind}");
    }
}

#[test]
fn menu_text_cannot_be_empty() {
    // Table 2-1: "desclen cannot be 0", so an empty menu text cannot be sent.
    let r = Server::new(ServerConfig {
        server_ip: SERVER_IP,
        next_server: SERVER_IP,
        mode: Mode::Proxy(ProxyConfig {
            answer_http: false,
            menu: Some(MenuConfig {
                boot_server_type: 1,
                menu_text: String::new(),
                prompt: "y".into(),
                timeout: 1,
            }),
        }),
        boot: boot_table(),
        max_reply_len: 1472,
    });
    assert!(r.is_err());
}

#[test]
fn options_128_to_135_requested_by_pxe_roms_are_not_answered() {
    // Intel PXE 2.1 Table 2-1 (p.19): a PXE ROM's parameter request list
    // holds 1, 3, 43, 60 and vendor options 128 through 135, which the
    // specification gives no meaning ("Vendor NBP specific"). A server with
    // nothing to say about them must not invent content.
    let want = [1u8, 3, 43, 60, 128, 129, 130, 131, 132, 133, 134, 135];
    let mut servers = [full_server(10, 20), proxy()];
    for s in &mut servers {
        let mut d = pxe_client(MessageType::Discover, 1, 0);
        d.options.set(code::PARAM_REQUEST_LIST, want);
        let (_, o) = only(send(s, &d));
        for c in 128u8..=135 {
            assert!(!o.options.contains(c), "option {c}");
        }
    }
}

#[test]
fn proxy_ports_and_header_fields_follow_the_intel_tables() {
    // Intel PXE 2.1 2.2.3 (p.17-18): the proxy listens on 4011; offers go to
    // client port 68 from 67. Tables 2-3 and 2-5: ciaddr is 0.0.0.0 and the
    // proxy leaves yiaddr null (2.5.1.1, p.35).
    assert_eq!(PROXY_PORT, 4011);
    let mut s = proxy();
    let mut d = pxe_client(MessageType::Discover, 1, 7);
    d.ciaddr = Ipv4Addr::new(1, 2, 3, 4);
    let (dg, o) = only(send(&mut s, &d));
    assert_eq!((dg.dst.port(), dg.src_port), (68, 67));
    assert_eq!(o.ciaddr, Ipv4Addr::UNSPECIFIED);
    assert_eq!(o.yiaddr, Ipv4Addr::UNSPECIFIED);
}

#[test]
fn over_long_boot_file_name_goes_to_option_67_and_is_not_truncated() {
    // RFC 2131 section 2: `file` holds 127 octets plus NUL; RFC 2132 section
    // 9.5 option 67 carries the name when it does not fit (and always).
    let long = "d/".repeat(100) + "boot.efi";
    let mut cfg = ServerConfig {
        server_ip: SERVER_IP,
        next_server: SERVER_IP,
        mode: Mode::Full(pool(100, 110)),
        boot: boot_table(),
        max_reply_len: 1472,
    };
    cfg.boot.rules[0].tftp_file = Some(long.clone());
    let mut s = Server::new(cfg).unwrap();
    let (_, o) = only(send(&mut s, &pxe_client(MessageType::Discover, 1, 0)));
    assert!(o.file.is_empty());
    assert_eq!(
        text(&o, code::BOOTFILE_NAME).as_deref(),
        Some(long.as_str())
    );
    assert_eq!(o.siaddr, SERVER_IP);
    assert_eq!(
        text(&o, code::TFTP_SERVER_NAME).as_deref(),
        Some("192.168.1.1")
    );
    // A short name is in both places, from the same value.
    let (_, o) = only(send(&mut s, &pxe_client(MessageType::Discover, 2, 7)));
    assert_eq!(o.file, b"snp.efi");
    assert_eq!(text(&o, code::BOOTFILE_NAME).as_deref(), Some("snp.efi"));
}

#[test]
fn a_boot_file_name_over_127_octets_goes_in_option_67_only() {
    for (len, in_file) in [(127usize, true), (128, false)] {
        let name = "a".repeat(len);
        let mut boot = boot_table();
        boot.rules[0].tftp_file = Some(name.clone());
        let mut s = Server::new(ServerConfig {
            server_ip: SERVER_IP,
            next_server: SERVER_IP,
            mode: Mode::Full(pool(100, 110)),
            boot,
            max_reply_len: 1472,
        })
        .unwrap();
        let (_, o) = only(send(&mut s, &pxe_client(MessageType::Discover, 1, 0)));
        assert_eq!(text(&o, code::BOOTFILE_NAME), Some(name.clone()), "{len}");
        let want: &[u8] = if in_file { name.as_bytes() } else { b"" };
        assert_eq!(o.file, want, "{len}");
    }
}
