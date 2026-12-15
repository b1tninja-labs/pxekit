//! `Server::with_pxe_vendor_option`: option 43 `PXE_DISCOVERY_CONTROL` "use the boot file" in
//! full-mode OFFER and ACK for a `PXEClient`, off by default.
//!
//! Wire form from Intel PXE 2.1 Table 2-1 (docs/research/intel-pxe-spec-notes.md section 4):
//! sub-option 6, length 1, bit 3 set (value 8), then sub-option 255 (`PXE_END`).
#![allow(clippy::many_single_char_names)]

mod common;

use common::*;
use pxekit_dhcp::pxe::{PxeVendorOptions, discovery};
use pxekit_dhcp::v4::{Message, MessageType, ProxyConfig, Server, code};

const USE_BOOTFILE_43: [u8; 4] = [6, 1, 8, 255];

fn on() -> Server {
    full_server(100, 110).with_pxe_vendor_option(true)
}

/// DISCOVER then REQUEST; returns the OFFER and the ACK.
fn offer_and_ack(s: &mut Server, mut discover: Message) -> (Message, Message) {
    let (_, offer) = only(send(s, &discover));
    discover
        .options
        .set(code::MESSAGE_TYPE, [MessageType::Request.to_u8()]);
    discover.options.set_ipv4(code::SERVER_ID, SERVER_IP);
    discover.options.set_ipv4(code::REQUESTED_IP, offer.yiaddr);
    let (_, ack) = only(send(s, &discover));
    assert_eq!(ack.message_type(), Some(MessageType::Ack));
    (offer, ack)
}

#[test]
fn off_by_default_no_option_43_in_offer_or_ack() {
    let mut s = full_server(100, 110);
    let (offer, ack) = offer_and_ack(&mut s, pxe_client(MessageType::Discover, 1, 0));
    assert!(!offer.options.contains(code::VENDOR_SPECIFIC));
    assert!(!ack.options.contains(code::VENDOR_SPECIFIC));
    // The switch explicitly off is the same.
    let mut s = full_server(100, 110).with_pxe_vendor_option(false);
    let (offer, ack) = offer_and_ack(&mut s, pxe_client(MessageType::Discover, 1, 0));
    assert!(!offer.options.contains(code::VENDOR_SPECIFIC));
    assert!(!ack.options.contains(code::VENDOR_SPECIFIC));
}

#[test]
fn on_a_pxe_client_gets_sub_option_6_use_bootfile_in_offer_and_ack() {
    let mut s = on();
    let (offer, ack) = offer_and_ack(&mut s, pxe_client(MessageType::Discover, 1, 0));
    for (what, m) in [("offer", &offer), ("ack", &ack)] {
        assert_eq!(
            m.options.get(code::VENDOR_SPECIFIC),
            Some(&USE_BOOTFILE_43[..]),
            "{what}"
        );
        let v = PxeVendorOptions::decode(m.options.get(code::VENDOR_SPECIFIC).unwrap()).unwrap();
        assert_eq!(v.discovery_control, Some(discovery::USE_BOOTFILE), "{what}");
        // The boot file is in the same reply, which is what the bit promises.
        assert_eq!(
            text(m, code::BOOTFILE_NAME).as_deref(),
            Some("undionly.kpxe")
        );
    }
}

#[test]
fn on_does_not_change_anything_but_option_43() {
    let d = pxe_client(MessageType::Discover, 1, 7);
    let plain = full_server(100, 110)
        .compose_offer(&d, Some("192.168.1.100".parse().unwrap()))
        .unwrap();
    let mut with = on()
        .compose_offer(&d, Some("192.168.1.100".parse().unwrap()))
        .unwrap();
    assert!(with.options.contains(code::VENDOR_SPECIFIC));
    with.options.remove(code::VENDOR_SPECIFIC);
    assert_eq!(with, plain);
}

#[test]
fn on_leaves_http_clients_non_pxe_clients_and_clients_without_a_target_alone() {
    let mut s = on();
    // HTTPClient: option 43 is a PXE thing.
    let mut h = client(MessageType::Discover, 2);
    as_boot_client(&mut h, "HTTPClient", 7);
    let (offer, ack) = offer_and_ack(&mut s, h);
    assert!(!offer.options.contains(code::VENDOR_SPECIFIC));
    assert!(!ack.options.contains(code::VENDOR_SPECIFIC));
    // No option 60 at all.
    let (offer, ack) = offer_and_ack(&mut s, client(MessageType::Discover, 3));
    assert!(!offer.options.contains(code::VENDOR_SPECIFIC));
    assert!(!ack.options.contains(code::VENDOR_SPECIFIC));
    // A PXEClient of architecture 16 has only an HTTP URL in the table: no boot file, so nothing
    // for "use the boot file" to point at.
    let (offer, _) = offer_and_ack(&mut s, pxe_client(MessageType::Discover, 4, 16));
    assert!(!offer.options.contains(code::BOOTFILE_NAME));
    assert!(!offer.options.contains(code::VENDOR_SPECIFIC));
}

#[test]
fn on_does_not_touch_a_proxy_offer() {
    let d = pxe_client(MessageType::Discover, 1, 0);
    let a = proxy_server(ProxyConfig::default())
        .compose_offer(&d, None)
        .unwrap();
    let b = proxy_server(ProxyConfig::default())
        .with_pxe_vendor_option(true)
        .compose_offer(&d, None)
        .unwrap();
    assert_eq!(a, b);
    assert_eq!(
        a.options.get(code::VENDOR_SPECIFIC),
        Some(&USE_BOOTFILE_43[..])
    );
}
