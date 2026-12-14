//! ROADMAP `dhcp6.relay`: a client message inside Relay-forward messages is answered inside
//! matching Relay-reply messages (RFC 9915 sections 18.3, 19.3 and 21.18), with the nesting
//! capped.

#![allow(clippy::assert_is_empty)]

use std::net::{Ipv6Addr, SocketAddrV6};

use dhcpkit::v6::relay::{
    MAX_RELAY_DEPTH, OPTION_INTERFACE_ID, RelayKind, RelayLayer, decode_relay_with, wrap,
};
use pxekit_dhcp::pxe::Arch;
use pxekit_dhcp::v6::{Message, MessageType, Opt, Server, ServerConfig, V6BootTable, code};

const URL: &str = "tftp://[2001:db8::1]/snp.efi";

fn server() -> Server {
    Server::new(ServerConfig {
        server_duid: vec![0, 3, 0, 1, 2, 3],
        boot: V6BootTable {
            rules: vec![(vec![Arch::EFI_X86_64], URL.into())],
            default_url: Some(URL.into()),
        },
        params: Vec::new(),
        preference: None,
    })
    .unwrap()
}

fn relay_src() -> SocketAddrV6 {
    SocketAddrV6::new("fe80::beef".parse().unwrap(), 49152, 0, 3)
}

fn request(t: MessageType) -> Vec<u8> {
    let mut m = Message::new(t, [4, 5, 6]);
    m.set(code::CLIENTID, [9, 9, 9, 9]);
    m.set_oro(&[code::BOOTFILE_URL]);
    m.encode().unwrap()
}

fn addr(n: u16) -> Ipv6Addr {
    Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, n)
}

/// `n` Relay-forward layers, outermost first, each with its own addresses and Interface-Id.
fn layers(n: u8) -> Vec<RelayLayer> {
    (0..n)
        .map(|i| {
            let mut l =
                RelayLayer::forward(n - 1 - i, addr(u16::from(i)), addr(0x100 + u16::from(i)));
            l.options = vec![Opt::new(OPTION_INTERFACE_ID, [b'i', b'f', i])];
            l
        })
        .collect()
}

#[test]
fn a_relayed_solicit_comes_back_in_a_matching_relay_reply_to_the_relay_port() {
    for depth in [1, 2, u8::try_from(MAX_RELAY_DEPTH).unwrap()] {
        let sent = layers(depth);
        let data = wrap(&sent, &request(MessageType::Solicit)).unwrap();
        let mut out = server().handle(&data, relay_src());
        assert_eq!(out.len(), 1, "depth {depth}");
        let d = out.pop().unwrap();
        assert_eq!(d.dst, SocketAddrV6::new(*relay_src().ip(), 547, 0, 3));
        let got = decode_relay_with(&d.payload, MAX_RELAY_DEPTH).unwrap();
        assert_eq!(got.layers.len(), usize::from(depth));
        for (reply, forward) in got.layers.iter().zip(&sent) {
            assert_eq!(reply.kind, RelayKind::Reply);
            assert_eq!(reply.hop_count, forward.hop_count);
            assert_eq!(reply.link_address, forward.link_address);
            assert_eq!(reply.peer_address, forward.peer_address);
            assert_eq!(
                reply.options, forward.options,
                "Interface-Id is copied back"
            );
        }
        let inner = Message::decode(got.inner).unwrap();
        assert_eq!(inner.msg_type, MessageType::Advertise);
        assert_eq!(inner.xid, [4, 5, 6]);
        assert_eq!(inner.get(code::BOOTFILE_URL), Some(URL.as_bytes()));
    }
}

#[test]
fn a_relayed_information_request_gets_a_relayed_reply() {
    let data = wrap(&layers(1), &request(MessageType::InformationRequest)).unwrap();
    let out = server().handle(&data, relay_src());
    assert_eq!(out.len(), 1);
    let got = decode_relay_with(&out[0].payload, 1).unwrap();
    assert_eq!(
        Message::decode(got.inner).unwrap().msg_type,
        MessageType::Reply
    );
}

#[test]
fn an_option_the_relay_did_not_ask_to_have_echoed_is_not_copied() {
    let mut l = layers(1);
    l[0].options.push(Opt::new(65000, [1, 2, 3]));
    let data = wrap(&l, &request(MessageType::Solicit)).unwrap();
    let out = server().handle(&data, relay_src());
    let got = decode_relay_with(&out[0].payload, 1).unwrap();
    assert_eq!(got.layers[0].options.len(), 1);
    assert_eq!(got.layers[0].options[0].code, OPTION_INTERFACE_ID);
}

#[test]
fn nesting_past_the_cap_is_refused() {
    let too_deep = u8::try_from(MAX_RELAY_DEPTH + 1).unwrap();
    let data = wrap(&layers(too_deep), &request(MessageType::Solicit)).unwrap();
    assert!(server().handle(&data, relay_src()).is_empty());
}

#[test]
fn what_a_server_must_not_answer_stays_unanswered_through_a_relay() {
    let s = server();
    // A Relay-reply as the outer message, or inside a Relay-forward.
    let mut reply = layers(1);
    reply[0].kind = RelayKind::Reply;
    let data = wrap(&reply, &request(MessageType::Solicit)).unwrap();
    assert!(s.handle(&data, relay_src()).is_empty());
    let mut mixed = layers(2);
    mixed[1].kind = RelayKind::Reply;
    let data = wrap(&mixed, &request(MessageType::Solicit)).unwrap();
    assert!(s.handle(&data, relay_src()).is_empty());
    // A server message relayed to a server, and a relayed message with no Client ID.
    let data = wrap(&layers(1), &request(MessageType::Advertise)).unwrap();
    assert!(s.handle(&data, relay_src()).is_empty());
    let bare = Message::new(MessageType::Solicit, [1, 1, 1])
        .encode()
        .unwrap();
    let data = wrap(&layers(1), &bare).unwrap();
    assert!(s.handle(&data, relay_src()).is_empty());
    // A multicast source is never a relay to answer.
    let data = wrap(&layers(1), &request(MessageType::Solicit)).unwrap();
    let group = SocketAddrV6::new("ff02::1:2".parse().unwrap(), 547, 0, 3);
    assert!(s.handle(&data, group).is_empty());
}

#[test]
fn every_prefix_and_bit_flip_of_a_relayed_message_is_safe() {
    let s = server();
    let data = wrap(&layers(3), &request(MessageType::Solicit)).unwrap();
    for cut in 0..data.len() {
        assert!(s.handle(&data[..cut], relay_src()).is_empty(), "cut {cut}");
    }
    let mut b = data.clone();
    for i in 0..b.len() {
        for bit in 0..8 {
            b[i] ^= 1 << bit;
            for d in s.handle(&b, relay_src()) {
                assert!(d.payload.len() <= b.len() + 256, "octet {i} bit {bit}");
            }
            b[i] ^= 1 << bit;
        }
    }
}
