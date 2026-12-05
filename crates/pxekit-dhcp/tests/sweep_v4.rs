//! Tests added by the mutation sweep (`docs/sweeps/dhcp.md`): each one kills
//! a mutant that no earlier test noticed.

#![allow(clippy::assert_is_empty)]

mod common;

use std::net::Ipv4Addr;

use common::*;
use pxekit_dhcp::error::EncodeError;
use pxekit_dhcp::v4::{
    self, Message, MessageType, Mode, Op, PoolConfig, ProxyConfig, Server, ServerConfig, code,
};

fn reply(
    opts: &[(u8, usize)],
    sname: bool,
    file: bool,
    max: usize,
) -> Result<Vec<u8>, EncodeError> {
    let mut m = Message::new(Op::Reply);
    for &(c, n) in opts {
        m.options.set(c, vec![b'x'; n]);
    }
    if sname {
        m.sname = b"s".to_vec();
    }
    if file {
        m.file = b"f".to_vec();
    }
    m.encode(max)
}

#[test]
fn an_option_that_fills_the_options_field_exactly_needs_no_overload() {
    // max 576: 336 octets of options field, one for END, so 335 for options.
    // Option 12 with 331 data octets is two pieces (255 and 76), 335 framed.
    for (sname, file) in [(false, false), (true, true), (true, false), (false, true)] {
        let bytes = reply(&[(12, 331)], sname, file, 576).expect("fits exactly");
        assert_eq!(bytes[240], 12, "no overload option first");
        let back = Message::decode(&bytes).unwrap();
        assert_eq!(back.options.get(12).unwrap().len(), 331);
        assert_eq!(back.sname.is_empty(), !sname);
        assert_eq!(back.file.is_empty(), !file);
    }
    // One more octet does overload when it can, and fails when it cannot.
    assert_eq!(
        reply(&[(12, 332)], true, true, 576).unwrap_err(),
        EncodeError::TooLarge
    );
    let bytes = reply(&[(12, 332)], false, false, 576).unwrap();
    assert_eq!(&bytes[240..243], &[code::OVERLOAD, 1, 1]);
}

#[test]
fn a_piece_is_split_when_exactly_one_data_octet_fits() {
    // max 300: 60 octets of options field, 59 usable, 56 once the overload
    // option is announced. Option 12 takes 53 of those 56, leaving room for
    // a 2-octet header and one data octet of option 15. `sname` is in use, so
    // `file` (127 octets) has to take what is left: 39 + 2 of option 15 and
    // all 86 of option 56 is exactly 127 only if the single octet moved.
    let bytes = reply(&[(12, 51), (15, 40), (56, 84)], true, false, 300)
        .expect("fits only if the one-octet split is made");
    let back = Message::decode(&bytes).unwrap();
    assert_eq!(back.options.get(12).unwrap().len(), 51);
    assert_eq!(back.options.get(15).unwrap().len(), 40);
    assert_eq!(back.options.get(56).unwrap().len(), 84);
    assert_eq!(&bytes[240..243], &[code::OVERLOAD, 1, 1]);
}

#[test]
fn overload_uses_the_one_spill_area_that_is_free() {
    // `file` is taken, so the overflow goes to `sname` alone (value 2); and
    // the other way round (value 1).
    let bytes = reply(&[(12, 56), (15, 40)], false, true, 300).expect("spills to sname");
    assert_eq!(&bytes[240..243], &[code::OVERLOAD, 1, 2]);
    let back = Message::decode(&bytes).unwrap();
    assert_eq!(back.options.get(12).unwrap().len(), 56);
    assert_eq!(back.options.get(15).unwrap().len(), 40);
    assert_eq!(back.file, b"f");
    let bytes = reply(&[(12, 56), (15, 40)], true, false, 300).expect("spills to file");
    assert_eq!(&bytes[240..243], &[code::OVERLOAD, 1, 1]);
    assert_eq!(Message::decode(&bytes).unwrap().sname, b"s");
}

#[test]
fn client_identifier_keys_do_not_collide_with_hardware_keys() {
    // A client with no option 61 is keyed by htype and chaddr. A client that
    // sends option 61 = [htype, those same octets] must not be the same
    // client, or it could take over or release the first one's lease.
    let mut s = full_server(100, 103);
    let a = client(MessageType::Discover, 1);
    let (_, offer_a) = only(send(&mut s, &a));
    let mut b = client(MessageType::Discover, 2);
    let mut id = vec![1u8];
    id.extend_from_slice(&mac(1));
    b.options.set(code::CLIENT_ID, id);
    let (_, offer_b) = only(send(&mut s, &b));
    assert_ne!(
        offer_a.yiaddr, offer_b.yiaddr,
        "distinct clients, distinct leases"
    );
    // And B cannot release A's lease.
    let mut rel = client(MessageType::Release, 2);
    rel.options.set(
        code::CLIENT_ID,
        b.options.get(code::CLIENT_ID).unwrap().to_vec(),
    );
    rel.ciaddr = offer_a.yiaddr;
    send(&mut s, &rel);
    let (_, again) = only(send(&mut s, &a));
    assert_eq!(again.yiaddr, offer_a.yiaddr);
}

fn pool_server(first: Ipv4Addr, last: Ipv4Addr, max_reply_len: usize) -> Result<Server, v4::Mode> {
    Server::new(ServerConfig {
        server_ip: SERVER_IP,
        next_server: SERVER_IP,
        mode: Mode::Full(PoolConfig {
            first,
            last,
            ..pool(1, 2)
        }),
        boot: boot_table(),
        max_reply_len,
    })
    .map_err(|_| Mode::Proxy(ProxyConfig::default()))
}

#[test]
fn config_boundaries_are_exact() {
    let ip = |a, b, c, d| Ipv4Addr::new(a, b, c, d);
    // max_reply_len: 300 is the least that holds the padded BOOTP packet.
    assert!(pool_server(ip(10, 0, 0, 1), ip(10, 0, 0, 2), 299).is_err());
    assert!(pool_server(ip(10, 0, 0, 1), ip(10, 0, 0, 2), 300).is_ok());
    // Pool of exactly 65 536 addresses is the cap; 65 537 is over it.
    assert!(pool_server(ip(10, 0, 0, 0), ip(10, 0, 255, 255), 1472).is_ok());
    assert!(pool_server(ip(10, 0, 0, 0), ip(10, 1, 0, 0), 1472).is_err());
    assert!(pool_server(ip(10, 0, 0, 1), ip(10, 0, 0, 0), 1472).is_err());
    // A pool of one address is a pool.
    assert!(pool_server(ip(10, 0, 0, 7), ip(10, 0, 0, 7), 1472).is_ok());
    // Menu text 252 octets and prompt 254 octets are the sub-option limits.
    let menu = |text: usize, prompt: usize| {
        Server::new(ServerConfig {
            server_ip: SERVER_IP,
            next_server: SERVER_IP,
            mode: Mode::Proxy(ProxyConfig {
                answer_http: false,
                menu: Some(v4::MenuConfig {
                    boot_server_type: 1,
                    menu_text: "m".repeat(text),
                    prompt: "p".repeat(prompt),
                    timeout: 1,
                }),
            }),
            boot: boot_table(),
            max_reply_len: 1472,
        })
    };
    assert!(menu(252, 0).is_ok());
    assert!(menu(253, 0).is_err());
    assert!(menu(1, 254).is_ok());
    assert!(menu(1, 255).is_err());
    // The limits are real: the largest accepted menu encodes into option 43.
    let mut s = menu(252, 254).unwrap();
    let mut m = pxe_client(MessageType::Discover, 1, 0);
    m.options.set(code::MAX_MESSAGE_SIZE, 1472u16.to_be_bytes());
    assert_eq!(send(&mut s, &m).len(), 1);
}

#[test]
fn a_client_maximum_message_size_below_576_is_ignored() {
    let mut s = full_server(100, 103);
    let mut m = pxe_client(MessageType::Discover, 1, 7);
    m.options.set(code::MAX_MESSAGE_SIZE, 576u16.to_be_bytes());
    let want = send_at(&mut s, &m, from(0), 67, 0)[0].payload.clone();
    assert!(want.len() > 300, "the reply needs more than the minimum");
    for asked in [0u16, 1, 300, 301, 575] {
        let mut s = full_server(100, 103);
        m.options.set(code::MAX_MESSAGE_SIZE, asked.to_be_bytes());
        let got = send_at(&mut s, &m, from(0), 67, 0);
        assert_eq!(got.len(), 1, "asked {asked}");
        assert_eq!(got[0].payload, want, "asked {asked}");
    }
}

#[test]
fn a_repeated_discover_does_not_shorten_a_bound_lease_or_lose_an_offer() {
    let mut s = Server::new(ServerConfig {
        server_ip: SERVER_IP,
        next_server: SERVER_IP,
        mode: Mode::Full(pool(100, 100)),
        boot: boot_table(),
        max_reply_len: 1472,
    })
    .unwrap();
    // Client 1 binds the only address at t=0 for 3600 s (offer hold 60 s).
    acquire(&mut s, 1, 0);
    // It DISCOVERs again at t=10; that must not turn the lease into an offer.
    assert_eq!(
        send_at(&mut s, &client(MessageType::Discover, 1), from(0), 67, 10).len(),
        1
    );
    assert!(
        send_at(&mut s, &client(MessageType::Discover, 2), from(0), 67, 200).is_empty(),
        "lease still bound at t=200"
    );
    // An unbound offer, by contrast, has its hold refreshed by a repeat.
    let mut s = Server::new(ServerConfig {
        server_ip: SERVER_IP,
        next_server: SERVER_IP,
        mode: Mode::Full(pool(100, 100)),
        boot: boot_table(),
        max_reply_len: 1472,
    })
    .unwrap();
    assert_eq!(
        send_at(&mut s, &client(MessageType::Discover, 1), from(0), 67, 0).len(),
        1
    );
    assert_eq!(
        send_at(&mut s, &client(MessageType::Discover, 1), from(0), 67, 50).len(),
        1
    );
    assert!(
        send_at(&mut s, &client(MessageType::Discover, 2), from(0), 67, 100).is_empty(),
        "hold was refreshed to t=110"
    );
    assert_eq!(
        send_at(&mut s, &client(MessageType::Discover, 2), from(0), 67, 110).len(),
        1
    );
}
