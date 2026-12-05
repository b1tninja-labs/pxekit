//! Tests added by the mutation sweep (`docs/sweeps/dhcp.md`) for the
//! `DHCPv6` server.

#![allow(clippy::assert_is_empty)]

use std::net::{Ipv6Addr, SocketAddrV6};

use pxekit_dhcp::v6::{Message, Server, ServerConfig, V6BootTable};

fn server() -> Server {
    Server::new(ServerConfig {
        server_duid: vec![0, 3, 0, 1, 2, 3],
        boot: V6BootTable::default(),
        params: vec![],
        preference: None,
    })
    .unwrap()
}

/// A SOLICIT with a client id of `cid` octets and `n` empty `IA_NA` options.
fn solicit(cid: usize, n: usize) -> Vec<u8> {
    let mut b = vec![1, 1, 2, 3, 0, 1];
    b.extend_from_slice(&u16::try_from(cid).unwrap().to_be_bytes());
    b.extend(std::iter::repeat_n(7u8, cid));
    for i in 0..n {
        b.extend_from_slice(&[0, 3, 0, 12]);
        b.extend_from_slice(&u32::try_from(i).unwrap().to_be_bytes());
        b.extend_from_slice(&[0u8; 8]);
    }
    b
}

/// The reply is 4 (header) + 10 (server id) + 4 + `cid` (client id) + 43 per
/// `IA_NA` (4 + 12 + a 4-octet status option header + 2 + 21 message octets).
fn reply_len(cid: usize, n: usize) -> usize {
    18 + cid + 43 * n
}

#[test]
fn the_reply_size_cap_is_exactly_one_udp_payload() {
    let s = server();
    let find = |want: usize| {
        (0..=130usize)
            .find_map(|cid| {
                let rest = want.checked_sub(18 + cid)?;
                (rest % 43 == 0).then_some((cid, rest / 43))
            })
            .expect("a combination exists")
    };
    let (cid, n) = find(65_507);
    let req = solicit(cid, n);
    assert!(req.len() < 65_507);
    let r = s.handle(&req, SocketAddrV6::new(Ipv6Addr::LOCALHOST, 546, 0, 0));
    assert_eq!(r.len(), 1, "a reply of exactly 65507 octets is still sent");
    assert_eq!(r[0].payload.len(), 65_507);
    assert_eq!(reply_len(cid, n), 65_507);
    Message::decode(&r[0].payload).unwrap();
    let (cid, n) = find(65_508);
    let r = s.handle(
        &solicit(cid, n),
        SocketAddrV6::new(Ipv6Addr::LOCALHOST, 546, 0, 0),
    );
    assert!(r.is_empty(), "65508 octets cannot be sent");
}
