//! Step-by-step client session behaviour.
#![allow(
    clippy::cast_possible_truncation,
    clippy::assert_is_empty,
    clippy::field_reassign_with_default,
    clippy::too_many_lines,
    clippy::unnecessary_wraps
)] // test code: seeded generators and fixtures cast and assign freely

mod common;

use std::time::Duration;

use common::addr;
use pxekit_tftp::{
    ClientAction, ClientConfig, ClientEvent, ClientSession, ErrorCode, Options, Outcome, Packet,
};

const SERVER: &str = "10.0.0.1:69";
const TID: &str = "10.0.0.1:50000";

fn pkt(from: &str, packet: Packet) -> ClientEvent {
    ClientEvent::Packet {
        from: addr(from),
        packet,
    }
}

fn oack(opts: &[(&str, &str)]) -> Packet {
    let mut o = Options::new();
    for (n, v) in opts {
        o.push(n, *v);
    }
    Packet::Oack(o)
}

fn sends(acts: &[ClientAction]) -> Vec<&Packet> {
    acts.iter()
        .filter_map(|a| match a {
            ClientAction::Send { packet, .. } => Some(packet),
            _ => None,
        })
        .collect()
}

fn finished(acts: &[ClientAction]) -> Option<&Outcome> {
    acts.iter().find_map(|a| match a {
        ClientAction::Finish(o) => Some(o),
        _ => None,
    })
}

fn start(f: impl FnOnce(&mut ClientConfig)) -> (ClientSession, Vec<ClientAction>) {
    let mut cfg = ClientConfig::new("f");
    f(&mut cfg);
    ClientSession::start(cfg, addr(SERVER))
}

#[test]
fn request_carries_requested_options() {
    let (_, acts) = start(|c| {
        c.blksize = Some(1428);
        c.windowsize = Some(16);
        c.timeout_secs = Some(3);
        c.request_tsize = true;
    });
    let ClientAction::Send {
        to,
        packet: Packet::Rrq(r),
    } = &acts[0]
    else {
        panic!()
    };
    assert_eq!(*to, addr(SERVER));
    assert_eq!(r.options.get("blksize"), Some("1428"));
    assert_eq!(r.options.get("windowsize"), Some("16"));
    assert_eq!(r.options.get("timeout"), Some("3"));
    assert_eq!(r.options.get("tsize"), Some("0"));
    assert_eq!(acts[1], ClientAction::SetTimer(Duration::from_secs(1)));
}

#[test]
fn bad_oacks_are_answered_with_error_8() {
    let cases: Vec<Packet> = vec![
        oack(&[("tsize", "5")]),      // never requested
        oack(&[("blksize", "2000")]), // larger than requested 1428
        oack(&[("blksize", "4")]),    // below the RFC minimum
        oack(&[("blksize", "abc")]),
        oack(&[("timeout", "4")]), // must match the request (3)
        oack(&[("foo", "1")]),
        oack(&[("windowsize", "17")]),
    ];
    for bad in cases {
        let (mut c, _) = start(|c| {
            c.blksize = Some(1428);
            c.windowsize = Some(16);
            c.timeout_secs = Some(3);
        });
        let acts = c.handle(pkt(TID, bad.clone()));
        let s = sends(&acts);
        assert!(
            matches!(
                s[0],
                Packet::Error {
                    code: ErrorCode::OptionNegotiation,
                    ..
                }
            ),
            "{bad:?}"
        );
        assert!(matches!(finished(&acts), Some(Outcome::Failed(_))));
    }
}

#[test]
fn good_oack_is_confirmed_with_ack_0_and_applied() {
    let (mut c, _) = start(|c| {
        c.blksize = Some(1428);
        c.windowsize = Some(16);
        c.timeout_secs = Some(3);
        c.request_tsize = true;
    });
    let acts = c.handle(pkt(
        TID,
        oack(&[
            ("blksize", "1000"),
            ("windowsize", "4"),
            ("timeout", "3"),
            ("tsize", "777"),
        ]),
    ));
    assert_eq!(sends(&acts), [&Packet::Ack { block: 0 }]);
    assert!(acts.contains(&ClientAction::SetTimer(Duration::from_secs(3))));
    assert_eq!(
        (c.blksize(), c.windowsize(), c.announced_size()),
        (1000, 4, Some(777))
    );
}

#[test]
fn replies_from_other_hosts_are_ignored_before_lock() {
    let (mut c, _) = start(|_| {});
    let acts = c.handle(pkt(
        "10.0.0.99:50000",
        Packet::Data {
            block: 1,
            data: vec![1; 512],
        },
    ));
    assert!(acts.is_empty());
    // same host, any port locks on
    let acts = c.handle(pkt(
        TID,
        Packet::Data {
            block: 1,
            data: vec![1; 512],
        },
    ));
    assert_eq!(sends(&acts), [&Packet::Ack { block: 1 }]);
    // after the lock another port gets ERROR 5 and does not disturb the transfer
    let acts = c.handle(pkt(
        "10.0.0.1:50001",
        Packet::Data {
            block: 2,
            data: vec![2; 512],
        },
    ));
    assert!(matches!(
        sends(&acts)[0],
        Packet::Error {
            code: ErrorCode::UnknownTid,
            ..
        }
    ));
    assert!(!c.is_done());
}

#[test]
fn oversize_block_is_illegal() {
    let (mut c, _) = start(|_| {});
    let acts = c.handle(pkt(
        TID,
        Packet::Data {
            block: 1,
            data: vec![0; 513],
        },
    ));
    assert!(matches!(
        sends(&acts)[0],
        Packet::Error {
            code: ErrorCode::IllegalOperation,
            ..
        }
    ));
}

#[test]
fn dallies_and_reacknowledges_a_retransmitted_final_block() {
    let (mut c, _) = start(|_| {});
    let acts = c.handle(pkt(
        TID,
        Packet::Data {
            block: 1,
            data: vec![7; 10],
        },
    ));
    assert_eq!(sends(&acts), [&Packet::Ack { block: 1 }]);
    assert!(finished(&acts).is_none(), "must dally, not finish");
    let acts = c.handle(pkt(
        TID,
        Packet::Data {
            block: 1,
            data: vec![7; 10],
        },
    ));
    assert_eq!(sends(&acts), [&Packet::Ack { block: 1 }]);
    assert_eq!(
        finished(&c.handle(ClientEvent::Timeout)),
        Some(&Outcome::Completed)
    );
}

#[test]
fn duplicate_blocks_are_not_delivered_twice_and_gap_acks_once() {
    let (mut c, _) = start(|c| c.windowsize = Some(4));
    c.handle(pkt(TID, oack(&[("windowsize", "4")])));
    let blk = |n: u16| {
        pkt(
            TID,
            Packet::Data {
                block: n,
                data: vec![n as u8; 512],
            },
        )
    };
    let a = c.handle(blk(1));
    assert!(matches!(&a[0], ClientAction::Deliver { offset: 0, .. }));
    // block 3 arrives before 2: one ACK 1, then silence for the rest of the gap
    assert_eq!(sends(&c.handle(blk(3))), [&Packet::Ack { block: 1 }]);
    assert!(sends(&c.handle(blk(4))).is_empty());
    // a duplicate of block 1 while the window is open does not provoke an ACK
    assert!(sends(&c.handle(blk(1))).is_empty());
    // 2, 3, 4 re-sent in order complete the window: one ACK 4, three deliveries total
    let a2 = c.handle(blk(2));
    assert!(a2.iter().all(|x| !matches!(x, ClientAction::Send { .. })));
    c.handle(blk(3));
    let a4 = c.handle(blk(4));
    assert_eq!(sends(&a4), [&Packet::Ack { block: 4 }]);
}

#[test]
fn timeout_resends_last_packet_then_fails() {
    let (mut c, _) = start(|c| c.max_retries = 2);
    for _ in 0..2 {
        let acts = c.handle(ClientEvent::Timeout);
        let ClientAction::Send {
            to,
            packet: Packet::Rrq(_),
        } = &acts[0]
        else {
            panic!("{acts:?}")
        };
        assert_eq!(*to, addr(SERVER));
    }
    assert_eq!(
        finished(&c.handle(ClientEvent::Timeout)),
        Some(&Outcome::TimedOut)
    );
    assert!(c.handle(ClientEvent::Timeout).is_empty());
}

#[test]
fn server_error_ends_with_peer_error() {
    let (mut c, _) = start(|_| {});
    let acts = c.handle(pkt(TID, Packet::error(ErrorCode::FileNotFound, "nope")));
    assert_eq!(
        finished(&acts),
        Some(&Outcome::PeerError {
            code: ErrorCode::FileNotFound,
            message: "nope".into()
        })
    );
}
