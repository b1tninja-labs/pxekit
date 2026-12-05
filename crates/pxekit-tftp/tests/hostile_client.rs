//! Hostile-input tests for the client session: lying OACKs, stray and spoofed packets,
//! out-of-order and duplicate DATA, oversize blocks, size caps, bounded retries.
#![allow(
    clippy::cast_possible_truncation,
    clippy::too_many_lines,
    clippy::field_reassign_with_default
)]
#![allow(
    clippy::assert_is_empty,
    clippy::similar_names,
    clippy::semicolon_if_nothing_returned,
    clippy::wrong_self_convention,
    clippy::items_after_statements,
    clippy::needless_pass_by_value,
    clippy::manual_assert,
    clippy::unreadable_literal
)] // test code

#[path = "common/hostile_rig.rs"]
mod rig;

use pxekit_tftp::{
    ClientAction, ClientConfig, ClientEvent, ClientSession, DecodeError, ErrorCode, Options,
    Outcome, Packet, Rollover,
};
use rig::{Xorshift, addr, iterations, pattern};

const SERVER: &str = "10.0.0.1:69";
const TID: &str = "10.0.0.1:5000";

fn opts(v: &[(&str, &str)]) -> Options {
    let mut o = Options::new();
    for (n, val) in v {
        o.push(n, *val);
    }
    o
}

fn pkt(from: &str, packet: Packet) -> ClientEvent {
    ClientEvent::Packet {
        from: addr(from),
        packet,
    }
}

fn data(block: u16, d: &[u8]) -> Packet {
    Packet::Data {
        block,
        data: d.to_vec(),
    }
}

fn finish(acts: &[ClientAction]) -> Option<&Outcome> {
    acts.iter().find_map(|a| match a {
        ClientAction::Finish(o) => Some(o),
        _ => None,
    })
}

fn sends(acts: &[ClientAction]) -> Vec<(std::net::SocketAddr, &Packet)> {
    acts.iter()
        .filter_map(|a| match a {
            ClientAction::Send { to, packet } => Some((*to, packet)),
            _ => None,
        })
        .collect()
}

fn delivered(acts: &[ClientAction]) -> usize {
    acts.iter()
        .map(|a| match a {
            ClientAction::Deliver { data, .. } => data.len(),
            _ => 0,
        })
        .sum()
}

fn start(f: impl FnOnce(&mut ClientConfig)) -> ClientSession {
    let mut cfg = ClientConfig::new("boot/x");
    f(&mut cfg);
    ClientSession::start(cfg, addr(SERVER)).0
}

fn all_options(c: &mut ClientConfig) {
    c.blksize = Some(1024);
    c.windowsize = Some(4);
    c.timeout_secs = Some(5);
    c.request_tsize = true;
}

#[test]
fn stray_error_packets_are_never_answered() {
    let mut c = start(|_| {});
    // before the lock: ignored
    assert!(
        c.handle(pkt("10.0.0.9:1", Packet::error(ErrorCode::NotDefined, "x")))
            .is_empty()
    );
    // lock on a first block
    let a = c.handle(pkt(TID, data(1, &[0; 512])));
    assert_eq!(sends(&a).len(), 1);
    // after the lock: a stray ERROR is not answered, a stray ACK is
    let a = c.handle(pkt("10.0.0.9:1", Packet::error(ErrorCode::UnknownTid, "x")));
    assert!(a.is_empty(), "{a:?}");
    let a = c.handle(pkt("10.0.0.9:1", Packet::Ack { block: 1 }));
    assert_eq!(sends(&a).len(), 1);
    assert!(matches!(
        sends(&a)[0].1,
        Packet::Error {
            code: ErrorCode::UnknownTid,
            ..
        }
    ));
    // in the dally state too
    let a = c.handle(pkt(TID, data(2, &[1])));
    assert!(sends(&a).len() == 1 && !c.is_done());
    let a = c.handle(pkt("10.0.0.9:2", Packet::error(ErrorCode::UnknownTid, "x")));
    assert!(a.is_empty(), "{a:?}");
}

#[test]
fn unusable_stray_sources_get_no_reply() {
    let mut c = start(|_| {});
    c.handle(pkt(TID, data(1, &[0; 512])));
    for bad in [
        "255.255.255.255:69",
        "224.0.0.1:9",
        "10.0.0.9:0",
        "0.0.0.0:5",
        "[ff02::1]:9",
    ] {
        let a = c.handle(pkt(bad, Packet::Ack { block: 1 }));
        assert!(a.is_empty(), "{bad}: {a:?}");
    }
    // a malformed datagram from a stranger changes nothing
    let a = c.handle(ClientEvent::Malformed {
        from: addr("10.0.0.9:9"),
        error: DecodeError::Truncated,
    });
    assert!(a.is_empty());
    assert!(!c.is_done());
}

#[test]
fn one_reply_per_datagram_and_never_larger_than_an_ack_or_short_error() {
    let mut c = start(all_options);
    let a = c.handle(pkt(
        TID,
        Packet::Oack(opts(&[
            ("blksize", "1024"),
            ("windowsize", "4"),
            ("timeout", "5"),
            ("tsize", "100000"),
        ])),
    ));
    assert_eq!(sends(&a).len(), 1);
    let mut rng = Xorshift(0xC11E_0001);
    for _ in 0..iterations(3000) {
        let from = if rng.below(4) == 0 { "10.0.0.9:1" } else { TID };
        let packet = match rng.below(6) {
            0 => data(rng.next_u64() as u16, &vec![0; rng.below(1100) as usize]),
            1 => data(rng.below(8) as u16, &[0; 1024]),
            2 => Packet::Ack {
                block: rng.below(5) as u16,
            },
            3 => Packet::Oack(opts(&[("blksize", "8")])),
            4 => Packet::error(ErrorCode::NotDefined, "x"),
            _ => data(1, &[]),
        };
        let a = c.handle(pkt(from, packet));
        let s = sends(&a);
        assert!(s.len() <= 1, "{a:?}");
        for (_, p) in &s {
            let n = p.encode().unwrap().len();
            assert!(n <= 40, "reply of {n} bytes");
        }
        if c.is_done() {
            assert!(c.handle(pkt(TID, data(1, &[]))).is_empty());
            return;
        }
    }
}

#[test]
fn lying_oacks_are_refused_with_error_8_or_3() {
    // (what we asked, what the server claims)
    let cases: Vec<(&str, Vec<(&str, &str)>)> = vec![
        ("blksize 0", vec![("blksize", "0")]),
        ("blksize 7", vec![("blksize", "7")]),
        ("blksize larger than asked", vec![("blksize", "1025")]),
        ("blksize 65536", vec![("blksize", "65536")]),
        (
            "blksize overflow",
            vec![("blksize", "18446744073709551616")],
        ),
        ("blksize plus", vec![("blksize", "+8")]),
        ("blksize empty", vec![("blksize", "")]),
        ("blksize hex", vec![("blksize", "0x400")]),
        ("blksize space", vec![("blksize", " 512")]),
        ("windowsize 0", vec![("windowsize", "0")]),
        ("windowsize larger", vec![("windowsize", "5")]),
        ("windowsize 65536", vec![("windowsize", "65536")]),
        ("timeout differs", vec![("timeout", "6")]),
        ("timeout 0", vec![("timeout", "0")]),
        ("timeout 261", vec![("timeout", "261")]),
        ("tsize not a number", vec![("tsize", "big")]),
        ("tsize negative", vec![("tsize", "-1")]),
        ("tsize overflow", vec![("tsize", "99999999999999999999999")]),
        ("unrequested option", vec![("rollover", "1")]),
        ("empty-looking unrequested", vec![("x", "1")]),
        (
            "good then bad",
            vec![("blksize", "512"), ("windowsize", "9")],
        ),
        (
            "bad then good",
            vec![("windowsize", "9"), ("blksize", "512")],
        ),
    ];
    for (label, oack) in cases {
        let mut c = start(all_options);
        let a = c.handle(pkt(TID, Packet::Oack(opts(&oack))));
        assert!(
            matches!(finish(&a), Some(Outcome::Failed(_))),
            "{label}: {a:?}"
        );
        let s = sends(&a);
        assert_eq!(s.len(), 1, "{label}");
        assert!(
            matches!(
                s[0].1,
                Packet::Error {
                    code: ErrorCode::OptionNegotiation,
                    ..
                }
            ),
            "{label}: {:?}",
            s[0].1
        );
        assert!(c.is_done());
        assert!(
            c.handle(pkt(TID, data(1, &[1]))).is_empty(),
            "{label}: inert after the end"
        );
    }
}

#[test]
fn oack_option_names_are_case_insensitive_and_accepted_values_apply() {
    let mut c = start(all_options);
    let a = c.handle(pkt(
        TID,
        Packet::Oack(opts(&[
            ("BLKSIZE", "1024"),
            ("WindowSize", "4"),
            ("TIMEOUT", "5"),
            ("TSIZE", "5000"),
        ])),
    ));
    assert!(finish(&a).is_none(), "{a:?}");
    assert_eq!(
        (c.blksize(), c.windowsize(), c.announced_size()),
        (1024, 4, Some(5000))
    );
    let s = sends(&a);
    assert!(matches!(s[0].1, Packet::Ack { block: 0 }));
    // boundary values accepted: blksize 8 (min), windowsize 1, tsize 0
    let mut c = start(all_options);
    let a = c.handle(pkt(
        TID,
        Packet::Oack(opts(&[
            ("blksize", "8"),
            ("windowsize", "1"),
            ("tsize", "0"),
        ])),
    ));
    assert!(finish(&a).is_none());
    assert_eq!(
        (c.blksize(), c.windowsize(), c.announced_size()),
        (8, 1, Some(0))
    );
    // an OACK that repeats the same name (built by hand) is applied once and does not panic
    let mut c = start(all_options);
    let a = c.handle(pkt(
        TID,
        Packet::Oack(opts(&[("blksize", "512"), ("blksize", "256")])),
    ));
    assert!(finish(&a).is_none() || matches!(finish(&a), Some(Outcome::Failed(_))));
}

#[test]
fn oack_without_requested_options_is_refused() {
    // we asked for nothing; any OACK is an unrequested option, and an empty one is harmless
    let mut c = start(|_| {});
    let a = c.handle(pkt(TID, Packet::Oack(opts(&[("blksize", "512")]))));
    assert!(matches!(finish(&a), Some(Outcome::Failed(_))));
    let mut c = start(|_| {});
    let a = c.handle(pkt(TID, Packet::Oack(Options::new())));
    assert!(finish(&a).is_none());
}

#[test]
fn tsize_over_the_cap_is_refused_with_error_3() {
    let mut c = start(|c| {
        c.request_tsize = true;
        c.max_file_size = 1000;
    });
    let a = c.handle(pkt(TID, Packet::Oack(opts(&[("tsize", "1001")]))));
    assert!(matches!(
        sends(&a)[0].1,
        Packet::Error {
            code: ErrorCode::DiskFull,
            ..
        }
    ));
    let mut c = start(|c| {
        c.request_tsize = true;
        c.max_file_size = 1000;
    });
    let a = c.handle(pkt(TID, Packet::Oack(opts(&[("tsize", "1000")]))));
    assert!(finish(&a).is_none());
    let mut c = start(|c| {
        c.request_tsize = true;
        c.max_file_size = 1000;
    });
    let a = c.handle(pkt(
        TID,
        Packet::Oack(opts(&[("tsize", "18446744073709551615")])),
    ));
    assert!(matches!(finish(&a), Some(Outcome::Failed(_))));
}

/// Delivered bytes never exceed `max_file_size`, whatever the server sends.
#[test]
fn data_cap_holds_exactly() {
    for cap in [0u64, 1, 511, 512, 513, 1024, 1500] {
        let mut c = start(|c| c.max_file_size = cap);
        let mut total = 0u64;
        let mut ended = false;
        for b in 1..=10u16 {
            let a = c.handle(pkt(TID, data(b, &[7; 512])));
            total += delivered(&a) as u64;
            assert!(total <= cap, "cap {cap}: delivered {total}");
            if finish(&a).is_some() {
                assert!(matches!(finish(&a), Some(Outcome::Failed(_))));
                ended = true;
                break;
            }
        }
        assert!(
            ended,
            "cap {cap}: server sent 5 KiB and the client never stopped"
        );
    }
    // the final short block that lands exactly on the cap completes
    let mut c = start(|c| c.max_file_size = 600);
    c.handle(pkt(TID, data(1, &[1; 512])));
    let a = c.handle(pkt(TID, data(2, &[1; 88])));
    assert_eq!(delivered(&a), 88);
    assert!(finish(&a).is_none());
    // one byte more is refused
    let mut c = start(|c| c.max_file_size = 600);
    c.handle(pkt(TID, data(1, &[1; 512])));
    let a = c.handle(pkt(TID, data(2, &[1; 89])));
    assert_eq!(delivered(&a), 0);
    assert!(matches!(
        sends(&a)[0].1,
        Packet::Error {
            code: ErrorCode::DiskFull,
            ..
        }
    ));
}

#[test]
fn oversize_blocks_are_refused_at_the_negotiated_size() {
    for (blk, over) in [
        (None, 513usize),
        (Some(8u16), 9),
        (Some(1024), 1025),
        (Some(1024), 65_000),
    ] {
        let mut c = start(|c| {
            c.blksize = blk;
        });
        if let Some(b) = blk {
            c.handle(pkt(TID, Packet::Oack(opts(&[("blksize", &b.to_string())]))));
        }
        let a = c.handle(pkt(TID, data(1, &vec![0; over])));
        assert_eq!(delivered(&a), 0, "{blk:?}/{over}");
        assert!(matches!(
            sends(&a)[0].1,
            Packet::Error {
                code: ErrorCode::IllegalOperation,
                ..
            }
        ));
        assert!(matches!(finish(&a), Some(Outcome::Failed(_))));
    }
}

#[test]
fn a_server_that_ignores_our_options_gets_the_default_block_size() {
    // We asked for 1024 but the server answers with DATA 1 directly: 512 applies.
    let mut c = start(all_options);
    let a = c.handle(pkt(TID, data(1, &[0; 700])));
    assert!(matches!(finish(&a), Some(Outcome::Failed(_))), "{a:?}");
    let mut c = start(all_options);
    let a = c.handle(pkt(TID, data(1, &[0; 512])));
    assert_eq!(delivered(&a), 512);
}

#[test]
fn only_the_first_server_ip_is_believed_and_only_for_valid_first_replies() {
    let mut c = start(|_| {});
    // other host: ignored whatever it sends
    for p in [
        data(1, &[0; 512]),
        Packet::Oack(Options::new()),
        Packet::error(ErrorCode::NotDefined, "x"),
    ] {
        assert!(c.handle(pkt("10.0.0.99:5000", p)).is_empty());
    }
    // right host, packets that are not a first reply: ignored
    for p in [
        data(2, &[0; 512]),
        Packet::Ack { block: 0 },
        Packet::Ack { block: 1 },
        data(0, &[]),
        data(65535, &[0; 3]),
    ] {
        assert!(c.handle(pkt(TID, p)).is_empty(), "locked on a non-reply");
    }
    // the server's well-known address replying from port 69 itself is a valid first reply
    let a = c.handle(pkt(SERVER, data(1, &[0; 10])));
    assert_eq!(delivered(&a), 10);
}

#[test]
fn error_before_and_after_lock_ends_with_peer_error_only_from_the_right_source() {
    let mut c = start(|_| {});
    let a = c.handle(pkt(TID, Packet::error(ErrorCode::FileNotFound, "nope")));
    assert!(matches!(
        finish(&a),
        Some(Outcome::PeerError {
            code: ErrorCode::FileNotFound,
            ..
        })
    ));
    assert!(sends(&a).is_empty(), "never answer an ERROR");
    let mut c = start(|_| {});
    c.handle(pkt(TID, data(1, &[0; 512])));
    assert!(
        c.handle(pkt(
            "10.0.0.1:5001",
            Packet::error(ErrorCode::NotDefined, "spoof")
        ))
        .is_empty()
    );
    assert!(!c.is_done());
}

#[test]
fn malformed_datagrams_only_matter_from_the_locked_peer() {
    let mut c = start(|_| {});
    assert!(
        c.handle(ClientEvent::Malformed {
            from: addr(TID),
            error: DecodeError::Truncated
        })
        .is_empty(),
        "unlocked"
    );
    c.handle(pkt(TID, data(1, &[0; 512])));
    let a = c.handle(ClientEvent::Malformed {
        from: addr("10.0.0.7:7"),
        error: DecodeError::Truncated,
    });
    assert!(a.is_empty());
    let a = c.handle(ClientEvent::Malformed {
        from: addr(TID),
        error: DecodeError::UnknownOpcode(9),
    });
    assert!(matches!(finish(&a), Some(Outcome::Failed(_))));
    assert_eq!(sends(&a).len(), 1);
}

#[test]
fn retries_are_bounded_and_resend_goes_to_the_right_place() {
    let mut c = start(|c| c.max_retries = 3);
    let mut rrqs = 0;
    for _ in 0..10 {
        let a = c.handle(ClientEvent::Timeout);
        for (to, p) in sends(&a) {
            assert!(matches!(p, Packet::Rrq(_)));
            assert_eq!(to, addr(SERVER));
            rrqs += 1;
        }
        if let Some(o) = finish(&a) {
            assert_eq!(*o, Outcome::TimedOut);
            break;
        }
    }
    assert_eq!(rrqs, 3);
    assert!(c.is_done());
    // after the lock, resends go to the server's TID
    let mut c = start(|c| c.max_retries = 2);
    c.handle(pkt(TID, data(1, &[0; 512])));
    let a = c.handle(ClientEvent::Timeout);
    assert_eq!(sends(&a)[0].0, addr(TID));
    // progress resets the counter
    c.handle(pkt(TID, data(2, &[0; 512])));
    for _ in 0..2 {
        assert!(finish(&c.handle(ClientEvent::Timeout)).is_none());
    }
    assert!(finish(&c.handle(ClientEvent::Timeout)).is_some());
}

#[test]
fn cancel_in_every_state() {
    let mut c = start(|_| {});
    let a = c.handle(ClientEvent::Cancel);
    assert_eq!(finish(&a), Some(&Outcome::Cancelled));
    assert!(c.handle(ClientEvent::Cancel).is_empty());
    let mut c = start(|_| {});
    c.handle(pkt(TID, data(1, &[1; 3]))); // dally
    let a = c.handle(ClientEvent::Cancel);
    assert_eq!(finish(&a), Some(&Outcome::Completed));
}

/// Out-of-order, duplicated, future and stale DATA never deliver a byte twice, out of
/// order or from the wrong block: what is delivered is always a prefix of the real file.
#[test]
fn hostile_data_ordering_only_ever_delivers_a_prefix_of_the_file() {
    let mut rng = Xorshift(0xDA7A_0001);
    for round in 0..iterations(600) {
        let blk = [8usize, 100, 512][rng.below(3) as usize];
        let win = [1u16, 2, 5][rng.below(3) as usize];
        let file = pattern([0usize, 7, blk * 3, blk * 7 + 5, blk * 20][rng.below(5) as usize]);
        let nblocks = file.len() / blk + 1;
        let chunk = |b: usize| -> Vec<u8> {
            let s = ((b - 1) * blk).min(file.len());
            let e = (b * blk).min(file.len());
            file[s..e].to_vec()
        };
        let mut c = start(|c| {
            c.blksize = Some(blk as u16);
            c.windowsize = Some(win);
            c.max_retries = 1_000_000;
        });
        let a = c.handle(pkt(
            TID,
            Packet::Oack(opts(&[
                ("blksize", &blk.to_string()),
                ("windowsize", &win.to_string()),
            ])),
        ));
        assert!(finish(&a).is_none());
        let mut got: Vec<u8> = Vec::new();
        for _ in 0..400 {
            // a block number near the in-order position, with the correct payload for that number
            let next = got.len() / blk + 1;
            let b = match rng.below(6) {
                0..=2 => next,
                3 => next.saturating_sub(1 + rng.below(3) as usize).max(1),
                4 => next + 1 + rng.below(4) as usize,
                _ => rng.below(nblocks as u64 + 3) as usize,
            };
            let payload = if b >= 1 && b <= nblocks {
                chunk(b)
            } else {
                vec![0xEE; blk]
            };
            let from = if rng.below(8) == 0 {
                "10.0.0.66:1"
            } else {
                TID
            };
            let a = c.handle(pkt(from, data(b as u16, &payload)));
            for act in &a {
                if let ClientAction::Deliver { offset, data } = act {
                    assert_eq!(*offset as usize, got.len(), "round {round}: gap or overlap");
                    got.extend_from_slice(data);
                }
            }
            assert!(
                got.len() <= file.len(),
                "round {round}: delivered more than the file"
            );
            assert_eq!(
                got[..],
                file[..got.len()],
                "round {round}: delivered bytes differ from the file"
            );
            if finish(&a).is_some() {
                break;
            }
            if c.is_done() {
                break;
            }
        }
    }
}

#[test]
fn rollover_refuse_client_does_not_deliver_past_65535() {
    let mut c = start(|c| {
        c.blksize = Some(8);
        c.rollover = Rollover::Refuse;
    });
    c.handle(pkt(TID, Packet::Oack(opts(&[("blksize", "8")]))));
    let mut last = Vec::new();
    for b in 1u64..=65_536 {
        last = c.handle(pkt(TID, data((b % 65536) as u16, &[b as u8; 8])));
        if finish(&last).is_some() {
            assert_eq!(b, 65_536, "must stop exactly at the wrap");
            break;
        }
    }
    assert!(matches!(
        sends(&last)[0].1,
        Packet::Error {
            code: ErrorCode::DiskFull,
            ..
        }
    ));
}

#[test]
fn wrap_policy_accepts_block_zero_after_65535() {
    let mut c = start(|c| c.blksize = Some(8));
    c.handle(pkt(TID, Packet::Oack(opts(&[("blksize", "8")]))));
    let mut total = 0usize;
    for b in 1u64..=65_540 {
        let a = c.handle(pkt(TID, data((b % 65536) as u16, &[1; 8])));
        total += delivered(&a);
        assert!(finish(&a).is_none(), "block {b}");
    }
    assert_eq!(total, 65_540 * 8);
}

/// A flood of one repeated, stale block is acknowledged once per burst, not once each.
#[test]
fn stale_data_flood_is_not_amplified() {
    let mut c = start(|_| {});
    c.handle(pkt(TID, data(1, &[1; 512])));
    c.handle(pkt(TID, data(2, &[1; 512])));
    let mut acks = 0;
    for _ in 0..1000 {
        let a = c.handle(pkt(TID, data(1, &[1; 512])));
        acks += sends(&a).len();
        assert_eq!(delivered(&a), 0);
    }
    assert_eq!(acks, 1, "one corrective ACK for a burst of duplicates");
}

/// A block exactly one window beyond the next expected one, seen while a window is half
/// received, is not acknowledged: the sender cannot have sent it, and a mid-window ACK would
/// make a correct sender restart its window.
#[test]
fn block_just_past_the_window_is_not_acknowledged_mid_window() {
    let mut c = start(|c| {
        c.blksize = Some(8);
        c.windowsize = Some(4);
    });
    c.handle(pkt(
        TID,
        Packet::Oack(opts(&[("blksize", "8"), ("windowsize", "4")])),
    ));
    let a = c.handle(pkt(TID, data(1, &[1; 8])));
    assert!(sends(&a).is_empty(), "mid-window: no ACK yet");
    // expected is 2; block 6 is 4 past it, exactly the window size
    let a = c.handle(pkt(TID, data(6, &[1; 8])));
    assert!(sends(&a).is_empty(), "{a:?}");
    // block 5 is inside the window beyond the gap: that is a sequence error, one ACK
    let a = c.handle(pkt(TID, data(5, &[1; 8])));
    assert_eq!(sends(&a).len(), 1);
    assert!(matches!(sends(&a)[0].1, Packet::Ack { block: 1 }));
}
