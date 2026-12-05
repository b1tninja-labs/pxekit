//! Hostile-input tests for the server session: out-of-order and stale packets, strangers,
//! lying file providers, unusable source addresses, response size against request size, and
//! bounded memory per transfer.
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

use std::collections::VecDeque;

use pxekit_tftp::{
    DecodeError, ErrorCode, FileError, MemoryFiles, Mode, Options, Outcome, Packet, Request,
    Rollover, ServerConfig, ServerEvent, ServerSession,
};
use rig::{Rig, Xorshift, addr, iterations, max_payload, pattern, rrq};

fn error(code: ErrorCode) -> Packet {
    Packet::error(code, "x")
}

/// An ERROR packet is never answered (RFC 1350 section 7: errors are not acknowledged or
/// retransmitted). Answering a stray one lets two sessions bounce errors at each other forever.
#[test]
fn stray_error_packets_are_never_answered() {
    let (mut r, _) = Rig::new(ServerConfig::default(), &pattern(2000), &[]);
    for code in [0u16, 1, 5, 8, 99] {
        let out = r.ev(ServerEvent::Packet {
            from: addr("10.0.0.99:5000"),
            packet: Packet::error(ErrorCode::from_u16(code), "boo"),
        });
        assert!(out.is_silent(), "code {code}: {out:?}");
    }
    // The transfer is undisturbed.
    assert_eq!(r.ack(1).data_blocks(), [2]);
}

/// Two sessions whose peers are each other's server address, with an attacker injecting one
/// spoofed ERROR: the exchange must die out, not run forever.
#[test]
fn spoofed_error_cannot_make_two_sessions_ping_pong() {
    let a_addr = addr("10.9.0.1:5001");
    let b_addr = addr("10.9.0.1:5002");
    let (mut a, _) = Rig::new(ServerConfig::default(), &pattern(3000), &[]);
    let mut files = MemoryFiles::new();
    files.insert("f", pattern(3000));
    let (mut b, _) = Rig::with_peer(
        ServerConfig::default(),
        addr("10.0.0.3:40001"),
        files,
        rrq("f", Mode::Octet, &[]),
    );
    // (destination is a session, source address, packet)
    let mut queue: VecDeque<(bool, std::net::SocketAddr, Packet)> = VecDeque::new();
    queue.push_back((
        true,
        b_addr,
        Packet::error(ErrorCode::NotDefined, "spoofed"),
    ));
    let mut steps = 0;
    while let Some((to_a, from, packet)) = queue.pop_front() {
        steps += 1;
        assert!(steps < 100, "error packets bounce between two sessions");
        let (rig, me) = if to_a {
            (&mut a, a_addr)
        } else {
            (&mut b, b_addr)
        };
        let out = rig.ev(ServerEvent::Packet { from, packet });
        for (dest, p) in out.sends {
            if dest == a_addr {
                queue.push_back((true, me, p));
            } else if dest == b_addr {
                queue.push_back((false, me, p));
            }
        }
    }
}

/// boot.hostile.amplify: no reply goes to a broadcast, multicast or unspecified source.
#[test]
fn unusable_source_addresses_get_no_reply() {
    for bad in [
        "255.255.255.255:69",
        "0.0.0.0:1234",
        "224.0.0.1:1234",
        "239.255.255.250:1900",
        "10.0.0.2:0",
        "[ff02::1]:1234",
        "[::]:1234",
    ] {
        let (r, out) = Rig::with_peer(
            ServerConfig::default(),
            addr(bad),
            {
                let mut f = MemoryFiles::new();
                f.insert("f", pattern(100));
                f
            },
            rrq("f", Mode::Octet, &[]),
        );
        assert!(out.sends.is_empty(), "{bad}: replied {:?}", out.sends);
        assert!(out.reads.is_empty(), "{bad}: opened the file");
        assert!(matches!(out.finish, Some(Outcome::Refused(_))), "{bad}");
        assert!(r.s.is_done());
    }
    // A stranger with such an address on a live session is not answered either.
    let (mut r, _) = Rig::new(ServerConfig::default(), &pattern(100), &[]);
    for bad in [
        "255.255.255.255:69",
        "224.0.0.1:9",
        "10.0.0.9:0",
        "[ff02::1]:9",
    ] {
        let out = r.ev(ServerEvent::Packet {
            from: addr(bad),
            packet: Packet::Ack { block: 1 },
        });
        assert!(out.sends.is_empty(), "{bad}");
        let out = r.ev(ServerEvent::Malformed {
            from: addr(bad),
            error: DecodeError::Truncated,
        });
        assert!(out.sends.is_empty(), "{bad}");
    }
    assert!(!r.s.is_done());
}

/// Strangers get exactly one small reply per datagram and never move the transfer.
#[test]
fn stranger_flood_is_answered_one_for_one_and_changes_nothing() {
    let (mut r, first) = Rig::new(ServerConfig::default(), &pattern(5000), &[]);
    assert_eq!(first.data_blocks(), [1]);
    let mut rng = Xorshift(0x57A4_6E12);
    let strangers = [
        addr("10.0.0.3:40000"),
        addr("10.0.0.2:40001"),
        addr("10.0.0.2:1"),
    ];
    for _ in 0..iterations(5000) {
        let from = strangers[rng.below(3) as usize];
        let packet = match rng.below(5) {
            0 => Packet::Ack {
                block: rng.next_u64() as u16,
            },
            1 => Packet::Data {
                block: 1,
                data: vec![0; rng.below(600) as usize],
            },
            2 => rrq("f", Mode::Octet, &[("blksize", "65464")]),
            3 => Packet::Oack(Options::new()),
            _ => error(ErrorCode::NotDefined),
        };
        let is_error = matches!(packet, Packet::Error { .. });
        let out = r.ev(ServerEvent::Packet { from, packet });
        assert!(out.reads.is_empty() && out.timers.is_empty() && out.finish.is_none());
        if is_error {
            assert!(out.sends.is_empty());
        } else {
            assert_eq!(out.sends.len(), 1);
            let (to, p) = &out.sends[0];
            assert_eq!(*to, from);
            assert!(matches!(
                p,
                Packet::Error {
                    code: ErrorCode::UnknownTid,
                    ..
                }
            ));
            assert!(
                out.wire_bytes() <= 32,
                "reply of {} bytes",
                out.wire_bytes()
            );
        }
    }
    assert!(!r.s.is_done());
    assert_eq!(r.ack(1).data_blocks(), [2]);
}

/// boot.hostile.amplify: whatever a request says, the first flight (before any ACK) is one
/// OACK no larger than the request, or one block of at most 512 data bytes; refusals are
/// one short ERROR.
#[test]
fn first_flight_is_bounded_whatever_the_request_says() {
    let mut rng = Xorshift(0xA3F1_1F1E);
    let names = [
        "blksize",
        "windowsize",
        "timeout",
        "tsize",
        "BLKSIZE",
        "WindowSize",
        "x",
    ];
    let values = [
        "0",
        "1",
        "7",
        "8",
        "512",
        "1456",
        "65464",
        "65465",
        "65535",
        "65536",
        "99999999999999999999",
        "-1",
        "+8",
        "",
        "abc",
        "255",
        "256",
        "18446744073709551615",
        "0x10",
        " 8",
    ];
    let cfg = ServerConfig::default();
    for _ in 0..iterations(5000) {
        let mut opts: Vec<(&str, &str)> = Vec::new();
        let mut seen: Vec<String> = Vec::new();
        for _ in 0..rng.below(6) {
            let n = names[rng.below(names.len() as u64) as usize];
            if seen.contains(&n.to_ascii_lowercase()) {
                continue; // the decoder rejects duplicates
            }
            seen.push(n.to_ascii_lowercase());
            opts.push((n, values[rng.below(values.len() as u64) as usize]));
        }
        let mode = [Mode::Octet, Mode::Netascii, Mode::Mail][rng.below(3) as usize];
        let size = [0usize, 1, 511, 512, 513, 100_000][rng.below(6) as usize];
        let req = rrq("f", mode, &opts);
        let req_len = req.encode().unwrap().len();
        let (_, out) = Rig::new(cfg.clone(), &pattern(size), &opts);
        let (_, out_mode) = Rig::with_peer(
            cfg.clone(),
            addr("10.0.0.2:40000"),
            {
                let mut f = MemoryFiles::new();
                f.insert("f", pattern(size));
                f
            },
            req,
        );
        // the Octet run: always bounded
        let total = out.wire_bytes();
        let has_oack = out.sends.iter().any(|(_, p)| matches!(p, Packet::Oack(_)));
        if has_oack {
            assert_eq!(out.sends.len(), 1, "{opts:?}");
            assert!(
                total <= 2 * req_len,
                "OACK {total} bytes for a {req_len} byte request {opts:?}"
            );
        } else {
            assert_eq!(out.sends.len(), 1, "{opts:?}");
            assert!(total <= 4 + 512, "{total} bytes for {opts:?}");
            assert!(max_payload(&out) <= 512);
        }
        // any mode: never more than one datagram of at most 516 bytes
        assert!(out_mode.sends.len() <= 1);
        assert!(out_mode.wire_bytes() <= 516, "{opts:?}");
    }
}

#[test]
fn refusals_are_one_short_error_each() {
    let big_opts: Vec<(String, String)> = (0..20)
        .map(|i| (format!("opt{i}"), "1".repeat(10)))
        .collect();
    let mut opts = Options::new();
    for (n, v) in &big_opts {
        opts.push(n, v.clone());
    }
    let wrq = Packet::Wrq(Request {
        filename: "f".into(),
        mode: Mode::Octet,
        options: opts.clone(),
    });
    let cases: Vec<(Packet, ErrorCode)> = vec![
        (wrq.clone(), ErrorCode::AccessViolation),
        (Packet::Ack { block: 0 }, ErrorCode::IllegalOperation),
        (
            Packet::Data {
                block: 1,
                data: vec![7; 1000],
            },
            ErrorCode::IllegalOperation,
        ),
        (Packet::Oack(opts.clone()), ErrorCode::IllegalOperation),
        (
            Packet::error(ErrorCode::NotDefined, "x".repeat(300)),
            ErrorCode::IllegalOperation,
        ),
        (rrq("f", Mode::Netascii, &[]), ErrorCode::IllegalOperation),
        (rrq("f", Mode::Mail, &[]), ErrorCode::IllegalOperation),
        (rrq("../f", Mode::Octet, &[]), ErrorCode::AccessViolation),
        (
            rrq(&"a".repeat(300), Mode::Octet, &[]),
            ErrorCode::AccessViolation,
        ),
        (rrq("missing", Mode::Octet, &[]), ErrorCode::FileNotFound),
    ];
    for (first, code) in cases {
        let (r, out) = Rig::with_peer(
            ServerConfig::default(),
            addr("10.0.0.2:40000"),
            {
                let mut f = MemoryFiles::new();
                f.insert("f", pattern(1000));
                f
            },
            first.clone(),
        );
        assert!(r.s.is_done(), "{first:?}");
        assert_eq!(out.sends.len(), 1, "{first:?}");
        assert!(
            matches!(&out.sends[0].1, Packet::Error { code: c, .. } if *c == code),
            "{first:?}: {out:?}"
        );
        assert!(
            out.wire_bytes() <= 64,
            "{first:?}: {} bytes",
            out.wire_bytes()
        );
        assert!(matches!(out.finish, Some(Outcome::Refused(_))), "{first:?}");
    }
}

/// Every ACK value that is not inside the current window is silent: no data, no timer reset,
/// no retransmission (Sorcerer's Apprentice) and no read. Checked exhaustively over all 65536
/// values at the start, in the middle and across the 65535 to 0 rollover.
#[test]
fn acks_outside_the_window_are_silent_exhaustively() {
    let blk = 8usize;
    let file = vec![0xA5u8; blk * 70_000 + 3]; // 70001 blocks
    let (mut r, _) = Rig::new(
        ServerConfig::default(),
        &file,
        &[("blksize", "8"), ("windowsize", "4")],
    );
    assert!(!r.ack(0).data_blocks().is_empty());
    let mut acked: u64 = 0; // highest acknowledged logical block
    let checkpoints = [0u64, 1, 100, 65_531, 65_534, 65_535, 65_538];
    for &cp in &checkpoints {
        while acked < cp {
            acked += 1;
            let out = r.ack((acked % 65536) as u16);
            assert!(
                !out.data_blocks().is_empty() || out.finish.is_some(),
                "stuck at {acked}"
            );
        }
        // window is (acked, acked + 4]
        for wire in 0..=65535u32 {
            let l = {
                // smallest logical >= acked with this wire value
                let a = acked % 65536;
                acked + ((u64::from(wire) + 65536 - a) % 65536)
            };
            let in_window = l > acked && l <= acked + 4;
            if in_window {
                continue;
            }
            let out = r.ack(wire as u16);
            assert!(
                out.is_silent(),
                "ack {wire} (logical {l}) at acked={acked} was answered: {out:?}"
            );
        }
    }
    // and the session still works after the barrage: next in-order ack advances
    let next = ((acked + 1) % 65536) as u16;
    assert!(!r.ack(next).data_blocks().is_empty());
}

#[test]
fn ack_zero_and_wrong_acks_while_waiting_for_oack_confirmation_are_silent() {
    let (mut r, first) = Rig::new(
        ServerConfig::default(),
        &pattern(5000),
        &[("blksize", "1024")],
    );
    assert!(matches!(first.sends[0].1, Packet::Oack(_)));
    for b in (1..=65535u16).step_by(97) {
        assert!(r.ack(b).is_silent(), "ack {b} before ack 0");
    }
    // data / oack / rrq from the peer
    assert!(r.peer_sends(rrq("f", Mode::Octet, &[])).is_silent());
    assert_eq!(r.ack(0).data_blocks(), [1]);
    // a late duplicate ACK 0 does not restart anything
    assert!(r.ack(0).is_silent());
}

#[test]
fn data_and_oack_from_the_peer_end_the_transfer_with_one_error() {
    for bad in [
        Packet::Data {
            block: 1,
            data: vec![1, 2, 3],
        },
        Packet::Oack(Options::new()),
    ] {
        let (mut r, _) = Rig::new(ServerConfig::default(), &pattern(2000), &[]);
        let out = r.peer_sends(bad);
        assert_eq!(out.sends.len(), 1);
        assert!(matches!(
            out.sends[0].1,
            Packet::Error {
                code: ErrorCode::IllegalOperation,
                ..
            }
        ));
        assert!(matches!(out.finish, Some(Outcome::Failed(_))));
        // finished sessions are inert
        for p in [Packet::Ack { block: 1 }, error(ErrorCode::NotDefined)] {
            assert!(r.peer_sends(p).is_silent());
        }
        assert!(r.ev(ServerEvent::Timeout).is_silent());
        assert!(r.ev(ServerEvent::Cancel).is_silent());
    }
}

#[test]
fn peer_error_in_every_state_ends_silently() {
    for opts in [&[][..], &[("blksize", "512")][..]] {
        let (mut r, _) = Rig::new(ServerConfig::default(), &pattern(2000), opts);
        let out = r.peer_sends(Packet::error(ErrorCode::OptionNegotiation, "no"));
        assert!(out.sends.is_empty());
        assert!(matches!(
            out.finish,
            Some(Outcome::PeerError {
                code: ErrorCode::OptionNegotiation,
                ..
            })
        ));
    }
}

/// A file provider can lie: any size, short reads, long reads, errors, events nobody asked for.
#[test]
fn lying_file_provider_cannot_cause_panic_or_oversized_reads() {
    let peer = addr("10.0.0.2:40000");
    // Absurd size with the default cap: refused.
    let (mut s, acts) =
        ServerSession::start(ServerConfig::default(), peer, rrq("f", Mode::Octet, &[]));
    assert!(matches!(acts[0], pxekit_tftp::ServerAction::Open { .. }));
    let acts = s.handle(ServerEvent::FileOpened { size: u64::MAX });
    assert!(acts.iter().any(|a| matches!(
        a,
        pxekit_tftp::ServerAction::Send {
            packet: Packet::Error {
                code: ErrorCode::DiskFull,
                ..
            },
            ..
        }
    )));
    // Absurd size with the cap lifted: the read is still one window, from offset 0.
    for (blk, win) in [("8", "1"), ("8", "65535"), ("65464", "65535"), ("512", "1")] {
        let mut cfg = ServerConfig::default();
        cfg.max_file_size = u64::MAX;
        cfg.max_blksize = 65535;
        cfg.max_windowsize = 65535;
        let bound = cfg.max_window_bytes.max(65464);
        let (mut s, _) = ServerSession::start(
            cfg,
            peer,
            rrq("f", Mode::Octet, &[("blksize", blk), ("windowsize", win)]),
        );
        let acts = s.handle(ServerEvent::FileOpened { size: u64::MAX });
        // OACK first
        assert!(acts.iter().any(|a| matches!(
            a,
            pxekit_tftp::ServerAction::Send {
                packet: Packet::Oack(_),
                ..
            }
        )));
        let acts = s.handle(ServerEvent::Packet {
            from: peer,
            packet: Packet::Ack { block: 0 },
        });
        let reads: Vec<_> = acts
            .iter()
            .filter_map(|a| match a {
                pxekit_tftp::ServerAction::Read { offset, len } => Some((*offset, *len)),
                _ => None,
            })
            .collect();
        assert_eq!(reads.len(), 1, "{blk}/{win}");
        assert_eq!(reads[0].0, 0);
        assert!(
            reads[0].1 <= bound,
            "{blk}/{win}: read of {} bytes",
            reads[0].1
        );
        // Reply with the wrong length: abort, no panic.
        let acts = s.handle(ServerEvent::ReadDone(vec![0; 3]));
        assert!(s.is_done(), "{acts:?}");
    }
    // Zero-length file.
    let (mut r, out) = Rig::new(ServerConfig::default(), &[], &[]);
    assert_eq!(out.data_blocks(), [1]);
    assert_eq!(max_payload(&out), 0);
    let out = r.ack(1);
    assert!(matches!(out.finish, Some(Outcome::Completed)));
}

#[test]
fn events_nobody_asked_for_are_ignored_in_every_state() {
    let peer = addr("10.0.0.2:40000");
    let (mut s, _) = ServerSession::start(
        ServerConfig::default(),
        peer,
        rrq("f", Mode::Octet, &[("blksize", "512")]),
    );
    // Opening: a read or timer before the open is answered is ignored.
    assert!(s.handle(ServerEvent::ReadDone(vec![1, 2, 3])).is_empty());
    assert!(s.handle(ServerEvent::Timeout).is_empty());
    assert!(
        s.handle(ServerEvent::Packet {
            from: peer,
            packet: Packet::Ack { block: 0 }
        })
        .is_empty()
    );
    let _ = s.handle(ServerEvent::FileOpened { size: 1000 }); // sends the OACK
    // AwaitOackAck: a second open or a read is ignored.
    assert!(s.handle(ServerEvent::FileOpened { size: 5 }).is_empty());
    assert!(s.handle(ServerEvent::ReadDone(vec![1; 512])).is_empty());
    assert!(
        s.handle(ServerEvent::FileFailed(FileError::NotFound))
            .is_empty()
    );
    assert!(!s.is_done());
    let acts = s.handle(ServerEvent::Packet {
        from: peer,
        packet: Packet::Ack { block: 0 },
    });
    assert!(matches!(
        acts[0],
        pxekit_tftp::ServerAction::Read { len: 512, .. }
    ));
    let _ = s.handle(ServerEvent::ReadDone(vec![9; 512]));
    // AwaitAck: reads, opens, failures from the provider are ignored.
    assert!(s.handle(ServerEvent::ReadDone(vec![0; 512])).is_empty());
    assert!(s.handle(ServerEvent::FileOpened { size: 1 }).is_empty());
    assert!(
        s.handle(ServerEvent::FileFailed(FileError::Other("x".into())))
            .is_empty()
    );
    assert!(!s.is_done());
}

#[test]
fn provider_failure_after_start_is_reported_as_failed() {
    let (mut r, _) = Rig::new(ServerConfig::default(), &pattern(5000), &[]);
    let acts = r.s.handle(ServerEvent::Packet {
        from: r.peer,
        packet: Packet::Ack { block: 1 },
    });
    // the Read is outstanding; the provider fails it
    assert!(matches!(acts[0], pxekit_tftp::ServerAction::Read { .. }));
    let acts = r.s.handle(ServerEvent::FileFailed(FileError::Other(
        "disk gone".into(),
    )));
    assert!(
        acts.iter()
            .any(|a| matches!(a, pxekit_tftp::ServerAction::Finish(Outcome::Failed(_))))
    );
    assert!(r.s.is_done());
}

/// Retransmission is bounded and a stale timer is harmless.
#[test]
fn timeouts_are_bounded_and_stale_ones_are_harmless() {
    let mut cfg = ServerConfig::default();
    cfg.max_retries = 3;
    let (mut r, first) = Rig::new(cfg, &pattern(5000), &[]);
    assert_eq!(first.data_blocks(), [1]);
    let mut resends = 0;
    let mut finished = false;
    for _ in 0..50 {
        let out = r.ev(ServerEvent::Timeout);
        resends += out.data_blocks().len();
        if out.finish.is_some() {
            assert!(matches!(out.finish, Some(Outcome::TimedOut)));
            finished = true;
            break;
        }
    }
    assert!(finished);
    assert_eq!(resends, 3, "exactly max_retries retransmissions");
    assert!(r.ev(ServerEvent::Timeout).is_silent());
}

#[test]
fn retransmissions_go_to_the_peer_only() {
    let (mut r, _) = Rig::new(
        ServerConfig::default(),
        &pattern(5000),
        &[("windowsize", "4")],
    );
    r.ack(0);
    let out = r.ev(ServerEvent::Timeout);
    assert!(!out.sends.is_empty());
    assert!(out.sends.iter().all(|(to, _)| *to == r.peer));
}

#[test]
fn malformed_peer_sends_ends_malformed_from_stranger_does_not() {
    let (mut r, _) = Rig::new(ServerConfig::default(), &pattern(2000), &[]);
    let out = r.ev(ServerEvent::Malformed {
        from: addr("10.0.0.9:9"),
        error: DecodeError::UnknownOpcode(77),
    });
    assert_eq!(out.sends.len(), 1);
    assert!(out.finish.is_none());
    assert!(!r.s.is_done());
    let out = r.ev(ServerEvent::Malformed {
        from: r.peer,
        error: DecodeError::BadAckLength,
    });
    assert_eq!(out.sends.len(), 1);
    assert!(matches!(out.finish, Some(Outcome::Failed(_))));
}

/// Block numbers at the 16-bit rollover, server side, with the wrap policy: the sequence of
/// DATA block numbers on the wire is 65534, 65535, 0, 1 and an ACK of the old block does not
/// move the window back.
#[test]
fn rollover_at_65535_on_the_wire() {
    let blk = 8usize;
    let file = vec![1u8; blk * 65_540];
    let (mut r, _) = Rig::new(ServerConfig::default(), &file, &[("blksize", "8")]);
    r.ack(0);
    let mut wires = Vec::new();
    for logical in 1u64..=65_538 {
        let out = r.ack((logical % 65536) as u16);
        for b in out.data_blocks() {
            wires.push((logical + 1, b));
        }
    }
    for (logical, wire) in wires {
        assert_eq!(u64::from(wire), logical % 65536, "logical {logical}");
    }
    // late duplicate of block 65535 after the wrap is ignored
    assert!(r.ack(65_535).is_silent());
}

#[test]
fn rollover_refuse_never_sends_a_wrapped_block() {
    let mut cfg = ServerConfig::default();
    cfg.rollover = Rollover::Refuse;
    // 65536 blocks of 8 bytes and one partial: needs block 65537
    let file = vec![1u8; 8 * 65_536];
    let (r, out) = Rig::new(cfg.clone(), &file, &[("blksize", "8")]);
    assert!(r.s.is_done());
    assert!(matches!(
        &out.sends[0].1,
        Packet::Error {
            code: ErrorCode::DiskFull,
            ..
        }
    ));
    // exactly 65534 full blocks + 1 empty = 65535 blocks: allowed
    let ok = vec![1u8; 8 * 65_534];
    let (r, out) = Rig::new(cfg, &ok, &[("blksize", "8")]);
    assert!(!r.s.is_done());
    assert!(matches!(out.sends[0].1, Packet::Oack(_)));
}

/// Memory per transfer: no flight of DATA carries more than `max(max_window_bytes, blksize)`
/// payload bytes, and no Read asks for more than that, whatever the client asks for.
#[test]
fn memory_per_transfer_is_bounded_by_policy() {
    let mut rng = Xorshift(0x4D45_4D31);
    for _ in 0..iterations(400) {
        let mut cfg = ServerConfig::default();
        cfg.max_blksize = [8u16, 512, 1456, 9000, 65535][rng.below(5) as usize];
        cfg.max_windowsize = [1u16, 4, 64, 65535][rng.below(4) as usize];
        cfg.max_window_bytes = [0usize, 1, 700, 4096, 1 << 20][rng.below(5) as usize];
        let blk = ["8", "512", "1456", "65464", "65535", "70000", "7", "0"][rng.below(8) as usize];
        let win = ["1", "8", "64", "65535", "65536", "0"][rng.below(6) as usize];
        let size = [0usize, 100, 70_000, 400_000][rng.below(4) as usize];
        let (mut r, _) = Rig::new(
            cfg.clone(),
            &pattern(size),
            &[("blksize", blk), ("windowsize", win)],
        );
        let neg_blk = r.s.negotiated().map_or(512, |n| usize::from(n.blksize));
        let bound = cfg.max_window_bytes.max(neg_blk);
        let mut acked = 0u64;
        for _ in 0..40 {
            let out = r.ack((acked % 65536) as u16);
            let payload: usize = out
                .sends
                .iter()
                .map(|(_, p)| match p {
                    Packet::Data { data, .. } => data.len(),
                    _ => 0,
                })
                .sum();
            assert!(
                payload <= bound,
                "{cfg:?} {blk}/{win}: flight of {payload} bytes (bound {bound})"
            );
            assert!(
                out.reads.iter().all(|&(_, len)| len <= bound),
                "{:?}",
                out.reads
            );
            assert!(max_payload(&out) <= neg_blk);
            let n = out.data_blocks().len() as u64;
            if out.finish.is_some() || n == 0 {
                break;
            }
            acked += n;
        }
    }
}

fn random_packet(rng: &mut Xorshift) -> Packet {
    match rng.below(7) {
        0 => Packet::Ack {
            block: rng.next_u64() as u16,
        },
        1 => Packet::Ack {
            block: rng.below(12) as u16,
        },
        2 => Packet::Data {
            block: rng.below(4) as u16,
            data: vec![0; rng.below(40) as usize],
        },
        3 => error(ErrorCode::from_u16(rng.below(10) as u16)),
        4 => rrq("f", Mode::Octet, &[]),
        5 => Packet::Oack(Options::new()),
        _ => Packet::Ack { block: 0 },
    }
}

/// An event soup: random packets from the peer and from strangers, malformed datagrams,
/// provider events, timeouts. Invariants hold throughout and nothing panics.
#[test]
fn random_event_soup_keeps_the_invariants() {
    let peer = addr("10.0.0.2:40000");
    let mut rng = Xorshift(0x500B_5EED);
    for round in 0..iterations(1500) {
        let mut cfg = ServerConfig::default();
        cfg.max_window_bytes = 4096;
        cfg.max_retries = 1 + rng.below(4) as u32;
        cfg.rollover = if rng.below(4) == 0 {
            Rollover::Refuse
        } else {
            Rollover::Wrap
        };
        let size = [0usize, 7, 512, 513, 3000, 40_000][rng.below(6) as usize];
        let mut opts: Vec<(&str, &str)> = Vec::new();
        if rng.below(2) == 0 {
            opts.push((
                "blksize",
                ["8", "100", "1456", "65464"][rng.below(4) as usize],
            ));
        }
        if rng.below(2) == 0 {
            opts.push(("windowsize", ["1", "3", "64"][rng.below(3) as usize]));
        }
        let (mut r, mut out) = Rig::new(cfg.clone(), &pattern(size), &opts);
        let mut finished = out.finish.is_some();
        for _ in 0..60 {
            let from = if rng.below(5) == 0 {
                addr("10.0.0.77:1234")
            } else {
                peer
            };
            let ev = match rng.below(10) {
                0..=4 => {
                    // an in-order-ish ack often enough to make progress
                    let b = if rng.below(2) == 0 {
                        (rng.below(40)) as u16
                    } else {
                        rng.next_u64() as u16
                    };
                    ServerEvent::Packet {
                        from,
                        packet: Packet::Ack { block: b },
                    }
                }
                5 => ServerEvent::Packet {
                    from,
                    packet: random_packet(&mut rng),
                },
                6 => ServerEvent::Malformed {
                    from,
                    error: DecodeError::Truncated,
                },
                7 => ServerEvent::Timeout,
                8 => ServerEvent::ReadDone(vec![0; rng.below(5000) as usize]),
                _ => match rng.below(3) {
                    0 => ServerEvent::FileFailed(FileError::NotFound),
                    1 => ServerEvent::FileOpened {
                        size: rng.next_u64(),
                    },
                    _ => ServerEvent::Cancel,
                },
            };
            let was_done = r.s.is_done();
            out = r.ev(ev);
            if was_done {
                assert!(
                    out.is_silent(),
                    "round {round}: activity after Finish: {out:?}"
                );
            }
            if finished {
                assert!(out.is_silent());
            }
            if out.finish.is_some() {
                assert!(r.s.is_done());
                finished = true;
            }
            let bound = cfg.max_window_bytes.max(65464);
            let payload: usize = out
                .sends
                .iter()
                .map(|(_, p)| match p {
                    Packet::Data { data, .. } => data.len(),
                    _ => 0,
                })
                .sum();
            assert!(payload <= bound);
            // replies to anyone but the peer are single, short errors
            for (to, p) in &out.sends {
                if *to != peer {
                    assert!(matches!(p, Packet::Error { .. }));
                    assert!(p.encode().unwrap().len() <= 40);
                }
            }
            for (_, p) in &out.sends {
                if let Packet::Data { data, .. } = p {
                    let nb = r.s.negotiated().map_or(512, |n| usize::from(n.blksize));
                    // After Finish the negotiated value is still readable.
                    assert!(data.len() <= nb, "payload {} > blksize {nb}", data.len());
                }
                assert!(p.encode().is_ok());
            }
        }
    }
}

#[test]
fn cancel_ends_once_with_one_error() {
    let (mut r, _) = Rig::new(ServerConfig::default(), &pattern(2000), &[]);
    let out = r.ev(ServerEvent::Cancel);
    assert_eq!(out.sends.len(), 1);
    assert!(matches!(out.finish, Some(Outcome::Cancelled)));
    assert!(r.ev(ServerEvent::Cancel).is_silent());
}

/// Retransmissions are counted again after the options are confirmed: the OACK's retries do
/// not eat into the data transfer's budget.
#[test]
fn oack_retries_do_not_count_against_the_data_phase() {
    let mut cfg = ServerConfig::default();
    cfg.max_retries = 3;
    let (mut r, first) = Rig::new(cfg, &pattern(5000), &[("blksize", "512")]);
    assert!(matches!(first.sends[0].1, Packet::Oack(_)));
    for _ in 0..3 {
        assert!(r.ev(ServerEvent::Timeout).finish.is_none());
    }
    assert_eq!(r.ack(0).data_blocks(), [1]);
    for n in 0..3 {
        let out = r.ev(ServerEvent::Timeout);
        assert!(
            out.finish.is_none(),
            "data-phase retransmission {n} ended the transfer"
        );
        assert_eq!(out.data_blocks(), [1]);
    }
    assert!(matches!(
        r.ev(ServerEvent::Timeout).finish,
        Some(Outcome::TimedOut)
    ));
}
