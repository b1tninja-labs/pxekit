//! Server and client driven together over a seeded in-memory network.
#![allow(
    clippy::cast_possible_truncation,
    clippy::assert_is_empty,
    clippy::field_reassign_with_default,
    clippy::too_many_lines,
    clippy::unnecessary_wraps
)] // test code: seeded generators and fixtures cast and assign freely

mod common;

use common::{Scenario, SimResult, run};
use pxekit_tftp::{ErrorCode, Outcome, Packet, Rollover};

fn check_ok(sc: &Scenario, r: &SimResult) {
    assert_eq!(
        r.client_outcome,
        Some(Outcome::Completed),
        "seed {}",
        sc.seed
    );
    assert!(r.received == sc.file, "payload differs, seed {}", sc.seed);
}

#[test]
fn plain_rfc1350_transfer_no_options() {
    for len in [0usize, 1, 511, 512, 513, 1024, 5000] {
        let sc = Scenario::new(1 + len as u64, len);
        let r = run(&sc);
        check_ok(&sc, &r);
        assert_eq!(r.negotiated, Some((512, 1)));
        assert_eq!(r.server_outcome, Some(Outcome::Completed));
        // RFC 2348: an exact multiple of the block size needs a final empty block.
        assert_eq!(r.data_sent, (len / 512 + 1) as u64, "len {len}");
    }
}

#[test]
fn options_blksize_windowsize_tsize() {
    let mut sc = Scenario::new(7, 100_000);
    sc.client.blksize = Some(1428);
    sc.client.windowsize = Some(16);
    sc.client.request_tsize = true;
    sc.client.timeout_secs = Some(2);
    let r = run(&sc);
    check_ok(&sc, &r);
    assert_eq!(r.announced_size, Some(100_000));
    // server caps: blksize 1456 (ok), windowsize 8
    assert_eq!(r.negotiated, Some((1428, 8)));
}

#[test]
fn unsupported_and_invalid_options_are_omitted() {
    let mut sc = Scenario::new(8, 3000);
    sc.client.blksize = Some(4); // below 8: omitted
    sc.client.windowsize = None;
    let r = run(&sc);
    check_ok(&sc, &r);
    assert_eq!(r.negotiated, Some((512, 1)));
}

#[test]
fn sweep_loss_dup_reorder() {
    let mut cases = 0;
    for (blk, win) in [
        (None, None),
        (Some(64u16), Some(1u16)),
        (Some(100), Some(4)),
        (Some(512), Some(8)),
    ] {
        for (loss, dup, jitter) in [
            (0, 0, 0),
            (10, 0, 0),
            (0, 30, 0),
            (0, 0, 20),
            (15, 20, 15),
            (25, 25, 30),
        ] {
            for seed in 0..6u64 {
                let mut sc = Scenario::new(
                    seed * 7919 + u64::from(loss) * 31 + 5,
                    20_000 + (seed as usize) * 333,
                );
                sc.client.blksize = blk;
                sc.client.windowsize = win;
                sc.loss = loss;
                sc.dup = dup;
                sc.jitter_ms = jitter;
                // retransmission timeout well above the jitter so reordering is not mistaken for loss
                sc.client.timeout = std::time::Duration::from_millis(200);
                sc.server.default_timeout = std::time::Duration::from_millis(200);
                let r = run(&sc);
                check_ok(&sc, &r);
                cases += 1;
            }
        }
    }
    assert_eq!(cases, 4 * 6 * 6);
}

/// Sorcerer's Apprentice: with every datagram duplicated and no loss the server must never
/// retransmit, so it sends each block exactly once.
#[test]
fn duplicated_acks_never_cause_retransmission() {
    for win in [1u16, 4] {
        let mut sc = Scenario::new(99, 64 * 200 + 17);
        sc.client.blksize = Some(64);
        sc.client.windowsize = Some(win);
        sc.dup = 100;
        // Reordering with windowsize > 1 legitimately restarts windows (RFC 7440 section 4).
        sc.jitter_ms = if win == 1 { 3 } else { 0 };
        let r = run(&sc);
        check_ok(&sc, &r);
        let blocks = (sc.file.len() / 64 + 1) as u64;
        assert_eq!(
            r.data_sent, blocks,
            "windowsize {win}: retransmission happened"
        );
    }
}

#[test]
fn block_numbers_wrap_after_65535() {
    // 8-byte blocks: 8 * 70000 bytes needs block numbers past 65535.
    let mut sc = Scenario::new(5, 8 * 70_000 + 3);
    sc.client.blksize = Some(8);
    sc.client.windowsize = Some(8);
    sc.server.max_blksize = 1456;
    let r = run(&sc);
    check_ok(&sc, &r);
    let wrapped = r
        .server_sent
        .iter()
        .any(|(_, _, p)| matches!(p, Packet::Data { block: 0, .. }));
    assert!(wrapped, "no DATA 0 seen");
}

#[test]
fn block_numbers_wrap_with_loss() {
    let mut sc = Scenario::new(6, 8 * 66_000 + 5);
    sc.client.blksize = Some(8);
    sc.client.windowsize = Some(4);
    sc.loss = 5;
    sc.dup = 5;
    sc.jitter_ms = 4;
    sc.client.timeout = std::time::Duration::from_millis(100);
    sc.server.default_timeout = std::time::Duration::from_millis(100);
    let r = run(&sc);
    check_ok(&sc, &r);
}

#[test]
fn rollover_refuse_server_side() {
    let mut sc = Scenario::new(5, 8 * 70_000);
    sc.client.blksize = Some(8);
    sc.server.rollover = Rollover::Refuse;
    let r = run(&sc);
    assert!(matches!(
        r.client_outcome,
        Some(Outcome::PeerError {
            code: ErrorCode::DiskFull,
            ..
        })
    ));
    assert!(matches!(r.server_outcome, Some(Outcome::Refused(_))));
    // a bigger block size makes it fit
    let mut sc = Scenario::new(5, 8 * 70_000);
    sc.client.blksize = Some(1024);
    sc.server.rollover = Rollover::Refuse;
    check_ok(&sc, &run(&sc));
}

#[test]
fn rollover_refuse_client_side() {
    let mut sc = Scenario::new(5, 8 * 70_000);
    sc.client.blksize = Some(8);
    sc.client.rollover = Rollover::Refuse;
    let r = run(&sc);
    assert!(matches!(r.client_outcome, Some(Outcome::Failed(_))));
    assert!(matches!(
        r.server_outcome,
        Some(Outcome::PeerError {
            code: ErrorCode::DiskFull,
            ..
        })
    ));
}

#[test]
fn file_not_found_and_bad_names() {
    for (name, code) in [
        ("nope.bin", ErrorCode::FileNotFound),
        ("../etc/passwd", ErrorCode::AccessViolation),
        ("/abs", ErrorCode::AccessViolation),
        ("a\\b", ErrorCode::AccessViolation),
        ("CON", ErrorCode::AccessViolation),
    ] {
        let mut sc = Scenario::new(3, 10);
        sc.client.filename = name.into();
        let r = run(&sc);
        assert!(
            matches!(&r.client_outcome, Some(Outcome::PeerError { code: c, .. }) if *c == code),
            "{name}: {:?}",
            r.client_outcome
        );
    }
}

#[test]
fn server_size_cap_refuses() {
    let mut sc = Scenario::new(3, 10_000);
    sc.server.max_file_size = 9_999;
    let r = run(&sc);
    assert!(matches!(
        r.client_outcome,
        Some(Outcome::PeerError {
            code: ErrorCode::DiskFull,
            ..
        })
    ));
}

#[test]
fn client_size_cap_aborts_on_tsize_and_on_data() {
    let mut sc = Scenario::new(3, 10_000);
    sc.client.request_tsize = true;
    sc.client.max_file_size = 5_000;
    let r = run(&sc);
    assert!(matches!(r.client_outcome, Some(Outcome::Failed(_))));
    assert!(matches!(
        r.server_outcome,
        Some(Outcome::PeerError {
            code: ErrorCode::DiskFull,
            ..
        })
    ));
    // no tsize: the cap trips on data instead
    let mut sc = Scenario::new(3, 10_000);
    sc.client.max_file_size = 5_000;
    let r = run(&sc);
    assert!(matches!(r.client_outcome, Some(Outcome::Failed(_))));
}

#[test]
fn server_gives_up_after_retries_when_client_vanishes() {
    let mut sc = Scenario::new(3, 5_000);
    sc.loss = 100;
    sc.server.max_retries = 3;
    sc.client.max_retries = 3;
    let r = run(&sc);
    assert_eq!(r.client_outcome, Some(Outcome::TimedOut));
    assert_eq!(r.server_outcome, None); // the RRQ never arrived
}

#[test]
fn server_times_out_when_acks_are_lost() {
    // Requests get through, but nothing the client sends later does: emulate by a server with
    // few retries and a client that stops answering (loss of everything after the RRQ is
    // approximated by 100% loss plus an injected RRQ).
    let mut sc = Scenario::new(3, 5_000);
    sc.loss = 100;
    sc.server.max_retries = 3;
    sc.client.max_retries = 0;
    let rrq = Packet::Rrq(pxekit_tftp::Request {
        filename: "boot/file.bin".into(),
        mode: pxekit_tftp::Mode::Octet,
        options: pxekit_tftp::Options::new(),
    })
    .encode()
    .unwrap();
    sc.inject.push((
        1,
        common::addr("10.0.0.2:40000"),
        common::addr("10.0.0.1:69"),
        rrq,
    ));
    let r = run(&sc);
    assert_eq!(r.server_outcome, Some(Outcome::TimedOut));
    // 1 initial + 3 retransmissions of DATA 1
    assert_eq!(r.data_sent, 4);
}

#[test]
fn stray_tid_gets_error_5_and_transfer_survives() {
    let mut sc = Scenario::new(11, 4000);
    let stray = common::addr("10.0.0.9:1234");
    let ack = Packet::Ack { block: 1 }.encode().unwrap();
    let data = Packet::Data {
        block: 1,
        data: vec![1; 10],
    }
    .encode()
    .unwrap();
    for t in [3u64, 4, 5, 6] {
        sc.inject
            .push((t, stray, common::addr("10.0.0.1:50000"), ack.clone()));
        sc.inject
            .push((t, stray, common::addr("10.0.0.2:40000"), data.clone()));
    }
    let r = run(&sc);
    check_ok(&sc, &r);
    let errs = r
        .server_sent
        .iter()
        .filter(|(_, to, p)| {
            *to == stray
                && matches!(
                    p,
                    Packet::Error {
                        code: ErrorCode::UnknownTid,
                        ..
                    }
                )
        })
        .count();
    assert!(errs >= 1, "stray ACK was not answered with ERROR 5");
    assert!(r.client_sent.iter().any(|(_, p)| matches!(
        p,
        Packet::Error {
            code: ErrorCode::UnknownTid,
            ..
        }
    )));
}

#[test]
fn write_request_and_netascii_are_refused() {
    use pxekit_tftp::{Mode, Options, Request, ServerConfig, ServerSession};
    let peer = common::addr("10.0.0.2:40000");
    let req = |mode| Request {
        filename: "x".into(),
        mode,
        options: Options::new(),
    };
    let (s, acts) =
        ServerSession::start(ServerConfig::default(), peer, Packet::Wrq(req(Mode::Octet)));
    assert!(s.is_done());
    assert!(matches!(
        &acts[0],
        pxekit_tftp::ServerAction::Send {
            packet: Packet::Error {
                code: ErrorCode::AccessViolation,
                ..
            },
            ..
        }
    ));
    for m in [Mode::Netascii, Mode::Mail] {
        let (s, acts) = ServerSession::start(ServerConfig::default(), peer, Packet::Rrq(req(m)));
        assert!(s.is_done());
        assert!(matches!(
            &acts[0],
            pxekit_tftp::ServerAction::Send {
                packet: Packet::Error {
                    code: ErrorCode::IllegalOperation,
                    ..
                },
                ..
            }
        ));
    }
}
