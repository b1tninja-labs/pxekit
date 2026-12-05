//! Step-by-step server session behaviour, driven by hand.
#![allow(
    clippy::cast_possible_truncation,
    clippy::assert_is_empty,
    clippy::field_reassign_with_default,
    clippy::too_many_lines,
    clippy::unnecessary_wraps
)] // test code: seeded generators and fixtures cast and assign freely

mod common;

use common::addr;
use pxekit_tftp::{
    ErrorCode, FileError, FileProvider, FileReader, MemoryFiles, Mode, Options, Outcome, Packet,
    Request, ServerAction, ServerConfig, ServerEvent, ServerSession,
};
use std::net::SocketAddr;
use std::time::Duration;

struct Rig {
    s: ServerSession,
    files: MemoryFiles,
    reader: Option<Box<dyn FileReader>>,
    peer: SocketAddr,
}

/// Outward actions only: file requests are answered from `files` on the spot.
#[derive(Debug, PartialEq, Eq)]
enum Out {
    Send(Packet),
    Timer(Duration),
    Finish(Outcome),
}

impl Rig {
    fn new(cfg: ServerConfig, file: &[u8], opts: &[(&str, &str)]) -> (Self, Vec<Out>) {
        let mut files = MemoryFiles::new();
        files.insert("f", file.to_vec());
        let peer = addr("10.0.0.2:40000");
        let mut options = Options::new();
        for (n, v) in opts {
            options.push(n, *v);
        }
        let first = Packet::Rrq(Request {
            filename: "f".into(),
            mode: Mode::Octet,
            options,
        });
        let (s, acts) = ServerSession::start(cfg, peer, first);
        let mut rig = Self {
            s,
            files,
            reader: None,
            peer,
        };
        let out = rig.apply(acts);
        (rig, out)
    }

    fn apply(&mut self, acts: Vec<ServerAction>) -> Vec<Out> {
        let mut out = Vec::new();
        let mut work = acts;
        while !work.is_empty() {
            let mut next = Vec::new();
            for a in work {
                match a {
                    ServerAction::Send { to, packet } => {
                        if to == self.peer {
                            out.push(Out::Send(packet));
                        } else {
                            out.push(Out::Send(packet)); // stranger replies are checked via `to` elsewhere
                        }
                    }
                    ServerAction::SetTimer(d) => out.push(Out::Timer(d)),
                    ServerAction::Finish(o) => out.push(Out::Finish(o)),
                    ServerAction::Open { name } => {
                        let ev = match self.files.open(&name) {
                            Ok(r) => {
                                let size = r.size();
                                self.reader = Some(r);
                                ServerEvent::FileOpened { size }
                            }
                            Err(e) => ServerEvent::FileFailed(e),
                        };
                        next.extend(self.s.handle(ev));
                    }
                    ServerAction::Read { offset, len } => {
                        let ev = match self.reader.as_mut().unwrap().read_at(offset, len) {
                            Ok(d) => ServerEvent::ReadDone(d),
                            Err(e) => ServerEvent::FileFailed(e),
                        };
                        next.extend(self.s.handle(ev));
                    }
                }
            }
            work = next;
        }
        out
    }

    fn ev(&mut self, ev: ServerEvent) -> Vec<Out> {
        let acts = self.s.handle(ev);
        self.apply(acts)
    }

    fn ack(&mut self, block: u16) -> Vec<Out> {
        self.ev(ServerEvent::Packet {
            from: self.peer,
            packet: Packet::Ack { block },
        })
    }
}

fn data_blocks(out: &[Out]) -> Vec<u16> {
    out.iter()
        .filter_map(|o| match o {
            Out::Send(Packet::Data { block, .. }) => Some(*block),
            _ => None,
        })
        .collect()
}

fn pattern(n: usize) -> Vec<u8> {
    (0..n).map(|i| (i % 251) as u8).collect()
}

#[test]
fn plain_read_sends_data_1_with_timer() {
    let (_, out) = Rig::new(ServerConfig::default(), &pattern(1200), &[]);
    assert_eq!(data_blocks(&out), [1]);
    assert!(
        matches!(&out[0], Out::Send(Packet::Data { data, .. }) if data.len() == 512 && data[..] == pattern(512)[..])
    );
    assert_eq!(out[1], Out::Timer(Duration::from_secs(1)));
}

/// RFC 1350 section 6: the transfer ends with a block of 0..=511 bytes; an exact multiple of
/// the block size needs a final empty block.
#[test]
fn exact_multiple_ends_with_empty_block() {
    let (mut r, out) = Rig::new(ServerConfig::default(), &pattern(1024), &[]);
    assert_eq!(data_blocks(&out), [1]);
    assert_eq!(data_blocks(&r.ack(1)), [2]);
    let out = r.ack(2);
    assert!(matches!(&out[0], Out::Send(Packet::Data { block: 3, data }) if data.is_empty()));
    assert_eq!(r.ack(3).last(), Some(&Out::Finish(Outcome::Completed)));
    assert!(r.s.is_done());
    assert!(r.ack(3).is_empty());
}

/// Sorcerer's Apprentice: a duplicate ACK must not trigger a retransmission.
#[test]
fn duplicate_ack_is_ignored() {
    let (mut r, _) = Rig::new(ServerConfig::default(), &pattern(5000), &[]);
    assert_eq!(data_blocks(&r.ack(1)), [2]);
    for _ in 0..5 {
        assert!(r.ack(1).is_empty(), "duplicate ACK 1 caused output");
    }
    assert!(r.ack(0).is_empty());
    assert!(
        r.ack(7).is_empty(),
        "ACK for an unsent block must be ignored"
    );
    assert!(r.ack(65535).is_empty());
    assert_eq!(data_blocks(&r.ack(2)), [3]);
}

#[test]
fn timeout_retransmits_then_gives_up() {
    let mut cfg = ServerConfig::default();
    cfg.max_retries = 2;
    let (mut r, _) = Rig::new(cfg, &pattern(5000), &[]);
    for _ in 0..2 {
        let out = r.ev(ServerEvent::Timeout);
        assert_eq!(data_blocks(&out), [1]);
        assert_eq!(out[1], Out::Timer(Duration::from_secs(1)));
    }
    assert_eq!(r.ev(ServerEvent::Timeout), [Out::Finish(Outcome::TimedOut)]);
}

#[test]
fn retry_counter_resets_on_progress() {
    let mut cfg = ServerConfig::default();
    cfg.max_retries = 1;
    let (mut r, _) = Rig::new(cfg, &pattern(5000), &[]);
    for blk in 1..=8u16 {
        assert_eq!(data_blocks(&r.ev(ServerEvent::Timeout)), [blk]);
        assert_eq!(
            data_blocks(&r.ack(blk)),
            [blk + 1]
                .iter()
                .copied()
                .filter(|b| *b <= 10)
                .collect::<Vec<_>>()
        );
    }
}

/// RFC 1350 section 4: wrong source TID gets ERROR 5, transfer undisturbed.
#[test]
fn wrong_tid_gets_error_5_and_is_otherwise_ignored() {
    let (mut r, _) = Rig::new(ServerConfig::default(), &pattern(5000), &[]);
    let stranger = addr("10.0.0.9:1");
    let acts = r.s.handle(ServerEvent::Packet {
        from: stranger,
        packet: Packet::Ack { block: 1 },
    });
    assert_eq!(
        acts,
        [ServerAction::Send {
            to: stranger,
            packet: Packet::error(ErrorCode::UnknownTid, "unknown transfer ID")
        }]
    );
    assert!(!r.s.is_done());
    assert_eq!(data_blocks(&r.ack(1)), [2]);
    // same IP, different port is also a different TID
    let acts = r.s.handle(ServerEvent::Packet {
        from: addr("10.0.0.2:40001"),
        packet: Packet::Ack { block: 2 },
    });
    assert!(matches!(
        &acts[0],
        ServerAction::Send {
            packet: Packet::Error {
                code: ErrorCode::UnknownTid,
                ..
            },
            ..
        }
    ));
}

#[test]
fn peer_error_ends_session() {
    let (mut r, _) = Rig::new(ServerConfig::default(), &pattern(5000), &[]);
    let out = r.ev(ServerEvent::Packet {
        from: r.peer,
        packet: Packet::error(ErrorCode::OptionNegotiation, "no"),
    });
    assert_eq!(
        out,
        [Out::Finish(Outcome::PeerError {
            code: ErrorCode::OptionNegotiation,
            message: "no".into()
        })]
    );
}

/// RFC 2347: OACK acknowledges the options; the client confirms with ACK 0.
#[test]
fn oack_then_ack0_then_data() {
    let (mut r, out) = Rig::new(
        ServerConfig::default(),
        &pattern(3000),
        &[("blksize", "1000"), ("tsize", "0")],
    );
    let Out::Send(Packet::Oack(o)) = &out[0] else {
        panic!("{out:?}")
    };
    assert_eq!(o.get("blksize"), Some("1000"));
    assert_eq!(o.get("tsize"), Some("3000"));
    // wrong ACK number while waiting for ACK 0: ignored
    assert!(r.ack(1).is_empty());
    // OACK is retransmitted on timeout
    assert!(matches!(
        &r.ev(ServerEvent::Timeout)[0],
        Out::Send(Packet::Oack(_))
    ));
    let out = r.ack(0);
    assert!(matches!(&out[0], Out::Send(Packet::Data { block: 1, data }) if data.len() == 1000));
    // a late duplicate ACK 0 does nothing
    assert!(r.ack(0).is_empty());
}

#[test]
fn oack_retries_exhaust() {
    let mut cfg = ServerConfig::default();
    cfg.max_retries = 1;
    let (mut r, _) = Rig::new(cfg, &pattern(100), &[("blksize", "64")]);
    assert!(matches!(
        &r.ev(ServerEvent::Timeout)[0],
        Out::Send(Packet::Oack(_))
    ));
    assert_eq!(r.ev(ServerEvent::Timeout), [Out::Finish(Outcome::TimedOut)]);
}

/// RFC 7440 section 4 figure: windowsize 4, an error in the middle of a window, ACK of the last
/// correctly received block, new window starting right after it.
#[test]
fn rfc7440_figure_partial_ack_restarts_window() {
    let (mut r, out) = Rig::new(
        ServerConfig::default(),
        &pattern(8 * 40),
        &[("blksize", "8"), ("windowsize", "4")],
    );
    let Out::Send(Packet::Oack(o)) = &out[0] else {
        panic!()
    };
    assert_eq!(o.get("windowsize"), Some("4"));
    assert_eq!(data_blocks(&r.ack(0)), [1, 2, 3, 4]);
    assert_eq!(data_blocks(&r.ack(4)), [5, 6, 7, 8]);
    // client lost block 6: it ACKs 5, the server restarts at 6
    assert_eq!(data_blocks(&r.ack(5)), [6, 7, 8, 9]);
    // the duplicate ACK 5 of the figure's tail is ignored
    assert!(r.ack(5).is_empty());
    assert_eq!(data_blocks(&r.ack(9)), [10, 11, 12, 13]);
    // timeout resends the whole current window from the last ACK
    assert_eq!(data_blocks(&r.ev(ServerEvent::Timeout)), [10, 11, 12, 13]);
}

#[test]
fn window_never_reads_past_eof_and_final_window_is_short() {
    // 5 blocks of 8 plus a 3-byte tail = 6 blocks, window 4
    let (mut r, _) = Rig::new(
        ServerConfig::default(),
        &pattern(43),
        &[("blksize", "8"), ("windowsize", "4")],
    );
    assert_eq!(data_blocks(&r.ack(0)), [1, 2, 3, 4]);
    let out = r.ack(4);
    assert_eq!(data_blocks(&out), [5, 6]);
    assert!(matches!(&out[1], Out::Send(Packet::Data { block: 6, data }) if data.len() == 3));
    assert_eq!(r.ack(5).len(), 2); // restart: block 6 + timer
    assert_eq!(r.ack(6).last(), Some(&Out::Finish(Outcome::Completed)));
}

/// Block numbers: logical block 65536 is DATA 0 on the wire and ACK 0 acknowledges it.
#[test]
fn ack_arithmetic_across_wrap() {
    let blocks = 65_540usize;
    let (mut r, _) = Rig::new(
        ServerConfig::default(),
        &pattern(blocks * 8 + 1),
        &[("blksize", "8")],
    );
    r.ack(0);
    let mut seen_zero = false;
    let mut last = Vec::new();
    for logical in 1..=blocks as u64 + 1 {
        let wire = (logical % 65536) as u16;
        last = r.ack(wire);
        if logical == 65535 {
            assert_eq!(data_blocks(&last), [0]);
            seen_zero = true;
        }
    }
    assert!(seen_zero);
    assert_eq!(last.last(), Some(&Out::Finish(Outcome::Completed)));
}

#[test]
fn partial_ack_across_wrap_with_window() {
    let blocks = 65_540usize;
    let (mut r, _) = Rig::new(
        ServerConfig::default(),
        &pattern(blocks * 8 + 1),
        &[("blksize", "8"), ("windowsize", "4")],
    );
    r.ack(0);
    // acknowledge 4 at a time up to 65532, then window is 65533..=65536 (wire 65533,65534,65535,0)
    let mut logical = 0u64;
    while logical < 65532 {
        logical += 4;
        r.ack((logical % 65536) as u16);
    }
    assert!(r.ack(65532).is_empty()); // duplicate
    // window now 65533..65536; ACK 65534 (partial) restarts at 65535 -> wire 65535, 0, 1, 2
    assert_eq!(data_blocks(&r.ack(65534)), [65535, 0, 1, 2]);
    // ACK 0 (logical 65536) is inside the window; the next window starts at logical 65537 = wire 1
    assert_eq!(data_blocks(&r.ack(0)), [1, 2, 3, 4]);
}

#[test]
fn file_changing_underfoot_aborts() {
    let (mut r, _) = Rig::new(ServerConfig::default(), &pattern(2000), &[]);
    // simulate a truncated read for block 2
    let out = r.ack(1);
    assert_eq!(data_blocks(&out), [2]);
    let mut cfg = ServerConfig::default();
    cfg.max_retries = 1;
    let mut files = MemoryFiles::new();
    files.insert("f", pattern(2000));
    let peer = addr("10.0.0.2:40000");
    let (mut s, acts) = ServerSession::start(
        cfg,
        peer,
        Packet::Rrq(Request {
            filename: "f".into(),
            mode: Mode::Octet,
            options: Options::new(),
        }),
    );
    assert!(matches!(acts[0], ServerAction::Open { .. }));
    let acts = s.handle(ServerEvent::FileOpened { size: 2000 });
    assert!(matches!(
        acts[0],
        ServerAction::Read {
            offset: 0,
            len: 512
        }
    ));
    let acts = s.handle(ServerEvent::ReadDone(vec![0; 100]));
    assert!(matches!(
        &acts[0],
        ServerAction::Send {
            packet: Packet::Error {
                code: ErrorCode::NotDefined,
                ..
            },
            ..
        }
    ));
    assert!(s.is_done());
}

#[test]
fn file_errors_map_to_error_codes() {
    for (e, code) in [
        (FileError::NotFound, ErrorCode::FileNotFound),
        (FileError::AccessDenied, ErrorCode::AccessViolation),
        (FileError::Other("boom".into()), ErrorCode::NotDefined),
    ] {
        let peer = addr("10.0.0.2:40000");
        let (mut s, _) = ServerSession::start(
            ServerConfig::default(),
            peer,
            Packet::Rrq(Request {
                filename: "f".into(),
                mode: Mode::Octet,
                options: Options::new(),
            }),
        );
        let acts = s.handle(ServerEvent::FileFailed(e));
        assert!(
            matches!(&acts[0], ServerAction::Send { packet: Packet::Error { code: c, .. }, .. } if *c == code)
        );
        assert!(s.is_done());
    }
}

#[test]
fn cancel_and_malformed() {
    let (mut r, _) = Rig::new(ServerConfig::default(), &pattern(2000), &[]);
    let out = r.ev(ServerEvent::Malformed {
        from: r.peer,
        error: pxekit_tftp::DecodeError::Truncated,
    });
    assert!(matches!(
        &out[0],
        Out::Send(Packet::Error {
            code: ErrorCode::IllegalOperation,
            ..
        })
    ));
    assert!(matches!(out[1], Out::Finish(Outcome::Failed(_))));
    let (mut r, _) = Rig::new(ServerConfig::default(), &pattern(2000), &[]);
    let out = r.ev(ServerEvent::Cancel);
    assert_eq!(out.last(), Some(&Out::Finish(Outcome::Cancelled)));
}

#[test]
fn unexpected_data_packet_is_illegal() {
    let (mut r, _) = Rig::new(ServerConfig::default(), &pattern(2000), &[]);
    let out = r.ev(ServerEvent::Packet {
        from: r.peer,
        packet: Packet::Data {
            block: 1,
            data: vec![],
        },
    });
    assert!(matches!(
        &out[0],
        Out::Send(Packet::Error {
            code: ErrorCode::IllegalOperation,
            ..
        })
    ));
    assert!(r.s.is_done());
}

#[test]
fn duplicate_request_reaching_session_is_ignored() {
    let (mut r, _) = Rig::new(ServerConfig::default(), &pattern(2000), &[]);
    let rrq = Packet::Rrq(Request {
        filename: "f".into(),
        mode: Mode::Octet,
        options: Options::new(),
    });
    assert!(
        r.ev(ServerEvent::Packet {
            from: r.peer,
            packet: rrq
        })
        .is_empty()
    );
    assert!(!r.s.is_done());
}

// ---- option negotiation policy ----

fn negotiated(
    opts: &[(&str, &str)],
    cfg: ServerConfig,
) -> (u16, u16, Option<Vec<(String, String)>>) {
    let (r, out) = Rig::new(cfg, &pattern(100_000), opts);
    let n = r.s.negotiated().unwrap().clone();
    let oack = match &out[0] {
        Out::Send(Packet::Oack(o)) => Some(
            o.iter()
                .map(|(a, b)| (a.to_string(), b.to_string()))
                .collect(),
        ),
        _ => None,
    };
    (n.blksize, n.windowsize, oack)
}

fn kv(v: &[(&str, &str)]) -> Option<Vec<(String, String)>> {
    Some(
        v.iter()
            .map(|(a, b)| ((*a).to_string(), (*b).to_string()))
            .collect(),
    )
}

#[test]
fn negotiation_policy() {
    let cfg = ServerConfig::default; // max_blksize 1456, max_windowsize 8
    // clamp down to server max (RFC 2348: value must be <= client's)
    assert_eq!(
        negotiated(&[("blksize", "65464")], cfg()),
        (1456, 1, kv(&[("blksize", "1456")]))
    );
    assert_eq!(
        negotiated(&[("blksize", "100000")], cfg()),
        (1456, 1, kv(&[("blksize", "1456")]))
    );
    assert_eq!(
        negotiated(&[("blksize", "1000")], cfg()),
        (1000, 1, kv(&[("blksize", "1000")]))
    );
    assert_eq!(
        negotiated(&[("blksize", "8")], cfg()),
        (8, 1, kv(&[("blksize", "8")]))
    );
    // invalid: omitted -> no OACK at all
    assert_eq!(negotiated(&[("blksize", "7")], cfg()), (512, 1, None));
    assert_eq!(negotiated(&[("blksize", "0")], cfg()), (512, 1, None));
    assert_eq!(negotiated(&[("blksize", "abc")], cfg()), (512, 1, None));
    assert_eq!(negotiated(&[("blksize", "-5")], cfg()), (512, 1, None));
    assert_eq!(negotiated(&[("blksize", "+9")], cfg()), (512, 1, None));
    assert_eq!(negotiated(&[("blksize", "")], cfg()), (512, 1, None));
    assert_eq!(
        negotiated(&[("blksize", "99999999999999999999999")], cfg()),
        (512, 1, None)
    );
    // windowsize
    assert_eq!(
        negotiated(&[("windowsize", "16")], cfg()),
        (512, 8, kv(&[("windowsize", "8")]))
    );
    assert_eq!(
        negotiated(&[("windowsize", "3")], cfg()),
        (512, 3, kv(&[("windowsize", "3")]))
    );
    assert_eq!(negotiated(&[("windowsize", "0")], cfg()), (512, 1, None));
    assert_eq!(
        negotiated(&[("windowsize", "65535")], cfg()),
        (512, 8, kv(&[("windowsize", "8")]))
    );
    // timeout must be echoed unchanged, or omitted
    assert_eq!(
        negotiated(&[("timeout", "5")], cfg()),
        (512, 1, kv(&[("timeout", "5")]))
    );
    assert_eq!(negotiated(&[("timeout", "0")], cfg()), (512, 1, None));
    assert_eq!(negotiated(&[("timeout", "256")], cfg()), (512, 1, None));
    assert_eq!(negotiated(&[("timeout", "61")], cfg()), (512, 1, None)); // beyond server policy
    // unknown options omitted; known ones kept, in request order
    assert_eq!(negotiated(&[("foo", "1")], cfg()), (512, 1, None));
    assert_eq!(
        negotiated(&[("foo", "1"), ("tsize", "0"), ("blksize", "512")], cfg()),
        (512, 1, kv(&[("tsize", "100000"), ("blksize", "512")]))
    );
    // tsize on a read: request value is irrelevant, the real size is returned
    assert_eq!(
        negotiated(&[("tsize", "12345")], cfg()).2,
        kv(&[("tsize", "100000")])
    );
    assert_eq!(negotiated(&[("tsize", "x")], cfg()).2, None);
}

#[test]
fn window_is_limited_by_max_window_bytes() {
    let mut cfg = ServerConfig::default();
    cfg.max_windowsize = 1000;
    cfg.max_window_bytes = 10_000;
    let (b, w, oack) = negotiated(&[("blksize", "1456"), ("windowsize", "500")], cfg);
    assert_eq!((b, w), (1456, 6)); // 10_000 / 1456 = 6
    assert_eq!(oack, kv(&[("blksize", "1456"), ("windowsize", "6")]));
    // a block bigger than the budget still gets a window of 1
    let mut cfg = ServerConfig::default();
    cfg.max_window_bytes = 100;
    assert_eq!(
        negotiated(&[("blksize", "1456"), ("windowsize", "4")], cfg).1,
        1
    );
}

#[test]
fn name_policy_is_applied_before_any_file_access() {
    for bad in [
        "../x", "/x", "a\\b", "C:x", "con", "a/../b", "", "a//b", "x\u{1}",
    ] {
        let (s, acts) = ServerSession::start(
            ServerConfig::default(),
            addr("10.0.0.2:40000"),
            Packet::Rrq(Request {
                filename: bad.into(),
                mode: Mode::Octet,
                options: Options::new(),
            }),
        );
        assert!(s.is_done(), "{bad:?}");
        assert!(
            !acts.iter().any(|a| matches!(a, ServerAction::Open { .. })),
            "{bad:?} reached the provider"
        );
    }
}
