//! Seeded fuzzing: the codec and both state machines must never panic, and decode/encode
//! must be consistent. `PXEKIT_FUZZ_ITERATIONS` scales the run.
#![allow(
    clippy::cast_possible_truncation,
    clippy::assert_is_empty,
    clippy::field_reassign_with_default,
    clippy::too_many_lines,
    clippy::unnecessary_wraps
)] // test code: seeded generators and fixtures cast and assign freely

mod common;

use common::{SplitMix64, addr, fuzz_iterations};
use pxekit_tftp::{
    ClientConfig, ClientEvent, ClientSession, ErrorCode, FileError, Mode, Options, Packet, Request,
    ServerAction, ServerConfig, ServerEvent, ServerSession,
};

fn random_packet(rng: &mut SplitMix64) -> Packet {
    let word = |rng: &mut SplitMix64| -> String {
        let n = rng.below(12) as usize;
        (0..n)
            .map(|_| (b'a' + rng.below(26) as u8) as char)
            .collect()
    };
    let mut opts = Options::new();
    for i in 0..rng.below(4) {
        opts.push(&format!("o{i}{}", word(rng)), word(rng));
    }
    match rng.below(6) {
        0 | 1 => {
            let r = Request {
                filename: word(rng),
                mode: [Mode::Netascii, Mode::Octet, Mode::Mail][rng.below(3) as usize],
                options: opts,
            };
            if rng.below(2) == 0 {
                Packet::Rrq(r)
            } else {
                Packet::Wrq(r)
            }
        }
        2 => {
            let n = rng.below(600) as usize;
            Packet::Data {
                block: rng.next_u64() as u16,
                data: rng.bytes(n),
            }
        }
        3 => Packet::Ack {
            block: rng.next_u64() as u16,
        },
        4 => Packet::error(ErrorCode::from_u16(rng.below(12) as u16), word(rng)),
        _ => Packet::Oack(opts),
    }
}

#[test]
fn random_bytes_never_panic_and_are_consistent() {
    let mut rng = SplitMix64(0xC0DEC);
    for _ in 0..fuzz_iterations(20_000) {
        let n = rng.below(80) as usize;
        let mut b = rng.bytes(n);
        // bias towards valid-looking headers
        if b.len() >= 2 && rng.below(4) != 0 {
            b[0] = 0;
            b[1] = 1 + rng.below(6) as u8;
        }
        if let Ok(p) = Packet::decode(&b) {
            let enc = p.encode().expect("a decoded packet re-encodes");
            let again = Packet::decode(&enc).expect("re-encoded packet decodes");
            // ERROR messages are lossy-decoded, everything else must be identical.
            if !matches!(p, Packet::Error { .. }) {
                assert_eq!(again, p, "input {b:?}");
            }
        }
    }
}

#[test]
fn generated_packets_round_trip() {
    let mut rng = SplitMix64(0xFEED);
    for _ in 0..fuzz_iterations(20_000) {
        let p = random_packet(&mut rng);
        let enc = p.encode().expect("encodable");
        assert_eq!(Packet::decode(&enc).expect("decodable"), p);
    }
}

#[test]
fn mutated_valid_packets_never_panic() {
    let mut rng = SplitMix64(0x0BAD_5EED);
    for _ in 0..fuzz_iterations(20_000) {
        let mut enc = random_packet(&mut rng).encode().unwrap();
        for _ in 0..=rng.below(4) {
            match rng.below(3) {
                0 if !enc.is_empty() => {
                    let i = rng.below(enc.len() as u64) as usize;
                    enc[i] = rng.next_u64() as u8;
                }
                1 if !enc.is_empty() => {
                    let n = rng.below(enc.len() as u64) as usize;
                    enc.truncate(n);
                }
                _ => enc.push(rng.next_u64() as u8),
            }
        }
        let _ = Packet::decode(&enc);
    }
}

#[test]
fn state_machines_survive_random_events() {
    let peer = addr("10.0.0.2:40000");
    let other = addr("10.0.0.3:41000");
    let mut rng = SplitMix64(0x5E55);
    for round in 0..fuzz_iterations(2_000) {
        // Server: start from a random (often valid) request.
        let req = Packet::Rrq(Request {
            filename: "boot/x".into(),
            mode: Mode::Octet,
            options: {
                let mut o = Options::new();
                if rng.below(2) == 0 {
                    o.push("blksize", rng.below(70_000).to_string());
                }
                if rng.below(2) == 0 {
                    o.push("windowsize", rng.below(70).to_string());
                }
                o
            },
        });
        let first = if rng.below(5) == 0 {
            random_packet(&mut rng)
        } else {
            req
        };
        let (mut s, mut acts) = ServerSession::start(ServerConfig::default(), peer, first);
        let size = rng.below(3000);
        let mut finished = false;
        for _ in 0..60 {
            if finished {
                assert!(s.handle(ServerEvent::Timeout).is_empty(), "round {round}");
            }
            let ev = match rng.below(8) {
                0 => ServerEvent::FileOpened { size },
                1 => {
                    let n = rng.below(2000) as usize;
                    ServerEvent::ReadDone(rng.bytes(n))
                }
                2 => ServerEvent::FileFailed(FileError::NotFound),
                3 => ServerEvent::Timeout,
                4 => ServerEvent::Packet {
                    from: other,
                    packet: random_packet(&mut rng),
                },
                _ => ServerEvent::Packet {
                    from: peer,
                    packet: random_packet(&mut rng),
                },
            };
            acts = s.handle(ev);
            finished |= acts.iter().any(|a| matches!(a, ServerAction::Finish(_)));
        }
        let _ = acts;

        // Client.
        let mut cfg = ClientConfig::new("x");
        cfg.blksize = Some(rng.below(2000) as u16);
        cfg.windowsize = Some(rng.below(10) as u16 + 1);
        cfg.request_tsize = rng.below(2) == 0;
        let server = addr("10.0.0.1:69");
        let (mut c, _) = ClientSession::start(cfg, server);
        for _ in 0..60 {
            let from = [server, addr("10.0.0.1:50000"), other][rng.below(3) as usize];
            let ev = if rng.below(6) == 0 {
                ClientEvent::Timeout
            } else {
                ClientEvent::Packet {
                    from,
                    packet: random_packet(&mut rng),
                }
            };
            let was_done = c.is_done();
            let acts = c.handle(ev);
            if was_done {
                assert!(acts.is_empty());
            }
        }
    }
}
