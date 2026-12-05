//! Shared pieces of the hostile-input tests: a xorshift generator, a server rig that answers
//! file requests from memory, and helpers that measure what a session sends.
#![allow(dead_code, clippy::cast_possible_truncation)]

use std::net::SocketAddr;
use std::time::Duration;

use pxekit_tftp::{
    FileProvider, FileReader, MemoryFiles, Mode, Options, Outcome, Packet, Request, ServerAction,
    ServerConfig, ServerEvent, ServerSession,
};

/// xorshift64* (Vigna). Deterministic, no dependencies.
pub struct Xorshift(pub u64);

impl Xorshift {
    pub fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    pub fn below(&mut self, n: u64) -> u64 {
        if n == 0 { 0 } else { self.next_u64() % n }
    }

    pub fn byte(&mut self) -> u8 {
        self.next_u64().to_le_bytes()[3]
    }
}

pub fn addr(s: &str) -> SocketAddr {
    s.parse().unwrap()
}

pub fn iterations(default: u64) -> u64 {
    std::env::var("PXEKIT_FUZZ_ITERATIONS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

/// Everything one event made the session do.
#[derive(Debug, Default)]
pub struct Out {
    pub sends: Vec<(SocketAddr, Packet)>,
    pub timers: Vec<Duration>,
    pub reads: Vec<(u64, usize)>,
    pub finish: Option<Outcome>,
}

impl Out {
    pub fn is_silent(&self) -> bool {
        self.sends.is_empty()
            && self.timers.is_empty()
            && self.reads.is_empty()
            && self.finish.is_none()
    }

    pub fn wire_bytes(&self) -> usize {
        self.sends
            .iter()
            .map(|(_, p)| p.encode().unwrap().len())
            .sum()
    }

    pub fn data_blocks(&self) -> Vec<u16> {
        self.sends
            .iter()
            .filter_map(|(_, p)| match p {
                Packet::Data { block, .. } => Some(*block),
                _ => None,
            })
            .collect()
    }
}

pub fn rrq(name: &str, mode: Mode, opts: &[(&str, &str)]) -> Packet {
    let mut options = Options::new();
    for (n, v) in opts {
        options.push(n, *v);
    }
    Packet::Rrq(Request {
        filename: name.into(),
        mode,
        options,
    })
}

/// A server session plus the memory file system its Open and Read actions are served from.
pub struct Rig {
    pub s: ServerSession,
    pub files: MemoryFiles,
    pub reader: Option<Box<dyn FileReader>>,
    pub peer: SocketAddr,
    pub cfg: ServerConfig,
}

impl Rig {
    pub fn with_peer(
        cfg: ServerConfig,
        peer: SocketAddr,
        files: MemoryFiles,
        first: Packet,
    ) -> (Self, Out) {
        let (s, acts) = ServerSession::start(cfg.clone(), peer, first);
        let mut rig = Self {
            s,
            files,
            reader: None,
            peer,
            cfg,
        };
        let out = rig.apply(acts);
        (rig, out)
    }

    pub fn new(cfg: ServerConfig, file: &[u8], opts: &[(&str, &str)]) -> (Self, Out) {
        let mut files = MemoryFiles::new();
        files.insert("f", file.to_vec());
        Self::with_peer(
            cfg,
            addr("10.0.0.2:40000"),
            files,
            rrq("f", Mode::Octet, opts),
        )
    }

    pub fn apply(&mut self, acts: Vec<ServerAction>) -> Out {
        let mut out = Out::default();
        let mut work = acts;
        while !work.is_empty() {
            let mut next = Vec::new();
            for a in work {
                match a {
                    ServerAction::Send { to, packet } => out.sends.push((to, packet)),
                    ServerAction::SetTimer(d) => out.timers.push(d),
                    ServerAction::Finish(o) => {
                        assert!(out.finish.is_none(), "Finish returned twice for one event");
                        out.finish = Some(o);
                    }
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
                        out.reads.push((offset, len));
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

    pub fn ev(&mut self, ev: ServerEvent) -> Out {
        let acts = self.s.handle(ev);
        self.apply(acts)
    }

    pub fn peer_sends(&mut self, packet: Packet) -> Out {
        let from = self.peer;
        self.ev(ServerEvent::Packet { from, packet })
    }

    pub fn ack(&mut self, block: u16) -> Out {
        self.peer_sends(Packet::Ack { block })
    }
}

pub fn pattern(n: usize) -> Vec<u8> {
    (0..n).map(|i| (i % 251) as u8).collect()
}

/// Largest payload a single DATA packet of this session may carry.
pub fn max_payload(out: &Out) -> usize {
    out.sends
        .iter()
        .filter_map(|(_, p)| match p {
            Packet::Data { data, .. } => Some(data.len()),
            _ => None,
        })
        .max()
        .unwrap_or(0)
}
