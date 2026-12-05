#![allow(
    dead_code,
    clippy::cast_possible_truncation,
    clippy::too_many_lines,
    clippy::field_reassign_with_default
)] // each test binary uses a different subset of this module

//! Shared test harness: seeded RNG and an in-memory lossy network driving a server and a
//! client together.

use std::collections::BTreeMap;
use std::net::SocketAddr;

use pxekit_tftp::{
    ClientAction, ClientConfig, ClientEvent, ClientSession, FileProvider, FileReader, MemoryFiles,
    Outcome, Packet, ServerAction, ServerConfig, ServerEvent, ServerSession,
};

/// splitmix64 (Steele, Lea, Flood), the usual constants.
pub struct SplitMix64(pub u64);

impl SplitMix64 {
    pub fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    pub fn below(&mut self, n: u64) -> u64 {
        if n == 0 { 0 } else { self.next_u64() % n }
    }

    pub fn percent(&mut self, p: u32) -> bool {
        self.below(100) < u64::from(p)
    }

    pub fn bytes(&mut self, len: usize) -> Vec<u8> {
        (0..len).map(|_| self.next_u64().to_le_bytes()[0]).collect()
    }
}

/// Iterations for fuzz-style tests: `PXEKIT_FUZZ_ITERATIONS` or `default`.
pub fn fuzz_iterations(default: u64) -> u64 {
    std::env::var("PXEKIT_FUZZ_ITERATIONS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

pub fn addr(s: &str) -> SocketAddr {
    s.parse().unwrap()
}

pub struct Scenario {
    pub seed: u64,
    pub file: Vec<u8>,
    pub client: ClientConfig,
    pub server: ServerConfig,
    /// Percent of datagrams dropped.
    pub loss: u32,
    /// Percent of datagrams delivered twice.
    pub dup: u32,
    /// Latency is 1..=1+jitter ms; jitter larger than the gap between sends reorders.
    pub jitter_ms: u64,
    /// Extra datagrams injected at (time, from, to, bytes).
    pub inject: Vec<(u64, SocketAddr, SocketAddr, Vec<u8>)>,
}

impl Scenario {
    pub fn new(seed: u64, file_len: usize) -> Self {
        let mut rng = SplitMix64(seed);
        let file = rng.bytes(file_len);
        let mut client = ClientConfig::new("boot/file.bin");
        client.max_retries = 200;
        let mut server = ServerConfig::default();
        server.max_retries = 200;
        Self {
            seed,
            file,
            client,
            server,
            loss: 0,
            dup: 0,
            jitter_ms: 0,
            inject: Vec::new(),
        }
    }
}

pub struct SimResult {
    pub received: Vec<u8>,
    pub client_outcome: Option<Outcome>,
    pub server_outcome: Option<Outcome>,
    /// DATA packets the server session emitted (not network copies).
    pub data_sent: u64,
    /// Every packet the client emitted toward the server, with the logical time.
    pub client_sent: Vec<(u64, Packet)>,
    /// Every packet the server session emitted.
    pub server_sent: Vec<(u64, SocketAddr, Packet)>,
    pub announced_size: Option<u64>,
    pub negotiated: Option<(u16, u16)>,
}

struct Dgram {
    from: SocketAddr,
    to: SocketAddr,
    bytes: Vec<u8>,
}

const CLIENT: &str = "10.0.0.2:40000";
const LISTEN: &str = "10.0.0.1:69";
const SESSION: &str = "10.0.0.1:50000";

pub fn run(sc: &Scenario) -> SimResult {
    let mut rng = SplitMix64(sc.seed ^ 0xA5A5_5A5A);
    let mut files = MemoryFiles::new();
    files.insert("boot/file.bin", sc.file.clone());
    let (client_a, listen_a, sess_a) = (addr(CLIENT), addr(LISTEN), addr(SESSION));

    let mut queue: BTreeMap<(u64, u64), Dgram> = BTreeMap::new();
    let mut seq = 0u64;
    let mut now = 0u64;

    let mut res = SimResult {
        received: Vec::new(),
        client_outcome: None,
        server_outcome: None,
        data_sent: 0,
        client_sent: Vec::new(),
        server_sent: Vec::new(),
        announced_size: None,
        negotiated: None,
    };

    for (at, from, to, bytes) in &sc.inject {
        queue.insert(
            (*at, seq),
            Dgram {
                from: *from,
                to: *to,
                bytes: bytes.clone(),
            },
        );
        seq += 1;
    }

    let mut server: Option<ServerSession> = None;
    let mut reader: Option<Box<dyn FileReader>> = None;
    let mut server_deadline: Option<u64> = None;
    let (mut client, acts) = ClientSession::start(sc.client.clone(), listen_a);
    let mut client_deadline: Option<u64> = None;

    // Closure-free helpers via macros keep borrows simple.
    macro_rules! net_send {
        ($from:expr, $to:expr, $pkt:expr) => {{
            let bytes = $pkt.encode().expect("encodable");
            if !rng.percent(sc.loss) {
                let copies = if rng.percent(sc.dup) { 2 } else { 1 };
                for _ in 0..copies {
                    let lat = 1 + rng.below(sc.jitter_ms + 1);
                    queue.insert(
                        (now + lat, seq),
                        Dgram {
                            from: $from,
                            to: $to,
                            bytes: bytes.clone(),
                        },
                    );
                    seq += 1;
                }
            }
        }};
    }

    macro_rules! client_apply {
        ($acts:expr) => {
            for a in $acts {
                match a {
                    ClientAction::Send { to, packet } => {
                        res.client_sent.push((now, packet.clone()));
                        net_send!(client_a, to, packet);
                    }
                    ClientAction::SetTimer(d) => {
                        client_deadline = Some(now + d.as_millis() as u64);
                    }
                    ClientAction::Deliver { offset, data } => {
                        assert_eq!(offset as usize, res.received.len(), "gap or repeat");
                        res.received.extend_from_slice(&data);
                    }
                    ClientAction::Finish(o) => {
                        client_deadline = None;
                        res.client_outcome = Some(o);
                    }
                }
            }
        };
    }

    macro_rules! server_apply {
        ($acts:expr) => {{
            let mut work: Vec<ServerAction> = $acts;
            while !work.is_empty() {
                let batch = std::mem::take(&mut work);
                for a in batch {
                    let follow: Option<ServerEvent> = match a {
                        ServerAction::Send { to, packet } => {
                            if matches!(packet, Packet::Data { .. }) {
                                res.data_sent += 1;
                            }
                            res.server_sent.push((now, to, packet.clone()));
                            net_send!(sess_a, to, packet);
                            None
                        }
                        ServerAction::SetTimer(d) => {
                            server_deadline = Some(now + d.as_millis() as u64);
                            None
                        }
                        ServerAction::Open { name } => Some(match files.open(&name) {
                            Ok(r) => {
                                let size = r.size();
                                reader = Some(r);
                                ServerEvent::FileOpened { size }
                            }
                            Err(e) => ServerEvent::FileFailed(e),
                        }),
                        ServerAction::Read { offset, len } => {
                            Some(match reader.as_mut().unwrap().read_at(offset, len) {
                                Ok(d) => ServerEvent::ReadDone(d),
                                Err(e) => ServerEvent::FileFailed(e),
                            })
                        }
                        ServerAction::Finish(o) => {
                            server_deadline = None;
                            res.server_outcome = Some(o);
                            None
                        }
                    };
                    if let Some(ev) = follow {
                        let s = server.as_mut().unwrap();
                        work.extend(s.handle(ev));
                    }
                }
            }
        }};
    }

    client_apply!(acts);

    let mut steps = 0u64;
    loop {
        steps += 1;
        assert!(steps < 5_000_000, "simulation did not terminate");
        let next_d = queue.keys().next().map(|k| k.0);
        let mut best: Option<(u64, u8)> = None;
        for (t, kind) in [(next_d, 0u8), (server_deadline, 1), (client_deadline, 2)] {
            if let Some(t) = t
                && best.is_none_or(|(bt, _)| t < bt)
            {
                best = Some((t, kind));
            }
        }
        let Some((t, kind)) = best else { break };
        now = t.max(now);
        match kind {
            0 => {
                let key = *queue.keys().next().unwrap();
                let d = queue.remove(&key).unwrap();
                if d.to == listen_a {
                    if server.as_ref().is_some_and(|s| !s.is_done()) {
                        continue;
                    }
                    match Packet::decode(&d.bytes) {
                        Ok(p) => {
                            let (s, acts) = ServerSession::start(sc.server.clone(), d.from, p);
                            server = Some(s);
                            server_apply!(acts);
                        }
                        Err(e) => net_send!(listen_a, d.from, e.to_error_packet()),
                    }
                } else if d.to == sess_a {
                    if let Some(s) = server.as_mut() {
                        let ev = match Packet::decode(&d.bytes) {
                            Ok(packet) => ServerEvent::Packet {
                                from: d.from,
                                packet,
                            },
                            Err(error) => ServerEvent::Malformed {
                                from: d.from,
                                error,
                            },
                        };
                        let acts = s.handle(ev);
                        server_apply!(acts);
                    }
                } else if d.to == client_a {
                    let ev = match Packet::decode(&d.bytes) {
                        Ok(packet) => ClientEvent::Packet {
                            from: d.from,
                            packet,
                        },
                        Err(error) => ClientEvent::Malformed {
                            from: d.from,
                            error,
                        },
                    };
                    let acts = client.handle(ev);
                    client_apply!(acts);
                }
            }
            1 => {
                server_deadline = None;
                if let Some(s) = server.as_mut() {
                    let acts = s.handle(ServerEvent::Timeout);
                    server_apply!(acts);
                }
            }
            _ => {
                client_deadline = None;
                let acts = client.handle(ClientEvent::Timeout);
                client_apply!(acts);
            }
        }
    }
    res.announced_size = client.announced_size();
    if let Some(s) = &server {
        res.negotiated = s.negotiated().map(|n| (n.blksize, n.windowsize));
    }
    res
}
