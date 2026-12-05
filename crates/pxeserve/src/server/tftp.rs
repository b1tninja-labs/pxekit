//! The TFTP listener and its transfers.
//!
//! One thread listens on the configured port. Each accepted read request gets a worker thread
//! and a fresh UDP socket bound to an ephemeral port, which is the server's transfer identifier
//! (RFC 1350 section 4). The sans-I/O [`ServerSession`] decides everything; this module sends
//! its packets, opens and reads files, and turns time into `Timeout` events.

use std::collections::{HashSet, VecDeque};
use std::net::{SocketAddr, UdpSocket};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use crate::files::DirFiles;
use tftpkit::packet::{MAX_REQUEST_LEN, is_error_datagram};
use tftpkit::{
    ErrorCode, FileError, FileProvider, FileReader, Outcome, Packet, ServerAction, ServerConfig,
    ServerEvent, ServerSession,
};

use super::common::{MAX_DATAGRAM, POLL, Shared, bad_source, decide, transient};
use crate::limits::{Gate, Permit, RateLimiter};
use crate::logging::{Decision, Direction, Protocol, Record};

/// Everything the listener and its workers share.
pub(super) struct Listener {
    pub(super) shared: Arc<Shared>,
    pub(super) files: DirFiles,
    pub(super) session_cfg: ServerConfig,
    pub(super) gate: Gate,
    pub(super) limiter: Arc<RateLimiter>,
    active: Arc<Mutex<HashSet<SocketAddr>>>,
}

impl Listener {
    pub(super) fn new(
        shared: Arc<Shared>,
        files: DirFiles,
        session_cfg: ServerConfig,
        gate: Gate,
        limiter: Arc<RateLimiter>,
    ) -> Self {
        Self {
            shared,
            files,
            session_cfg,
            gate,
            limiter,
            active: Arc::new(Mutex::new(HashSet::new())),
        }
    }

    fn log(&self, peer: SocketAddr, decision: Decision, reason: &str, raw: &[u8]) {
        decide(
            &self.shared.log,
            Protocol::Tftp,
            peer,
            decision,
            reason,
            Direction::In,
            raw,
        );
    }

    pub(super) fn run(&self, socket: &UdpSocket) {
        let mut buf = vec![0u8; MAX_DATAGRAM];
        let _ = socket.set_read_timeout(Some(POLL));
        while !self.shared.stopping() {
            match socket.recv_from(&mut buf) {
                Ok((n, src)) => self.request(socket, &buf[..n], src),
                Err(e) if transient(&e) => {}
                Err(_) => std::thread::sleep(POLL),
            }
        }
    }

    fn request(&self, listen: &UdpSocket, data: &[u8], src: SocketAddr) {
        if bad_source(src.ip()) || src.port() == 0 {
            self.log(
                src,
                Decision::Dropped,
                "source address cannot be answered",
                data,
            );
            return;
        }
        if !self.limiter.allow(src.ip()) {
            self.log(src, Decision::Dropped, "rate limited", data);
            return;
        }
        if data.len() > MAX_REQUEST_LEN {
            let reason = format!("oversize datagram ({} bytes)", data.len());
            self.log(src, Decision::Dropped, &reason, data);
            return;
        }
        let packet = match Packet::decode(data) {
            Ok(p) => p,
            Err(e) => {
                self.log(src, Decision::Dropped, &format!("malformed: {e}"), data);
                return;
            }
        };
        if !matches!(packet, Packet::Rrq(_) | Packet::Wrq(_)) {
            self.log(
                src,
                Decision::Dropped,
                "not a request on the listening port",
                data,
            );
            return;
        }
        let Some(guard) = ActiveGuard::enter(&self.active, src) else {
            self.log(
                src,
                Decision::Dropped,
                "retransmitted request: a transfer to this peer is running",
                data,
            );
            return;
        };
        let Some(permit) = self.gate.acquire() else {
            self.log(
                src,
                Decision::Refused,
                "too many concurrent transfers",
                data,
            );
            // A tiny ERROR (RFC 1350 error 0) so the client stops retrying.
            if let Ok(bytes) = Packet::error(ErrorCode::NotDefined, "server busy").encode() {
                let _ = listen.send_to(&bytes, src);
            }
            return;
        };
        // A fresh port per transfer: binding port 0 makes the operating system pick one.
        let Ok(local) = listen.local_addr() else {
            return;
        };
        let session_socket = match UdpSocket::bind(SocketAddr::new(local.ip(), 0)) {
            Ok(s) => s,
            Err(e) => {
                self.log(
                    src,
                    Decision::Dropped,
                    &format!("no port for transfer: {e}"),
                    data,
                );
                return;
            }
        };
        let transfer = Transfer {
            shared: Arc::clone(&self.shared),
            files: self.files.clone(),
            cfg: self.session_cfg.clone(),
            socket: session_socket,
            peer: src,
            name: match &packet {
                Packet::Rrq(r) | Packet::Wrq(r) => r.filename.clone(),
                _ => String::new(),
            },
            _permit: permit,
            _guard: guard,
        };
        let spawned = self
            .shared
            .spawn_worker("pxeserve-tftp-transfer", move || transfer.run(packet));
        if let Err(e) = spawned {
            self.log(
                src,
                Decision::Dropped,
                &format!("no thread for transfer: {e}"),
                data,
            );
        }
    }
}

/// Marks a peer as having a running transfer; dropping it clears the mark.
struct ActiveGuard {
    set: Arc<Mutex<HashSet<SocketAddr>>>,
    peer: SocketAddr,
}

impl ActiveGuard {
    fn enter(set: &Arc<Mutex<HashSet<SocketAddr>>>, peer: SocketAddr) -> Option<Self> {
        let fresh = set
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(peer);
        fresh.then(|| Self {
            set: Arc::clone(set),
            peer,
        })
    }
}

impl Drop for ActiveGuard {
    fn drop(&mut self) {
        self.set
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&self.peer);
    }
}

/// One read transfer on its own socket.
struct Transfer {
    shared: Arc<Shared>,
    files: DirFiles,
    cfg: ServerConfig,
    socket: UdpSocket,
    peer: SocketAddr,
    name: String,
    _permit: Permit,
    _guard: ActiveGuard,
}

/// Why the loop made the session stop, for the log.
#[derive(Clone, Copy)]
enum CancelWhy {
    Shutdown,
    TotalTime,
    Idle,
}

impl CancelWhy {
    fn text(self) -> &'static str {
        match self {
            Self::Shutdown => "server shutting down",
            Self::TotalTime => "total transfer time exceeded",
            Self::Idle => "idle timeout",
        }
    }
}

impl Transfer {
    fn log(&self, decision: Decision, reason: &str) {
        let rec = Record::new(Protocol::Tftp, self.peer.to_string(), decision, reason);
        self.shared.log.log(&rec);
    }

    fn send(&self, to: SocketAddr, packet: &Packet) {
        if let Ok(bytes) = packet.encode() {
            if self.socket.send_to(&bytes, to).is_ok() {
                self.shared.log.capture(
                    Protocol::Tftp,
                    &to.to_string(),
                    Direction::Out,
                    &bytes,
                    "tftp",
                );
            }
        }
    }

    fn run(self, first: Packet) {
        let limits = &self.shared.limits;
        let started = Instant::now();
        let mut last_rx = started;
        let mut deadline: Option<Instant> = None;
        let mut reader: Option<Box<dyn FileReader>> = None;
        let mut size = 0u64;
        let mut why: Option<CancelWhy> = None;
        let mut buf = vec![0u8; MAX_DATAGRAM];
        let (mut session, first_actions) = ServerSession::start(self.cfg.clone(), self.peer, first);
        let mut queue: VecDeque<ServerAction> = first_actions.into();
        loop {
            while let Some(action) = queue.pop_front() {
                match action {
                    ServerAction::Send { to, packet } => self.send(to, &packet),
                    ServerAction::SetTimer(d) => deadline = Some(Instant::now() + d),
                    ServerAction::Open { name } => {
                        let event = match self.files.open(&name) {
                            Ok(r) => {
                                size = r.size();
                                reader = Some(r);
                                ServerEvent::FileOpened { size }
                            }
                            Err(e) => ServerEvent::FileFailed(e),
                        };
                        queue.extend(session.handle(event));
                    }
                    ServerAction::Read { offset, len } => {
                        let event = match reader.as_mut().map(|r| r.read_at(offset, len)) {
                            Some(Ok(data)) => ServerEvent::ReadDone(data),
                            Some(Err(e)) => ServerEvent::FileFailed(e),
                            None => ServerEvent::FileFailed(FileError::Other("no file".into())),
                        };
                        queue.extend(session.handle(event));
                    }
                    ServerAction::Finish(outcome) => {
                        self.finish(&outcome, size, why);
                        return;
                    }
                }
            }
            // Wait for the next thing that can move the session.
            let event = loop {
                let now = Instant::now();
                if self.shared.stopping() {
                    why = Some(CancelWhy::Shutdown);
                    break ServerEvent::Cancel;
                }
                if now.duration_since(started) > limits.total_transfer_time {
                    why = Some(CancelWhy::TotalTime);
                    break ServerEvent::Cancel;
                }
                if now.duration_since(last_rx) > limits.idle_timeout {
                    why = Some(CancelWhy::Idle);
                    break ServerEvent::Cancel;
                }
                if deadline.is_some_and(|d| now >= d) {
                    deadline = None;
                    break ServerEvent::Timeout;
                }
                let wait = deadline
                    .map_or(POLL, |d| d.saturating_duration_since(now))
                    .clamp(Duration::from_millis(1), POLL);
                let _ = self.socket.set_read_timeout(Some(wait));
                match self.socket.recv_from(&mut buf) {
                    Ok((n, from)) => {
                        if bad_source(from.ip()) || from.port() == 0 {
                            continue;
                        }
                        if from == self.peer {
                            last_rx = Instant::now();
                        }
                        break match Packet::decode(&buf[..n]) {
                            Ok(packet) => ServerEvent::Packet { from, packet },
                            Err(error) => ServerEvent::Malformed {
                                from,
                                error,
                                was_error: is_error_datagram(&buf[..n]),
                            },
                        };
                    }
                    Err(e) if transient(&e) => {}
                    Err(_) => std::thread::sleep(Duration::from_millis(5)),
                }
            };
            queue.extend(session.handle(event));
        }
    }

    fn finish(&self, outcome: &Outcome, size: u64, why: Option<CancelWhy>) {
        let name = &self.name;
        let (decision, reason) = match outcome {
            Outcome::Completed => (Decision::Served, format!("{name} ({size} bytes)")),
            Outcome::Refused(m) => (Decision::Refused, format!("{name}: {m}")),
            Outcome::Failed(m) => (Decision::Refused, format!("{name}: failed: {m}")),
            Outcome::PeerError { code, message } => (
                Decision::Dropped,
                format!("{name}: peer sent error {} {message}", code.to_u16()),
            ),
            Outcome::TimedOut => (Decision::Dropped, format!("{name}: retries exhausted")),
            Outcome::Cancelled => (
                Decision::Dropped,
                format!(
                    "{name}: cancelled: {}",
                    why.map_or("by the session", CancelWhy::text)
                ),
            ),
        };
        self.log(decision, &reason);
    }
}
