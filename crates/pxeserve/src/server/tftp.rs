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
use tftpkit::packet::{DecodeError, MAX_REQUEST_LEN, Request, is_error_datagram};
use tftpkit::{
    ErrorCode, FileError, FileProvider, FileReader, Outcome, Packet, ServerAction, ServerConfig,
    ServerEvent, ServerSession,
};

use super::common::{MAX_DATAGRAM, POLL, Shared, bad_source, decide, transient};
use crate::limits::{Gate, PeerPermit, Permit, RateLimiter};
use crate::logging::{Decision, Direction, HexCapture, Protocol, Record};
use crate::udp::recv_within;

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

    /// `--log-packets`: the request that starts a transfer. A request turned away before this
    /// has its line beside its decision line already.
    fn capture_request(&self, src: SocketAddr, data: &[u8], packet: &Packet) {
        if self.shared.log.hex_capture() == HexCapture::On {
            self.shared.log.capture(
                Protocol::Tftp,
                &src.to_string(),
                Direction::In,
                data,
                &inbound_summary(data, &Ok(packet.clone())),
            );
        }
    }

    pub(super) fn run(&self, socket: &UdpSocket) {
        let mut buf = vec![0u8; MAX_DATAGRAM];
        while !self.shared.stopping() {
            match recv_within(socket, &mut buf, POLL) {
                Ok((n, src)) => self.request(socket, &buf[..n], src),
                Err(e) if transient(&e) => {}
                Err(_) => std::thread::sleep(POLL),
            }
        }
    }

    /// Turn a request away: a tiny ERROR (RFC 1350 error 0) so the client stops retrying.
    fn busy(&self, listen: &UdpSocket, src: SocketAddr, reason: &str, data: &[u8]) {
        self.log(src, Decision::Refused, reason, data);
        if let Ok(bytes) = Packet::error(ErrorCode::NotDefined, "server busy").encode() {
            let _ = listen.send_to(&bytes, src);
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
        let Some(peer_permit) = self.shared.tftp_peers.acquire(src.ip()) else {
            let reason = "too many concurrent transfers for this address";
            self.busy(listen, src, reason, data);
            return;
        };
        let Some(permit) = self.gate.acquire() else {
            self.busy(listen, src, "too many concurrent transfers", data);
            return;
        };
        // A fresh port per transfer: binding port 0 makes the operating system pick one.
        let Ok(local) = listen.local_addr() else {
            return;
        };
        let session_socket = match UdpSocket::bind(transfer_bind(local)) {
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
        self.capture_request(src, data, &packet);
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
            _peer_permit: peer_permit,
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

/// Where a transfer's socket is bound: the listener's address on a port the system picks.
fn transfer_bind(listen: SocketAddr) -> SocketAddr {
    // Changing only the port keeps an IPv6 scope id.
    let mut addr = listen;
    addr.set_port(0);
    addr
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
    _peer_permit: PeerPermit,
    _guard: ActiveGuard,
}

/// What a transfer is waiting on.
struct Waiting {
    started: Instant,
    last_rx: Instant,
    deadline: Option<Instant>,
    why: Option<CancelWhy>,
    /// The peer has acknowledged something. Until then its address may be forged: what it is
    /// sent is repeated once, after at most half of `tftp_first_ack_time`.
    acked: bool,
    resent: bool,
    /// `--log-packets`: how many inbound datagrams of each class were captured and held back.
    seen: Seen,
}

/// Most acknowledgements from the peer captured per transfer; the rest are counted.
const ACKS_LOGGED: u32 = 8;
/// Most other inbound datagrams (ERROR, malformed, strays) captured per transfer.
const OTHERS_LOGGED: u32 = 64;

/// Inbound capture counters of one transfer.
#[derive(Default)]
struct Seen {
    acks: u32,
    acks_held: u32,
    last_ack: u16,
    others: u32,
    others_held: u32,
}

impl Waiting {
    fn new() -> Self {
        let now = Instant::now();
        Self {
            started: now,
            last_rx: now,
            deadline: None,
            why: None,
            acked: false,
            resent: false,
            seen: Seen::default(),
        }
    }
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

    /// `--log-packets`: capture one inbound datagram. The peer's acknowledgements are capped per
    /// transfer ([`ACKS_LOGGED`]) and everything else too ([`OTHERS_LOGGED`]); what is held back is
    /// counted and reported by [`Self::report_held`] when the transfer ends.
    fn capture_in(
        &self,
        seen: &mut Seen,
        from: SocketAddr,
        raw: &[u8],
        decoded: &Result<Packet, DecodeError>,
    ) {
        if self.shared.log.hex_capture() != HexCapture::On {
            return;
        }
        let ack = match decoded {
            Ok(Packet::Ack { block }) if from == self.peer => Some(*block),
            _ => None,
        };
        if let Some(block) = ack {
            if seen.acks >= ACKS_LOGGED {
                seen.acks_held += 1;
                seen.last_ack = block;
                return;
            }
            seen.acks += 1;
        } else if seen.others >= OTHERS_LOGGED {
            seen.others_held += 1;
            return;
        } else {
            seen.others += 1;
        }
        self.shared.log.capture(
            Protocol::Tftp,
            &from.to_string(),
            Direction::In,
            raw,
            &inbound_summary(raw, decoded),
        );
    }

    /// `--log-packets`: one line per class of inbound datagram that was not captured.
    fn report_held(&self, seen: &Seen) {
        let held = [
            (
                seen.acks_held,
                format!(
                    "ack suppressed {} more (first {ACKS_LOGGED} logged, last block={})",
                    seen.acks_held, seen.last_ack
                ),
            ),
            (
                seen.others_held,
                format!(
                    "other datagrams suppressed {} more (first {OTHERS_LOGGED} logged)",
                    seen.others_held
                ),
            ),
        ];
        for (n, text) in held {
            if n > 0 {
                self.shared.log.capture(
                    Protocol::Tftp,
                    &self.peer.to_string(),
                    Direction::In,
                    &[],
                    &text,
                );
            }
        }
    }

    fn run(self, first: Packet) {
        let mut wait = Waiting::new();
        let mut reader: Option<Box<dyn FileReader>> = None;
        let mut size = 0u64;
        let mut buf = vec![0u8; MAX_DATAGRAM];
        let (mut session, first_actions) = ServerSession::start(self.cfg.clone(), self.peer, first);
        let mut queue: VecDeque<ServerAction> = first_actions.into();
        loop {
            while let Some(action) = queue.pop_front() {
                match action {
                    ServerAction::Send { to, packet } => self.send(to, &packet),
                    ServerAction::SetTimer(d) => {
                        let d = if wait.acked {
                            d
                        } else {
                            d.min(self.shared.limits.tftp_first_ack_time / 2)
                        };
                        wait.deadline = Some(Instant::now() + d);
                    }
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
                        self.finish(&outcome, size, wait.why);
                        self.report_held(&wait.seen);
                        return;
                    }
                }
            }
            let Some(event) = self.next_event(&mut wait, &mut buf) else {
                // The peer never acknowledged anything: nothing more is sent, not even an ERROR.
                let reason = format!("{}: no acknowledgement from peer", self.name);
                self.log(Decision::Dropped, &reason);
                self.report_held(&wait.seen);
                return;
            };
            let is_ack = matches!(
                &event,
                ServerEvent::Packet { from, packet: Packet::Ack { .. } } if *from == self.peer
            );
            let actions = session.handle(event);
            // The session answers only an acknowledgement it accepts.
            wait.acked |= is_ack && !actions.is_empty();
            queue.extend(actions);
        }
    }

    /// Wait for the next thing that can move the session. `None`: the peer is unproven and
    /// has had everything twice, so the transfer is dropped.
    fn next_event(&self, wait: &mut Waiting, buf: &mut [u8]) -> Option<ServerEvent> {
        let limits = &self.shared.limits;
        loop {
            let now = Instant::now();
            let cancel = if self.shared.stopping() {
                Some(CancelWhy::Shutdown)
            } else if now.duration_since(wait.started) > limits.total_transfer_time {
                Some(CancelWhy::TotalTime)
            } else if now.duration_since(wait.last_rx) > limits.idle_timeout {
                Some(CancelWhy::Idle)
            } else {
                None
            };
            if cancel.is_some() {
                wait.why = cancel;
                return Some(ServerEvent::Cancel);
            }
            if wait.deadline.is_some_and(|d| now >= d) {
                wait.deadline = None;
                if !wait.acked {
                    if wait.resent {
                        return None;
                    }
                    wait.resent = true;
                }
                return Some(ServerEvent::Timeout);
            }
            let pause = wait
                .deadline
                .map_or(POLL, |d| d.saturating_duration_since(now))
                .clamp(Duration::from_millis(1), POLL);
            match recv_within(&self.socket, buf, pause) {
                Ok((n, from)) => {
                    if bad_source(from.ip()) || from.port() == 0 {
                        continue;
                    }
                    if from == self.peer {
                        wait.last_rx = Instant::now();
                    }
                    let decoded = Packet::decode(&buf[..n]);
                    self.capture_in(&mut wait.seen, from, &buf[..n], &decoded);
                    return Some(match decoded {
                        Ok(packet) => ServerEvent::Packet { from, packet },
                        Err(error) => ServerEvent::Malformed {
                            from,
                            error,
                            was_error: is_error_datagram(&buf[..n]),
                        },
                    });
                }
                Err(e) if transient(&e) => {}
                Err(_) => std::thread::sleep(Duration::from_millis(5)),
            }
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

/// The one-line decoded form of a received datagram, written beside its hex under `--log-packets`.
/// Raw text: the log sanitises and caps the whole summary when it writes the line.
fn inbound_summary(raw: &[u8], decoded: &Result<Packet, DecodeError>) -> String {
    fn request(kind: &str, r: &Request) -> String {
        let opts: Vec<String> = r.options.iter().map(|(k, v)| format!("{k}={v}")).collect();
        let opts = if opts.is_empty() {
            "-".to_owned()
        } else {
            opts.join(",")
        };
        format!(
            "{kind} mode={} opts={opts} file={}",
            r.mode.as_str(),
            r.filename
        )
    }
    match decoded {
        Ok(Packet::Rrq(r)) => request("rrq", r),
        Ok(Packet::Wrq(r)) => request("wrq", r),
        Ok(Packet::Ack { block }) => format!("ack block={block}"),
        Ok(Packet::Error { code, message }) => {
            format!("error code={} message={message}", code.to_u16())
        }
        Ok(Packet::Data { block, data }) => format!("data block={block} bytes={}", data.len()),
        Ok(Packet::Oack(o)) => {
            let opts: Vec<String> = o.iter().map(|(k, v)| format!("{k}={v}")).collect();
            format!("oack opts={}", opts.join(","))
        }
        Err(e) => match raw {
            [a, b, ..] => format!("malformed opcode={} ({e})", u16::from_be_bytes([*a, *b])),
            _ => format!("malformed ({e})"),
        },
    }
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, SocketAddrV6};

    use super::*;

    #[test]
    fn a_transfer_binds_the_listeners_address_on_a_new_port() {
        let v4 = SocketAddr::from((Ipv4Addr::LOCALHOST, 69));
        assert_eq!(
            transfer_bind(v4),
            SocketAddr::from((Ipv4Addr::LOCALHOST, 0))
        );
        // A link-local address means nothing without its interface.
        let ip = "fe80::1".parse().unwrap();
        let listen = SocketAddr::V6(SocketAddrV6::new(ip, 69, 0, 7));
        assert_eq!(
            transfer_bind(listen),
            SocketAddr::V6(SocketAddrV6::new(ip, 0, 0, 7))
        );
    }
}
