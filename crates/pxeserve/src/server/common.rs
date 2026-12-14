//! State and helpers shared by the transports.

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread::JoinHandle;
use std::time::Duration;

use crate::limits::{Limits, PeerGate};
use crate::logging::{Decision, Direction, PacketLog, Protocol, Record};

/// How often a blocked socket read wakes to look at the stop flag.
pub(super) const POLL: Duration = Duration::from_millis(50);

/// What every thread of one running server shares.
pub(super) struct Shared {
    stop: AtomicBool,
    pub(super) log: Arc<PacketLog>,
    pub(super) limits: Limits,
    pub(super) tftp_peers: PeerGate,
    pub(super) http_peers: PeerGate,
    workers: Mutex<Vec<JoinHandle<()>>>,
}

impl Shared {
    pub(super) fn new(log: Arc<PacketLog>, limits: Limits) -> Arc<Self> {
        Arc::new(Self {
            stop: AtomicBool::new(false),
            log,
            tftp_peers: PeerGate::new(limits.max_tftp_transfers_per_ip),
            http_peers: PeerGate::new(limits.max_http_connections_per_ip),
            limits,
            workers: Mutex::new(Vec::new()),
        })
    }

    pub(super) fn stopping(&self) -> bool {
        self.stop.load(Ordering::SeqCst)
    }

    pub(super) fn request_stop(&self) {
        self.stop.store(true, Ordering::SeqCst);
    }

    /// Run `f` on a tracked worker thread (one transfer or one connection). Finished workers
    /// are forgotten here so the list stays as long as the number of live workers.
    pub(super) fn spawn_worker(
        &self,
        name: &str,
        f: impl FnOnce() + Send + 'static,
    ) -> io::Result<()> {
        let handle = std::thread::Builder::new().name(name.to_owned()).spawn(f)?;
        let mut workers = self.workers.lock().unwrap_or_else(PoisonError::into_inner);
        workers.retain(|h| !h.is_finished());
        workers.push(handle);
        Ok(())
    }

    pub(super) fn take_workers(&self) -> Vec<JoinHandle<()>> {
        std::mem::take(&mut *self.workers.lock().unwrap_or_else(PoisonError::into_inner))
    }
}

/// A source address no reply may go to: the unspecified, broadcast and multicast addresses
/// are never a unicast peer, so a datagram claiming one is spoofed or broken (`boot.hostile.amplify`).
pub(super) fn bad_source(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(a) => a.is_unspecified() || a.is_broadcast() || a.is_multicast(),
        IpAddr::V6(a) => a.is_unspecified() || a.is_multicast(),
    }
}

/// Whether a failed read or write on a TCP stream is worth retrying. Unlike [`transient`], a
/// reset or an abort is not: the connection is gone, and the error returns at once every time,
/// so retrying it spins.
pub(super) fn stream_retry(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut | io::ErrorKind::Interrupted
    )
}

/// Whether a failed `recv` or `accept` only means "nothing arrived yet" (or an ICMP echo of an
/// earlier send, which Windows reports as a reset on a UDP socket).
pub(super) fn transient(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::WouldBlock
            | io::ErrorKind::TimedOut
            | io::ErrorKind::Interrupted
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionAborted
    )
}

/// The largest datagram any of our UDP loops reads.
pub(super) const MAX_DATAGRAM: usize = 65_535;

/// One decision line, plus the packet as hex when capture is on.
pub(super) fn decide(
    log: &PacketLog,
    protocol: Protocol,
    peer: SocketAddr,
    decision: Decision,
    reason: impl Into<String>,
    direction: Direction,
    raw: &[u8],
) {
    let rec = Record::new(protocol, peer.to_string(), decision, reason);
    log.log_packet(&rec, direction, raw, &rec.reason);
}
