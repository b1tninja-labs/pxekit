//! The HTTP listener: one thread accepts, one worker thread runs per connection, and the number
//! of live connections is capped by a [`Gate`]. Each connection drives a `pxekit_http::Session`.

use std::collections::VecDeque;
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::files::DirFiles;
use pxekit_http::{CloseReason, Session, Timeouts, format_http_date};

use super::common::{POLL, Shared, stream_retry, transient};
use super::files::HttpFiles;
use crate::limits::{Clock, Gate, PeerGate, PeerPermit, Permit, RateLimiter};
use crate::logging::{Decision, Protocol, Record};

const REFUSAL: &str = "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\nRetry-After: 1\r\n";

/// The time for a `Date` field, in seconds since the Unix epoch. [`crate::limits::SystemClock`]
/// reads 0 when the system time is before the epoch: that is no clock, and a server without one
/// must not send `Date` (RFC 9110 section 6.6.1).
fn date_secs(clock: &dyn Clock) -> Option<u64> {
    Some(clock.unix_millis() / 1000).filter(|&secs| secs > 0)
}

/// The whole 503: [`REFUSAL`], `Date` if there is a time (RFC 9110 section 6.6.1 allows it on a
/// 5xx), and the empty line.
fn refusal(now: Option<u64>) -> Vec<u8> {
    let mut out = REFUSAL.as_bytes().to_vec();
    if let Some(date) = now.and_then(|t| format_http_date(t).ok()) {
        out.extend_from_slice(b"Date: ");
        out.extend_from_slice(&date);
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b"\r\n");
    out
}

/// How long, and for how many bytes, a connection the server is closing is still read. A client
/// that reads `Connection: close` closes at once; these bound the one that does not.
const LINGER_TIME: Duration = Duration::from_secs(1);
const LINGER_BYTES: usize = 64 * 1024;

/// Read and discard what the peer still sends, until it closes, the connection fails, `stop` says
/// so, [`LINGER_TIME`] has passed or [`LINGER_BYTES`] have been read. `input` must have a read
/// timeout, or neither the time limit nor `stop` is looked at while the peer is quiet.
fn linger(mut input: impl Read, stop: impl Fn() -> bool) {
    let end = Instant::now() + LINGER_TIME;
    let mut left = LINGER_BYTES;
    let mut sink = [0u8; 4096];
    while left > 0 && !stop() && Instant::now() < end {
        let want = left.min(sink.len());
        match input.read(&mut sink[..want]) {
            Ok(0) => break,
            Ok(n) => left -= n,
            Err(e) if stream_retry(&e) => {}
            Err(_) => break,
        }
    }
}

/// Everything the accept loop shares with its connections.
pub(super) struct Listener {
    pub(super) shared: Arc<Shared>,
    pub(super) files: DirFiles,
    pub(super) session_cfg: pxekit_http::Config,
    /// The time of day for `Date`.
    pub(super) clock: Arc<dyn Clock>,
    pub(super) gate: Gate,
    pub(super) limiter: Arc<RateLimiter>,
    /// Bounds the threads that deliver refusals.
    pub(super) refusals: Gate,
    /// Bounds how many of those one address holds: each may be held for [`LINGER_TIME`].
    pub(super) refusal_peers: PeerGate,
}

impl Listener {
    fn log(&self, peer: SocketAddr, decision: Decision, reason: &str) {
        let rec = Record::new(Protocol::Http, peer.to_string(), decision, reason);
        self.shared.log.log(&rec);
    }

    /// Answer 503 and close in stages, as [`Connection::run`] does: the request may arrive well
    /// after the answer, and a full close would then reset the connection and could destroy it.
    /// That wait must not stall the accept loop, hence a thread of its own. Their number is
    /// capped, in all and per address; past either cap the connection is just closed.
    fn refuse(&self, stream: TcpStream, peer: SocketAddr) {
        let Some(peer_slot) = self.refusal_peers.acquire(peer.ip()) else {
            return;
        };
        let Some(slot) = self.refusals.acquire() else {
            return;
        };
        let shared = Arc::clone(&self.shared);
        let clock = Arc::clone(&self.clock);
        let _ = self.shared.spawn_worker("pxeserve-http-refuse", move || {
            let _slots = (slot, peer_slot);
            let _ = stream.set_read_timeout(Some(POLL));
            let _ = stream.set_write_timeout(Some(Duration::from_millis(200)));
            let _ = (&stream).write_all(&refusal(date_secs(&*clock)));
            let _ = stream.shutdown(std::net::Shutdown::Write);
            linger(&stream, || shared.stopping());
        });
    }

    pub(super) fn run(&self, listener: &TcpListener) {
        while !self.shared.stopping() {
            match listener.accept() {
                Ok((stream, peer)) => {
                    // The wake-up connection of shutdown arrives here too.
                    if self.shared.stopping() {
                        break;
                    }
                    self.connection(stream, peer);
                }
                Err(e) if transient(&e) => {}
                Err(_) => std::thread::sleep(POLL),
            }
        }
    }

    fn connection(&self, stream: TcpStream, peer: SocketAddr) {
        if !self.limiter.allow(peer.ip()) {
            self.log(peer, Decision::Dropped, "rate limited");
            return;
        }
        let Some(peer_permit) = self.shared.http_peers.acquire(peer.ip()) else {
            self.log(
                peer,
                Decision::Refused,
                "connection cap for this address reached",
            );
            self.refuse(stream, peer);
            return;
        };
        let Some(permit) = self.gate.acquire() else {
            self.log(peer, Decision::Refused, "connection cap reached");
            self.refuse(stream, peer);
            return;
        };
        let conn = Connection {
            shared: Arc::clone(&self.shared),
            files: self.files.clone(),
            cfg: self.session_cfg,
            clock: Arc::clone(&self.clock),
            stream,
            peer,
            opened: Instant::now(),
            _permit: permit,
            _peer_permit: peer_permit,
        };
        if let Err(e) = self
            .shared
            .spawn_worker("pxeserve-http-conn", move || conn.run())
        {
            self.log(
                peer,
                Decision::Dropped,
                &format!("no thread for connection: {e}"),
            );
        }
    }
}

struct Connection {
    shared: Arc<Shared>,
    files: DirFiles,
    cfg: pxekit_http::Config,
    clock: Arc<dyn Clock>,
    stream: TcpStream,
    peer: SocketAddr,
    opened: Instant,
    _permit: Permit,
    _peer_permit: PeerPermit,
}

/// How a connection ended other than by an orderly close.
enum End {
    Shutdown,
    Idle,
    /// A request head that did not finish within the idle time, however steadily it trickled in.
    SlowHead,
    TotalTime,
    /// The connection is older than the lifetime cap, however busy.
    Lifetime,
    Io(io::Error),
}

impl End {
    fn text(&self) -> String {
        match self {
            Self::Shutdown => "server shutting down".to_owned(),
            Self::Idle => "idle timeout".to_owned(),
            Self::SlowHead => "request head too slow".to_owned(),
            Self::TotalTime => "total transfer time exceeded".to_owned(),
            Self::Lifetime => "connection lifetime exceeded".to_owned(),
            Self::Io(e) if e.kind() == io::ErrorKind::ConnectionReset => {
                "connection reset by peer".to_owned()
            }
            Self::Io(e) if e.kind() == io::ErrorKind::ConnectionAborted => {
                "connection aborted".to_owned()
            }
            Self::Io(e) => format!("connection error: {e}"),
        }
    }
}

impl Connection {
    fn log(&self, decision: Decision, reason: &str) {
        let rec = Record::new(Protocol::Http, self.peer.to_string(), decision, reason);
        self.shared.log.log(&rec);
    }

    fn run(self) {
        let _ = self.stream.set_nodelay(true);
        let _ = self.stream.set_read_timeout(Some(POLL));
        let _ = self.stream.set_write_timeout(Some(POLL));
        let mut session = Session::new(HttpFiles::new(self.files.clone()), self.cfg);
        session.set_timeouts(self.timeouts());
        session.on_time(self.opened.elapsed());
        let mut tracker = Tracker::default();
        let mut inbuf = vec![0u8; READ_LEN];
        let mut outbuf = vec![0u8; 64 * 1024];
        let end = loop {
            if self.shared.stopping() {
                break Some(End::Shutdown);
            }
            if self.outlived() {
                break Some(End::Lifetime);
            }
            match (&self.stream).read(&mut inbuf) {
                Ok(0) => break None,
                Ok(n) => {
                    tracker.input(&inbuf[..n]);
                    match self.exchange(&mut session, &mut tracker, &inbuf[..n], &mut outbuf) {
                        Ok(true) => {}
                        Ok(false) => break None,
                        Err(e) => break Some(e),
                    }
                }
                Err(e) if stream_retry(&e) => {}
                Err(e) => break Some(End::Io(e)),
            }
            // The session has no clock. It is told the time after every read, one that brought
            // bytes too: a peer sending one byte per interval never leaves a read waiting.
            self.stamp(&mut session);
            session.on_time(self.opened.elapsed());
            match session.close_reason() {
                Some(CloseReason::IdleTimeout) => break Some(End::Idle),
                Some(CloseReason::HeadTimeout) => {
                    self.send_timeout(&mut session, &mut tracker, &mut outbuf);
                    break Some(End::SlowHead);
                }
                _ => {}
            }
        };
        if let Some(end) = &end {
            self.log(Decision::Dropped, &end.text());
        }
        // The lifetime cap can fall just after a complete reply, so it closes like an orderly end;
        // a slow head has just been answered 408.
        if matches!(end, None | Some(End::Lifetime | End::SlowHead)) {
            // Closed in stages (RFC 9112 section 9.6): a full close with input unread, or with
            // more still arriving, resets the connection and can destroy the reply in flight.
            let _ = self.stream.shutdown(std::net::Shutdown::Write);
            linger(&self.stream, || self.shared.stopping());
        }
        let _ = self.stream.shutdown(std::net::Shutdown::Both);
    }

    /// Give the session the time of day. It stamps `Date` when it queues a response head, which
    /// it may do inside `feed`, `on_time` or `poll_transmit`, so each of those is preceded by
    /// this.
    fn stamp(&self, session: &mut Session<HttpFiles>) {
        session.set_time(date_secs(&*self.clock));
    }

    /// The limits the session keeps: silence between requests closes without an answer, and a head
    /// not complete `idle_timeout` after its first byte is answered 408. The session's minimum
    /// rate is off, so `idle_timeout` is the only head limit. Its write and drain limits never
    /// act here: [`Self::write_all`] and [`linger`] bound those.
    fn timeouts(&self) -> Timeouts {
        let mut limits = Timeouts::default();
        limits.idle = Some(self.shared.limits.idle_timeout);
        limits.head = Some(self.shared.limits.idle_timeout);
        limits.min_head_rate = 0;
        limits
    }

    /// Send the session's 408. Each write gets one attempt of at most [`POLL`], not the stall
    /// limit of [`Self::write_all`]: a peer that has run out of time and is not reading either
    /// must not hold its slot for a second time limit.
    fn send_timeout(
        &self,
        session: &mut Session<HttpFiles>,
        tracker: &mut Tracker,
        outbuf: &mut [u8],
    ) {
        while session.has_output() {
            let Ok(n) = session.poll_transmit(outbuf) else {
                return;
            };
            if n == 0 {
                return;
            }
            for (decision, reason) in tracker.output(&outbuf[..n]) {
                self.log(decision, &reason);
            }
            if (&self.stream).write_all(&outbuf[..n]).is_err() {
                return;
            }
        }
    }

    /// Feed `data` to the session and write everything it yields. `Ok(false)` means the
    /// connection is to be closed in an orderly way.
    fn exchange(
        &self,
        session: &mut Session<HttpFiles>,
        tracker: &mut Tracker,
        data: &[u8],
        outbuf: &mut [u8],
    ) -> Result<bool, End> {
        let mut offset = 0;
        loop {
            self.stamp(session);
            let taken = session.feed(&data[offset..]);
            offset += taken;
            self.drain(session, tracker, outbuf)?;
            if session.should_close() {
                return Ok(false);
            }
            if offset >= data.len() {
                return Ok(true);
            }
            if taken == 0 && !session.has_output() {
                // Input the session will neither take nor answer: hostile; hang up.
                return Ok(false);
            }
        }
    }

    fn drain(
        &self,
        session: &mut Session<HttpFiles>,
        tracker: &mut Tracker,
        outbuf: &mut [u8],
    ) -> Result<(), End> {
        let started = Instant::now();
        while session.has_output() {
            if self.shared.stopping() {
                return Err(End::Shutdown);
            }
            if started.elapsed() > self.shared.limits.total_transfer_time {
                return Err(End::TotalTime);
            }
            // A pipelined request is answered from in here, maybe long after it was fed.
            self.stamp(session);
            let n = session.poll_transmit(outbuf).map_err(End::Io)?;
            if n == 0 {
                break;
            }
            for (decision, reason) in tracker.output(&outbuf[..n]) {
                self.log(decision, &reason);
            }
            self.write_all(&outbuf[..n])?;
        }
        Ok(())
    }

    fn outlived(&self) -> bool {
        self.opened.elapsed() > self.shared.limits.http_connection_time
    }

    /// `write_all` that notices shutdown, the lifetime cap and a peer that stopped reading.
    fn write_all(&self, mut data: &[u8]) -> Result<(), End> {
        let mut stalled = Instant::now();
        while !data.is_empty() {
            if self.outlived() {
                return Err(End::Lifetime);
            }
            match (&self.stream).write(data) {
                Ok(0) => return Err(End::Io(io::Error::from(io::ErrorKind::WriteZero))),
                Ok(n) => {
                    data = &data[n..];
                    stalled = Instant::now();
                }
                Err(e) if stream_retry(&e) => {
                    if self.shared.stopping() {
                        return Err(End::Shutdown);
                    }
                    if stalled.elapsed() > self.shared.limits.idle_timeout {
                        return Err(End::Idle);
                    }
                }
                Err(e) => return Err(End::Io(e)),
            }
        }
        Ok(())
    }
}

/// Request lines seen on the way in, matched with the responses seen on the way out, so each
/// response can be logged with the request that caused it. The session is opaque, so this reads
/// the same bytes the peer reads: a response is a head ending in a blank line, then
/// `Content-Length` bytes unless the request was HEAD.
///
/// It is bookkeeping for the log only. A response it cannot follow (an error answer to a HEAD
/// with a malformed head carries a body the session sends but this counts as absent) makes later
/// log lines of that connection less precise; it never changes what is sent.
#[derive(Default)]
pub(super) struct Tracker {
    line: Vec<u8>,
    at_request_line: bool,
    requests: VecDeque<String>,
    out_head: Vec<u8>,
    body_left: u64,
    lost: bool,
}

const MAX_LINE: usize = 200;
/// One read of the connection. It also bounds [`Tracker`]'s queue: every complete request is
/// answered before the next read, so at most one read's worth of request lines ever waits. The
/// queue must not be capped lower, or responses lose their request and `HEAD` is not known.
const READ_LEN: usize = 16 * 1024;
const MAX_HEAD: usize = 4096;

impl Tracker {
    pub(super) fn input(&mut self, data: &[u8]) {
        if self.requests.is_empty() && self.line.is_empty() {
            self.at_request_line = true;
        }
        for &b in data {
            if b != b'\n' {
                if self.line.len() < MAX_LINE {
                    self.line.push(b);
                }
                continue;
            }
            if self.line.last() == Some(&b'\r') {
                self.line.pop();
            }
            if self.line.is_empty() {
                self.at_request_line = true;
            } else if self.at_request_line {
                self.at_request_line = false;
                self.requests
                    .push_back(String::from_utf8_lossy(&self.line).into_owned());
            }
            self.line.clear();
        }
    }

    /// Consume response bytes; returns one `(decision, reason)` per response head completed.
    pub(super) fn output(&mut self, mut data: &[u8]) -> Vec<(Decision, String)> {
        let mut out = Vec::new();
        while !data.is_empty() && !self.lost {
            if self.body_left > 0 {
                let skip = usize::try_from(self.body_left)
                    .unwrap_or(usize::MAX)
                    .min(data.len());
                self.body_left -= skip as u64;
                data = &data[skip..];
                continue;
            }
            let b = data[0];
            data = &data[1..];
            self.out_head.push(b);
            if self.out_head.len() > MAX_HEAD {
                self.lost = true;
                out.push((
                    Decision::Dropped,
                    "response head too long to follow: later requests on this connection are \
                     not logged"
                        .to_owned(),
                ));
                break;
            }
            if self.out_head.ends_with(b"\r\n\r\n") {
                let head = std::mem::take(&mut self.out_head);
                out.push(self.response(&head));
            }
        }
        out
    }

    fn response(&mut self, head: &[u8]) -> (Decision, String) {
        let text = String::from_utf8_lossy(head);
        let mut lines = text.split("\r\n");
        let status: u16 = lines
            .next()
            .and_then(|l| l.split(' ').nth(1))
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);
        let length: u64 = lines
            .filter_map(|l| l.split_once(':'))
            .find(|(k, _)| k.eq_ignore_ascii_case("content-length"))
            .and_then(|(_, v)| v.trim().parse().ok())
            .unwrap_or(0);
        let request = self.requests.pop_front();
        let is_head = request.as_deref().is_some_and(|r| r.starts_with("HEAD "));
        self.body_left = if is_head { 0 } else { length };
        let decision = if (200..300).contains(&status) {
            Decision::Served
        } else {
            Decision::Refused
        };
        (
            decision,
            format!(
                "{} -> {status}",
                request.as_deref().unwrap_or("(no request line)")
            ),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A peer that never stops sending; counts what was taken from it.
    struct Endless(usize);

    impl Read for Endless {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.0 += buf.len();
            Ok(buf.len())
        }
    }

    #[test]
    fn linger_is_bounded_in_bytes_and_ends_on_stop() {
        let mut peer = Endless(0);
        linger(&mut peer, || false);
        assert_eq!(peer.0, LINGER_BYTES);
        let mut peer = Endless(0);
        linger(&mut peer, || true);
        assert_eq!(peer.0, 0);
    }

    #[test]
    fn a_response_the_tracker_cannot_follow_is_reported_once() {
        let mut tracker = Tracker::default();
        let lines = tracker.output(&[b'a'; MAX_HEAD + 1]);
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert!(lines[0].1.contains("not logged"), "{lines:?}");
        assert_eq!(tracker.output(b"HTTP/1.1 200 OK\r\n\r\n").len(), 0);
    }
}
