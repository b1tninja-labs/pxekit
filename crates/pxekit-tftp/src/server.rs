//! Sans-I/O server session: one read transfer.
//!
//! The caller owns sockets, timers and files. It allocates a fresh UDP port per request (that
//! port is the server's TID, RFC 1350 section 4) and routes every datagram from the client's
//! address and port to the matching session. The session never reads a clock or a file: it
//! returns [`ServerAction`]s and is fed [`ServerEvent`]s.
//!
//! Only RRQ is served; WRQ is refused with ERROR 2 (a boot server is read-only).
//! The caller must drop retransmitted RRQs for a client address that already has a session.
//!
//! Sending follows RFC 1350 for `windowsize` 1 and RFC 7440 section 4 otherwise: a window of
//! consecutive blocks is sent, then the sender waits. An ACK for a block inside the window
//! moves the window start to the block after it (RFC 7440 section 4, paragraphs 3-4); an ACK
//! for a block already acknowledged is ignored and never causes a retransmission, which is
//! what defeats the "Sorcerer's Apprentice" duplication (RFC 1350 front matter notes that
//! the May 1992 revision fixed it).

use std::net::SocketAddr;
use std::time::Duration;

use crate::block::{MAX_UNWRAPPED_BLOCK, Rollover, to_wire, unwrap_forward};
use crate::config::ServerConfig;
use crate::options::{Negotiated, negotiate_read};
use crate::packet::{DecodeError, ErrorCode, Mode, Options, Packet, Request};
use crate::provider::FileError;
use crate::sandbox::validate_name;

/// True when a datagram may be answered at `a`: a unicast address with a real port.
///
/// A reply to a broadcast, multicast or unspecified address, or to port 0, can only come from a
/// spoofed or broken source and would reach many hosts (or none) for one request.
pub(crate) fn is_replyable(a: &SocketAddr) -> bool {
    let ip = a.ip();
    a.port() != 0
        && !ip.is_unspecified()
        && !ip.is_multicast()
        && ip != std::net::Ipv4Addr::BROADCAST
}

/// How a session ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// The final block was acknowledged.
    Completed,
    /// The peer sent an ERROR.
    PeerError {
        /// Code from the peer.
        code: ErrorCode,
        /// Message from the peer (untrusted text).
        message: String,
    },
    /// Retries exhausted.
    TimedOut,
    /// The request was refused before any data moved.
    Refused(String),
    /// The transfer failed after it started.
    Failed(String),
    /// The caller cancelled it.
    Cancelled,
}

/// Input to a [`ServerSession`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServerEvent {
    /// A decoded datagram and the address and port it came from.
    Packet {
        /// Source address (the sender's TID).
        from: SocketAddr,
        /// The packet.
        packet: Packet,
    },
    /// A datagram that failed to decode.
    Malformed {
        /// Source address.
        from: SocketAddr,
        /// Why.
        error: DecodeError,
    },
    /// Result of [`ServerAction::Open`].
    FileOpened {
        /// File size in bytes.
        size: u64,
    },
    /// Result of [`ServerAction::Read`].
    ReadDone(Vec<u8>),
    /// Open or read failed.
    FileFailed(FileError),
    /// The timer set by [`ServerAction::SetTimer`] fired. Stale firings are harmless.
    Timeout,
    /// Stop now.
    Cancel,
}

/// Output of a [`ServerSession`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServerAction {
    /// Send `packet` from the session's own port to `to`.
    Send {
        /// Destination.
        to: SocketAddr,
        /// Packet to encode and send.
        packet: Packet,
    },
    /// Replace any pending timer with one that fires after this long.
    SetTimer(Duration),
    /// Open the (lexically validated) name; answer with `FileOpened` or `FileFailed`.
    Open {
        /// `/`-separated relative name.
        name: String,
    },
    /// Read `len` bytes at `offset`; answer with `ReadDone` (exactly `len` bytes) or `FileFailed`.
    Read {
        /// File offset.
        offset: u64,
        /// Bytes wanted.
        len: usize,
    },
    /// The session is over; release its port and file.
    Finish(Outcome),
}

#[derive(Debug)]
enum State {
    Opening,
    AwaitOackAck,
    Reading { first: u64, last: u64, len: usize },
    AwaitAck,
    Done,
}

/// One read transfer.
#[derive(Debug)]
pub struct ServerSession {
    cfg: ServerConfig,
    peer: SocketAddr,
    request: Option<Request>,
    state: State,
    neg: Option<Negotiated>,
    size: u64,
    total_blocks: u64,
    /// Highest cumulatively acknowledged logical block (0 before the first).
    acked: u64,
    window_first: u64,
    window_last: u64,
    window: Vec<Vec<u8>>,
    retries: u32,
}

impl ServerSession {
    /// Begin a session for the first packet received from `peer` on the listening port.
    #[must_use]
    pub fn start(cfg: ServerConfig, peer: SocketAddr, first: Packet) -> (Self, Vec<ServerAction>) {
        let mut s = Self {
            cfg,
            peer,
            request: None,
            state: State::Done,
            neg: None,
            size: 0,
            total_blocks: 0,
            acked: 0,
            window_first: 0,
            window_last: 0,
            window: Vec::new(),
            retries: 0,
        };
        let mut acts = Vec::new();
        if is_replyable(&peer) {
            s.begin(first, &mut acts);
        } else {
            acts.push(ServerAction::Finish(Outcome::Refused(
                "unusable source address".into(),
            )));
        }
        (s, acts)
    }

    /// True once `Finish` has been returned.
    #[must_use]
    pub fn is_done(&self) -> bool {
        matches!(self.state, State::Done)
    }

    /// Negotiated parameters, once the file is open.
    #[must_use]
    pub fn negotiated(&self) -> Option<&Negotiated> {
        self.neg.as_ref()
    }

    /// The client address this session is bound to.
    #[must_use]
    pub fn peer(&self) -> SocketAddr {
        self.peer
    }

    fn send(&self, acts: &mut Vec<ServerAction>, packet: Packet) {
        acts.push(ServerAction::Send {
            to: self.peer,
            packet,
        });
    }

    fn end(&mut self, acts: &mut Vec<ServerAction>, outcome: Outcome) {
        self.state = State::Done;
        self.window.clear();
        acts.push(ServerAction::Finish(outcome));
    }

    fn refuse(&mut self, acts: &mut Vec<ServerAction>, code: ErrorCode, msg: &str, started: bool) {
        self.send(acts, Packet::error(code, msg));
        let outcome = if started {
            Outcome::Failed(msg.to_owned())
        } else {
            Outcome::Refused(msg.to_owned())
        };
        self.end(acts, outcome);
    }

    fn begin(&mut self, first: Packet, acts: &mut Vec<ServerAction>) {
        match first {
            Packet::Wrq(_) => self.refuse(
                acts,
                ErrorCode::AccessViolation,
                "write not permitted",
                false,
            ),
            Packet::Rrq(req) => {
                // RFC 1350 section 5: octet is the only mode a boot server needs. netascii
                // and mail (RFC 1350: mail "must begin with a WRQ") are refused with 4.
                if req.mode != Mode::Octet {
                    self.refuse(
                        acts,
                        ErrorCode::IllegalOperation,
                        "only octet mode is supported",
                        false,
                    );
                    return;
                }
                if validate_name(&req.filename, self.cfg.max_name_len).is_err() {
                    self.refuse(acts, ErrorCode::AccessViolation, "access violation", false);
                    return;
                }
                acts.push(ServerAction::Open {
                    name: req.filename.clone(),
                });
                self.request = Some(req);
                self.state = State::Opening;
            }
            _ => self.refuse(
                acts,
                ErrorCode::IllegalOperation,
                "expected a read request",
                false,
            ),
        }
    }

    /// Feed one event; returns what the caller must do.
    pub fn handle(&mut self, event: ServerEvent) -> Vec<ServerAction> {
        let mut acts = Vec::new();
        if self.is_done() {
            return acts;
        }
        match event {
            ServerEvent::Packet { from, packet } => {
                if from == self.peer {
                    self.on_packet(packet, &mut acts);
                } else if is_replyable(&from) && !matches!(packet, Packet::Error { .. }) {
                    // RFC 1350 section 4: answer a wrong TID with an error "while not
                    // disturbing the transfer". An ERROR is never answered (section 7: not
                    // acknowledged or retransmitted); answering one would let two sessions
                    // bounce errors at each other for ever.
                    acts.push(ServerAction::Send {
                        to: from,
                        packet: Packet::error(ErrorCode::UnknownTid, "unknown transfer ID"),
                    });
                }
            }
            ServerEvent::Malformed { from, error } => {
                if is_replyable(&from) {
                    acts.push(ServerAction::Send {
                        to: from,
                        packet: error.to_error_packet(),
                    });
                }
                if from == self.peer {
                    self.end(&mut acts, Outcome::Failed(error.to_string()));
                }
            }
            ServerEvent::FileOpened { size } => self.on_opened(size, &mut acts),
            ServerEvent::ReadDone(data) => self.on_read(&data, &mut acts),
            ServerEvent::FileFailed(e) => {
                if matches!(self.state, State::Opening | State::Reading { .. }) {
                    let started = matches!(self.state, State::Reading { .. });
                    let (code, msg) = match e {
                        FileError::NotFound => (ErrorCode::FileNotFound, "file not found".into()),
                        FileError::AccessDenied => {
                            (ErrorCode::AccessViolation, "access violation".into())
                        }
                        FileError::Other(m) => (ErrorCode::NotDefined, m),
                    };
                    self.refuse(&mut acts, code, &msg, started);
                }
            }
            ServerEvent::Timeout => self.on_timeout(&mut acts),
            ServerEvent::Cancel => {
                self.send(
                    &mut acts,
                    Packet::error(ErrorCode::NotDefined, "server shutting down"),
                );
                self.end(&mut acts, Outcome::Cancelled);
            }
        }
        acts
    }

    fn on_packet(&mut self, packet: Packet, acts: &mut Vec<ServerAction>) {
        match packet {
            Packet::Error { code, message } => {
                self.end(acts, Outcome::PeerError { code, message });
            }
            Packet::Ack { block } => self.on_ack(block, acts),
            // A retransmitted request that reached this session: already being served.
            Packet::Rrq(_) | Packet::Wrq(_) => {}
            Packet::Data { .. } | Packet::Oack(_) => {
                self.refuse(
                    acts,
                    ErrorCode::IllegalOperation,
                    "unexpected packet",
                    !matches!(self.state, State::Opening),
                );
            }
        }
    }

    fn on_opened(&mut self, size: u64, acts: &mut Vec<ServerAction>) {
        if !matches!(self.state, State::Opening) {
            return;
        }
        if size > self.cfg.max_file_size {
            self.refuse(acts, ErrorCode::DiskFull, "file exceeds size limit", false);
            return;
        }
        let Some(req) = self.request.take() else {
            return;
        };
        let neg = negotiate_read(&self.cfg, &req.options, size);
        let blk = u64::from(neg.blksize);
        // RFC 2348 (Blocksize Option Specification): a file that is an exact multiple of the
        // block size is ended by an extra empty block, hence the +1.
        let total = size / blk + 1;
        if self.cfg.rollover == Rollover::Refuse && total > MAX_UNWRAPPED_BLOCK {
            self.refuse(
                acts,
                ErrorCode::DiskFull,
                "file needs more than 65535 blocks; request a larger blksize",
                false,
            );
            return;
        }
        self.size = size;
        self.total_blocks = total;
        let oack = neg.oack.clone();
        self.neg = Some(neg);
        if oack.is_empty() {
            self.request_read(acts);
        } else {
            self.state = State::AwaitOackAck;
            self.send(acts, Packet::Oack(oack));
            self.arm(acts);
        }
    }

    fn arm(&self, acts: &mut Vec<ServerAction>) {
        if let Some(n) = &self.neg {
            acts.push(ServerAction::SetTimer(n.timeout));
        }
    }

    fn request_read(&mut self, acts: &mut Vec<ServerAction>) {
        let Some(neg) = &self.neg else { return };
        let blk = u64::from(neg.blksize);
        let first = self.acked + 1;
        let last = (self.acked + u64::from(neg.windowsize)).min(self.total_blocks);
        let offset = (first - 1) * blk;
        let end = self.size.min(last.saturating_mul(blk));
        let len = usize::try_from(end - offset).unwrap_or(usize::MAX);
        self.state = State::Reading { first, last, len };
        acts.push(ServerAction::Read { offset, len });
    }

    fn on_read(&mut self, data: &[u8], acts: &mut Vec<ServerAction>) {
        let State::Reading { first, last, len } = self.state else {
            return;
        };
        if data.len() != len {
            self.refuse(
                acts,
                ErrorCode::NotDefined,
                "file changed during transfer",
                true,
            );
            return;
        }
        let blk = self.neg.as_ref().map_or(512, |n| usize::from(n.blksize));
        let count = usize::try_from(last - first + 1).unwrap_or(0);
        self.window = (0..count)
            .map(|i| {
                let s = (i * blk).min(data.len());
                let e = ((i + 1) * blk).min(data.len());
                data[s..e].to_vec()
            })
            .collect();
        self.window_first = first;
        self.window_last = last;
        self.state = State::AwaitAck;
        self.send_window(acts);
    }

    fn send_window(&self, acts: &mut Vec<ServerAction>) {
        for (i, b) in self.window.iter().enumerate() {
            self.send(
                acts,
                Packet::Data {
                    block: to_wire(self.window_first + i as u64),
                    data: b.clone(),
                },
            );
        }
        self.arm(acts);
    }

    fn on_ack(&mut self, wire: u16, acts: &mut Vec<ServerAction>) {
        match self.state {
            State::AwaitOackAck => {
                // RFC 2347: a read transfer's OACK is confirmed by "an ACK (with the data
                // block number set to 0)".
                if wire == 0 {
                    self.retries = 0;
                    self.request_read(acts);
                }
            }
            State::AwaitAck => {
                let l = unwrap_forward(self.acked, wire);
                // l == acked: duplicate ACK, ignored (no retransmission: Sorcerer's Apprentice).
                // l > window_last: ACK for a block never sent, ignored.
                if l > self.acked && l <= self.window_last {
                    self.acked = l;
                    self.retries = 0;
                    if self.acked == self.total_blocks {
                        self.end(acts, Outcome::Completed);
                    } else {
                        self.request_read(acts);
                    }
                }
            }
            _ => {}
        }
    }

    fn on_timeout(&mut self, acts: &mut Vec<ServerAction>) {
        match self.state {
            State::AwaitOackAck | State::AwaitAck => {
                self.retries += 1;
                if self.retries > self.cfg.max_retries {
                    self.end(acts, Outcome::TimedOut);
                } else if matches!(self.state, State::AwaitAck) {
                    self.send_window(acts);
                } else if let Some(n) = &self.neg {
                    let oack: Options = n.oack.clone();
                    self.send(acts, Packet::Oack(oack));
                    self.arm(acts);
                }
            }
            _ => {}
        }
    }
}
