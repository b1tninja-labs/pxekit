//! Sans-I/O client session: fetch one file (RRQ).
//!
//! Used to test the server and to fetch from other servers. The caller sends the RRQ to the
//! server's well-known port (69), then every datagram that arrives for this session's local
//! port is fed in. The client locks on to the source address and port of the server's first
//! reply (RFC 1350 section 4: "the response ... uses a TID chosen by the server") and answers
//! packets from any other source with ERROR 5 without disturbing the transfer.
//!
//! The client dallies after the last block (RFC 1350 section 6: "dallying is encouraged"): it
//! waits one timeout interval and re-acknowledges a retransmitted final block.

use std::net::SocketAddr;
use std::time::Duration;

use crate::block::{MAX_UNWRAPPED_BLOCK, Rollover, to_wire};
use crate::config::ClientConfig;
use crate::options::parse_decimal;
use crate::packet::{
    DEFAULT_BLKSIZE, DecodeError, ErrorCode, MIN_BLKSIZE, Mode, Options, Packet, Request,
};
use crate::server::{Outcome, is_replyable};

/// Input to a [`ClientSession`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClientEvent {
    /// A decoded datagram and its source.
    Packet {
        /// Source address.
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
    /// The timer fired.
    Timeout,
    /// Stop now.
    Cancel,
}

/// Output of a [`ClientSession`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClientAction {
    /// Send a packet.
    Send {
        /// Destination.
        to: SocketAddr,
        /// Packet.
        packet: Packet,
    },
    /// Replace any pending timer.
    SetTimer(Duration),
    /// The next bytes of the file, in order, exactly once.
    Deliver {
        /// Offset of `data` within the file.
        offset: u64,
        /// Bytes.
        data: Vec<u8>,
    },
    /// The session is over.
    Finish(Outcome),
}

#[derive(Debug, PartialEq, Eq)]
enum State {
    AwaitFirst,
    Receiving,
    Dally,
    Done,
}

/// One read transfer, client side.
#[derive(Debug)]
pub struct ClientSession {
    cfg: ClientConfig,
    server: SocketAddr,
    peer: Option<SocketAddr>,
    requested: Options,
    state: State,
    blksize: u16,
    windowsize: u16,
    timeout: Duration,
    tsize: Option<u64>,
    /// Next expected logical block (1-based).
    next: u64,
    offset: u64,
    since_ack: u16,
    suppress: bool,
    retries: u32,
    last_tx: Packet,
}

impl ClientSession {
    /// Start a fetch from `server` (its well-known address, normally port 69).
    #[must_use]
    pub fn start(cfg: ClientConfig, server: SocketAddr) -> (Self, Vec<ClientAction>) {
        let mut requested = Options::new();
        if let Some(b) = cfg.blksize {
            requested.push("blksize", b.to_string());
        }
        if let Some(w) = cfg.windowsize {
            requested.push("windowsize", w.to_string());
        }
        if let Some(t) = cfg.timeout_secs {
            requested.push("timeout", t.to_string());
        }
        if cfg.request_tsize {
            requested.push("tsize", "0");
        }
        let rrq = Packet::Rrq(Request {
            filename: cfg.filename.clone(),
            mode: Mode::Octet,
            options: requested.clone(),
        });
        let timeout = cfg.timeout;
        let s = Self {
            server,
            peer: None,
            requested,
            state: State::AwaitFirst,
            blksize: DEFAULT_BLKSIZE,
            windowsize: 1,
            timeout,
            tsize: None,
            next: 1,
            offset: 0,
            since_ack: 0,
            suppress: false,
            retries: 0,
            last_tx: rrq.clone(),
            cfg,
        };
        let acts = vec![
            ClientAction::Send {
                to: server,
                packet: rrq,
            },
            ClientAction::SetTimer(timeout),
        ];
        (s, acts)
    }

    /// True once `Finish` has been returned.
    #[must_use]
    pub fn is_done(&self) -> bool {
        self.state == State::Done
    }

    /// File size announced by the server through `tsize`, if any.
    #[must_use]
    pub fn announced_size(&self) -> Option<u64> {
        self.tsize
    }

    /// Negotiated block size.
    #[must_use]
    pub fn blksize(&self) -> u16 {
        self.blksize
    }

    /// Negotiated window size.
    #[must_use]
    pub fn windowsize(&self) -> u16 {
        self.windowsize
    }

    fn dest(&self) -> SocketAddr {
        self.peer.unwrap_or(self.server)
    }

    fn end(&mut self, acts: &mut Vec<ClientAction>, outcome: Outcome) {
        self.state = State::Done;
        acts.push(ClientAction::Finish(outcome));
    }

    fn abort(&mut self, acts: &mut Vec<ClientAction>, code: ErrorCode, msg: &str) {
        acts.push(ClientAction::Send {
            to: self.dest(),
            packet: Packet::error(code, msg),
        });
        self.end(acts, Outcome::Failed(msg.to_owned()));
    }

    fn tx(&mut self, acts: &mut Vec<ClientAction>, packet: Packet) {
        self.last_tx = packet.clone();
        acts.push(ClientAction::Send {
            to: self.dest(),
            packet,
        });
        acts.push(ClientAction::SetTimer(self.timeout));
    }

    /// Feed one event.
    pub fn handle(&mut self, event: ClientEvent) -> Vec<ClientAction> {
        let mut acts = Vec::new();
        if self.is_done() {
            return acts;
        }
        match event {
            ClientEvent::Packet { from, packet } => self.on_packet(from, packet, &mut acts),
            ClientEvent::Malformed { from, error } => {
                if Some(from) == self.peer {
                    self.abort(&mut acts, ErrorCode::IllegalOperation, &error.to_string());
                }
            }
            ClientEvent::Timeout => self.on_timeout(&mut acts),
            ClientEvent::Cancel => {
                if self.state == State::Dally {
                    self.end(&mut acts, Outcome::Completed);
                } else {
                    self.abort(&mut acts, ErrorCode::NotDefined, "cancelled");
                    if let Some(ClientAction::Finish(o)) = acts.last_mut() {
                        *o = Outcome::Cancelled;
                    }
                }
            }
        }
        acts
    }

    fn on_timeout(&mut self, acts: &mut Vec<ClientAction>) {
        if self.state == State::Dally {
            self.end(acts, Outcome::Completed);
            return;
        }
        self.retries += 1;
        if self.retries > self.cfg.max_retries {
            self.end(acts, Outcome::TimedOut);
            return;
        }
        self.suppress = false;
        let p = self.last_tx.clone();
        let to = if matches!(p, Packet::Rrq(_)) {
            self.server
        } else {
            self.dest()
        };
        acts.push(ClientAction::Send { to, packet: p });
        acts.push(ClientAction::SetTimer(self.timeout));
    }

    fn on_packet(&mut self, from: SocketAddr, packet: Packet, acts: &mut Vec<ClientAction>) {
        match self.peer {
            None => {
                if from.ip() != self.server.ip() {
                    return;
                }
                match &packet {
                    Packet::Data { block: 1, .. } | Packet::Oack(_) | Packet::Error { .. } => {
                        self.peer = Some(from);
                    }
                    _ => return,
                }
            }
            Some(p) if p != from => {
                // Never answer an ERROR (RFC 1350 section 7) or an unusable source.
                if is_replyable(&from) && !matches!(packet, Packet::Error { .. }) {
                    acts.push(ClientAction::Send {
                        to: from,
                        packet: Packet::error(ErrorCode::UnknownTid, "unknown transfer ID"),
                    });
                }
                return;
            }
            Some(_) => {}
        }
        match packet {
            Packet::Error { code, message } => {
                let o = if self.state == State::Dally {
                    Outcome::Completed
                } else {
                    Outcome::PeerError { code, message }
                };
                self.end(acts, o);
            }
            Packet::Oack(opts) => self.on_oack(&opts, acts),
            Packet::Data { block, data } => self.on_data(block, data, acts),
            Packet::Rrq(_) | Packet::Wrq(_) | Packet::Ack { .. } => {
                if self.state != State::Dally {
                    self.abort(acts, ErrorCode::IllegalOperation, "unexpected packet");
                }
            }
        }
    }

    fn on_oack(&mut self, opts: &Options, acts: &mut Vec<ClientAction>) {
        match self.state {
            State::AwaitFirst => {}
            State::Receiving if self.next == 1 => {
                // Retransmitted OACK: our ACK 0 was lost.
                let p = Packet::Ack { block: 0 };
                self.tx(acts, p);
                return;
            }
            _ => return,
        }
        for (name, value) in opts.iter() {
            // RFC 2347: an OACK carrying an unrequested option is answered with error 8.
            let Some(req) = self.requested.get(name) else {
                self.abort(acts, ErrorCode::OptionNegotiation, "unrequested option");
                return;
            };
            let (Some(v), Some(r)) = (parse_decimal(value), parse_decimal(req)) else {
                self.abort(acts, ErrorCode::OptionNegotiation, "bad option value");
                return;
            };
            let ok = match name {
                // RFC 2348: "less than or equal to the value specified by the client".
                "blksize" => (u64::from(MIN_BLKSIZE)..=r).contains(&v),
                // RFC 7440 section 3: "less than or equal to the value specified by the client".
                "windowsize" => (1..=r).contains(&v),
                // RFC 2349: "must match the value specified by the client".
                "timeout" => v == r,
                "tsize" => true,
                _ => false,
            };
            if !ok {
                self.abort(
                    acts,
                    ErrorCode::OptionNegotiation,
                    "unacceptable option value",
                );
                return;
            }
            match name {
                "blksize" => self.blksize = u16::try_from(v).unwrap_or(DEFAULT_BLKSIZE),
                "windowsize" => self.windowsize = u16::try_from(v).unwrap_or(1),
                "timeout" => self.timeout = Duration::from_secs(v),
                _ => {
                    // RFC 2349: a file too large for the client is refused with error 3.
                    if v > self.cfg.max_file_size {
                        self.abort(acts, ErrorCode::DiskFull, "file too large");
                        return;
                    }
                    self.tsize = Some(v);
                }
            }
        }
        self.state = State::Receiving;
        self.retries = 0;
        self.tx(acts, Packet::Ack { block: 0 });
    }

    fn on_data(&mut self, block: u16, data: Vec<u8>, acts: &mut Vec<ClientAction>) {
        if self.state == State::Dally {
            // The final ACK was lost and the sender retransmitted: acknowledge again.
            let p = self.last_tx.clone();
            self.tx(acts, p);
            return;
        }
        if self.state == State::AwaitFirst {
            self.state = State::Receiving;
        }
        if data.len() > usize::from(self.blksize) {
            self.abort(
                acts,
                ErrorCode::IllegalOperation,
                "block larger than blksize",
            );
            return;
        }
        let expected = to_wire(self.next);
        let d = block.wrapping_sub(expected);
        if d == 0 {
            self.accept(block, data, acts);
        } else {
            // Either a block beyond the next expected one (RFC 7440 section 4: on a sequence
            // error the receiver "SHOULD notify the DSND by sending an ACK corresponding to
            // the last data block correctly received"), or a duplicate of a block already
            // received, meaning our ACK was probably lost. Both are answered with an ACK for
            // the last in-order block, once per burst (see `suppress`). A duplicate seen
            // while a partly filled window is still open is ignored: acknowledging a block
            // in mid-window would make the sender restart its window needlessly.
            if d < self.windowsize || self.since_ack == 0 {
                self.dup_ack(acts);
            }
        }
    }

    fn dup_ack(&mut self, acts: &mut Vec<ClientAction>) {
        if self.suppress {
            return;
        }
        self.suppress = true;
        let p = Packet::Ack {
            block: to_wire(self.next - 1),
        };
        self.tx(acts, p);
    }

    fn accept(&mut self, block: u16, data: Vec<u8>, acts: &mut Vec<ClientAction>) {
        if self.cfg.rollover == Rollover::Refuse && self.next > MAX_UNWRAPPED_BLOCK {
            self.abort(acts, ErrorCode::DiskFull, "block number would wrap");
            return;
        }
        let len = data.len() as u64;
        if self.offset.saturating_add(len) > self.cfg.max_file_size {
            self.abort(acts, ErrorCode::DiskFull, "file exceeds size limit");
            return;
        }
        let fin = data.len() < usize::from(self.blksize);
        if !data.is_empty() {
            acts.push(ClientAction::Deliver {
                offset: self.offset,
                data,
            });
        }
        self.offset += len;
        self.next += 1;
        self.since_ack += 1;
        self.suppress = false;
        self.retries = 0;
        if fin {
            self.state = State::Dally;
            self.tx(acts, Packet::Ack { block });
        } else if self.since_ack >= self.windowsize {
            self.since_ack = 0;
            self.tx(acts, Packet::Ack { block });
        } else {
            acts.push(ClientAction::SetTimer(self.timeout));
        }
    }
}
