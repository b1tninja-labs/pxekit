//! Convert a classic pcap or pcapng capture of one lab exchange into a [`Fixture`].
//!
//! Scope: Ethernet frames carrying IPv4 (optionally one 802.1Q tag), UDP or TCP. Everything
//! else is skipped and counted. A capture whose packets were cut short (a snap length smaller
//! than the frame, which is pktmon's default of 128 bytes) is refused rather than converted
//! into a fixture with silently truncated payloads.

use std::collections::HashSet;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use crate::limits::{MAX_PACKET_LEN, MAX_PACKETS};
use crate::model::{Direction, Fixture, Meta, Packet, Proto};

/// Largest capture file accepted.
pub const MAX_CAPTURE_BYTES: usize = 64 * 1024 * 1024;
/// Most capture records examined, kept or not.
pub const MAX_RECORDS: usize = 1_000_000;

/// What to do with a capture.
#[derive(Debug, Clone)]
pub struct ConvertOptions {
    /// The guest's MAC: frames from it are client to server, frames to it (or broadcast
    /// from anyone else) are server to client.
    pub client_mac: [u8; 6],
    /// Metadata for the fixture (provenance, host build, and so on).
    pub meta: Meta,
}

/// What the converter left out.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ConvertReport {
    /// Records skipped: not IPv4 UDP/TCP, fragments, empty payloads, other stations, IPv4 or UDP
    /// lengths larger than the bytes captured.
    pub skipped: usize,
}

/// Why a capture could not be converted.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ConvertError {
    /// Larger than [`MAX_CAPTURE_BYTES`].
    TooLarge,
    /// Not pcap and not pcapng.
    NotACapture,
    /// A block or record runs past the end of the file or has an impossible length.
    Malformed,
    /// A link type other than Ethernet (1).
    UnsupportedLinkType(u32),
    /// A record's captured length is less than its original length.
    SnapLengthTruncated,
    /// More than [`MAX_RECORDS`] records, or more kept packets than [`MAX_PACKETS`].
    TooMany,
    /// Nothing usable was found.
    NoUsablePackets,
}

impl fmt::Display for ConvertError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooLarge => write!(f, "capture is too large"),
            Self::NotACapture => write!(f, "not a pcap or pcapng file"),
            Self::Malformed => write!(f, "malformed capture"),
            Self::UnsupportedLinkType(t) => {
                write!(f, "unsupported link type {t}, need Ethernet (1)")
            }
            Self::SnapLengthTruncated => write!(
                f,
                "a packet was captured short of its full length; recapture with the whole packet (pktmon: --pkt-size 0)"
            ),
            Self::TooMany => write!(f, "too many records"),
            Self::NoUsablePackets => write!(f, "no usable IPv4 UDP or TCP packets"),
        }
    }
}

impl std::error::Error for ConvertError {}

struct Rec<'a> {
    ts_ns: u128,
    frame: &'a [u8],
}

#[derive(Clone, Copy)]
struct Endian(bool); // true = little

impl Endian {
    fn u16(self, b: &[u8], at: usize) -> Option<u16> {
        let a: [u8; 2] = b.get(at..at.checked_add(2)?)?.try_into().ok()?;
        Some(if self.0 {
            u16::from_le_bytes(a)
        } else {
            u16::from_be_bytes(a)
        })
    }
    fn u32(self, b: &[u8], at: usize) -> Option<u32> {
        let a: [u8; 4] = b.get(at..at.checked_add(4)?)?.try_into().ok()?;
        Some(if self.0 {
            u32::from_le_bytes(a)
        } else {
            u32::from_be_bytes(a)
        })
    }
}

fn read_pcap(input: &[u8]) -> Result<Vec<Rec<'_>>, ConvertError> {
    let magic = input.get(..4).ok_or(ConvertError::NotACapture)?;
    let (e, nanos) = match magic {
        [0xd4, 0xc3, 0xb2, 0xa1] => (Endian(true), false),
        [0xa1, 0xb2, 0xc3, 0xd4] => (Endian(false), false),
        [0x4d, 0x3c, 0xb2, 0xa1] => (Endian(true), true),
        [0xa1, 0xb2, 0x3c, 0x4d] => (Endian(false), true),
        _ => return Err(ConvertError::NotACapture),
    };
    let link = e.u32(input, 20).ok_or(ConvertError::Malformed)?;
    if link != 1 {
        return Err(ConvertError::UnsupportedLinkType(link));
    }
    let mut at = 24usize;
    let mut out = Vec::new();
    while at < input.len() {
        if out.len() >= MAX_RECORDS {
            return Err(ConvertError::TooMany);
        }
        let sec = e.u32(input, at).ok_or(ConvertError::Malformed)?;
        let frac = e.u32(input, at + 4).ok_or(ConvertError::Malformed)?;
        let incl = e.u32(input, at + 8).ok_or(ConvertError::Malformed)? as usize;
        let orig = e.u32(input, at + 12).ok_or(ConvertError::Malformed)? as usize;
        if incl < orig {
            return Err(ConvertError::SnapLengthTruncated);
        }
        let start = at + 16;
        let end = start.checked_add(incl).ok_or(ConvertError::Malformed)?;
        let frame = input.get(start..end).ok_or(ConvertError::Malformed)?;
        let sub = if nanos {
            u128::from(frac)
        } else {
            u128::from(frac) * 1000
        };
        out.push(Rec {
            ts_ns: u128::from(sec) * 1_000_000_000 + sub,
            frame,
        });
        at = end;
    }
    Ok(out)
}

fn ticks_to_ns(ticks: u64, tsresol: u8) -> u128 {
    let t = u128::from(ticks);
    if tsresol & 0x80 == 0 {
        let n = u32::from(tsresol & 0x7f);
        if n <= 9 {
            t * 10u128.pow(9 - n)
        } else {
            t / 10u128.pow((n - 9).min(30))
        }
    } else {
        let n = u32::from(tsresol & 0x7f).min(100);
        (t * 1_000_000_000) >> n
    }
}

fn read_pcapng(input: &[u8]) -> Result<Vec<Rec<'_>>, ConvertError> {
    let mut at = 0usize;
    let mut e = Endian(true);
    let mut ifaces: Vec<(u32, u8)> = Vec::new();
    let mut out = Vec::new();
    let mut seen_shb = false;
    while at < input.len() {
        // The block type of a section header reads the same in both byte orders.
        let is_shb = input.get(at..at + 4) == Some(&[0x0a, 0x0d, 0x0d, 0x0a]);
        if is_shb {
            let bom = input.get(at + 8..at + 12).ok_or(ConvertError::Malformed)?;
            e = match bom {
                [0x4d, 0x3c, 0x2b, 0x1a] => Endian(true),
                [0x1a, 0x2b, 0x3c, 0x4d] => Endian(false),
                _ => return Err(ConvertError::Malformed),
            };
            ifaces.clear();
            seen_shb = true;
        } else if !seen_shb {
            return Err(ConvertError::NotACapture);
        }
        let btype = e.u32(input, at).ok_or(ConvertError::Malformed)?;
        let blen = e.u32(input, at + 4).ok_or(ConvertError::Malformed)? as usize;
        if blen < 12 || blen % 4 != 0 {
            return Err(ConvertError::Malformed);
        }
        let end = at.checked_add(blen).ok_or(ConvertError::Malformed)?;
        let block = input.get(at..end).ok_or(ConvertError::Malformed)?;
        let body = &block[8..blen - 4];
        match btype {
            1 => {
                let link = u32::from(e.u16(body, 0).ok_or(ConvertError::Malformed)?);
                let mut tsresol = 6u8;
                let mut o = 8usize;
                while o + 4 <= body.len() {
                    let code = e.u16(body, o).ok_or(ConvertError::Malformed)?;
                    let len = usize::from(e.u16(body, o + 2).ok_or(ConvertError::Malformed)?);
                    if code == 0 {
                        break;
                    }
                    if code == 9 && len == 1 {
                        tsresol = *body.get(o + 4).ok_or(ConvertError::Malformed)?;
                    }
                    o += 4 + len.div_ceil(4) * 4;
                }
                if ifaces.len() >= 4096 {
                    return Err(ConvertError::TooMany);
                }
                ifaces.push((link, tsresol));
            }
            6 => {
                if out.len() >= MAX_RECORDS {
                    return Err(ConvertError::TooMany);
                }
                let id = e.u32(body, 0).ok_or(ConvertError::Malformed)? as usize;
                let hi = e.u32(body, 4).ok_or(ConvertError::Malformed)?;
                let lo = e.u32(body, 8).ok_or(ConvertError::Malformed)?;
                let cap = e.u32(body, 12).ok_or(ConvertError::Malformed)? as usize;
                let orig = e.u32(body, 16).ok_or(ConvertError::Malformed)? as usize;
                let (link, tsresol) = *ifaces.get(id).ok_or(ConvertError::Malformed)?;
                if link != 1 {
                    return Err(ConvertError::UnsupportedLinkType(link));
                }
                if cap < orig {
                    return Err(ConvertError::SnapLengthTruncated);
                }
                let frame = body
                    .get(20..20usize.saturating_add(cap))
                    .ok_or(ConvertError::Malformed)?;
                let ticks = (u64::from(hi) << 32) | u64::from(lo);
                out.push(Rec {
                    ts_ns: ticks_to_ns(ticks, tsresol),
                    frame,
                });
            }
            _ => {}
        }
        at = end;
    }
    if !seen_shb {
        return Err(ConvertError::NotACapture);
    }
    Ok(out)
}

struct Parsed<'a> {
    src: SocketAddr,
    dst: SocketAddr,
    udp: bool,
    payload: &'a [u8],
    src_mac: [u8; 6],
    dst_mac: [u8; 6],
}

fn parse_frame(f: &[u8]) -> Option<Parsed<'_>> {
    let dst_mac: [u8; 6] = f.get(0..6)?.try_into().ok()?;
    let src_mac: [u8; 6] = f.get(6..12)?.try_into().ok()?;
    let mut off = 12;
    let mut ethertype = u16::from_be_bytes([*f.get(off)?, *f.get(off + 1)?]);
    off += 2;
    if ethertype == 0x8100 {
        ethertype = u16::from_be_bytes([*f.get(off + 2)?, *f.get(off + 3)?]);
        off += 4;
    }
    if ethertype != 0x0800 {
        return None;
    }
    let ip = f.get(off..)?;
    let vihl = *ip.first()?;
    let ihl = usize::from(vihl & 0x0f) * 4;
    if vihl >> 4 != 4 || ihl < 20 {
        return None;
    }
    let total = usize::from(u16::from_be_bytes([*ip.get(2)?, *ip.get(3)?]));
    let frag = u16::from_be_bytes([*ip.get(6)?, *ip.get(7)?]);
    if frag & 0x3fff != 0 || total < ihl || total > ip.len() {
        return None;
    }
    let proto = *ip.get(9)?;
    let sip = Ipv4Addr::new(*ip.get(12)?, *ip.get(13)?, *ip.get(14)?, *ip.get(15)?);
    let dip = Ipv4Addr::new(*ip.get(16)?, *ip.get(17)?, *ip.get(18)?, *ip.get(19)?);
    let l4 = ip.get(ihl..total)?;
    let sp = u16::from_be_bytes([*l4.first()?, *l4.get(1)?]);
    let dp = u16::from_be_bytes([*l4.get(2)?, *l4.get(3)?]);
    let (udp, payload) = match proto {
        17 => {
            let ulen = usize::from(u16::from_be_bytes([*l4.get(4)?, *l4.get(5)?]));
            if ulen < 8 {
                return None;
            }
            (true, l4.get(8..ulen)?)
        }
        6 => {
            let hl = usize::from(*l4.get(12)? >> 4) * 4;
            if hl < 20 {
                return None;
            }
            (false, l4.get(hl..)?)
        }
        _ => return None,
    };
    if payload.is_empty() || payload.len() > MAX_PACKET_LEN {
        return None;
    }
    Some(Parsed {
        src: SocketAddr::new(IpAddr::V4(sip), sp),
        dst: SocketAddr::new(IpAddr::V4(dip), dp),
        udp,
        payload,
        src_mac,
        dst_mac,
    })
}

/// Convert a capture (classic pcap or pcapng, Ethernet) into a fixture.
///
/// UDP 67, 68 and 4011 become `dhcp4`; UDP to port 69 starts a TFTP flow and every UDP packet
/// to or from that client address and port afterwards is `tftp` (data comes from a server port
/// the server picked); TCP segments with a payload become `http`. Packet times are relative
/// to the first kept packet and never go backwards.
///
/// # Errors
/// A [`ConvertError`]; the fixture itself is validated when it is written.
pub fn from_capture(
    input: &[u8],
    opts: &ConvertOptions,
) -> Result<(Fixture, ConvertReport), ConvertError> {
    if input.len() > MAX_CAPTURE_BYTES {
        return Err(ConvertError::TooLarge);
    }
    let recs = if input.starts_with(&[0x0a, 0x0d, 0x0d, 0x0a]) {
        read_pcapng(input)?
    } else {
        read_pcap(input)?
    };
    let mut report = ConvertReport::default();
    let mut packets: Vec<Packet> = Vec::new();
    let mut first_ns: Option<u128> = None;
    let mut tftp_clients: HashSet<SocketAddr> = HashSet::new();
    for r in recs {
        let Some(p) = parse_frame(r.frame) else {
            report.skipped += 1;
            continue;
        };
        let direction = if p.src_mac == opts.client_mac {
            Direction::ClientToServer
        } else if p.dst_mac == opts.client_mac || p.dst_mac == [0xff; 6] {
            Direction::ServerToClient
        } else {
            report.skipped += 1;
            continue;
        };
        let proto = if !p.udp {
            Proto::Http
        } else if [67, 68, 4011].contains(&p.src.port()) || [67, 68, 4011].contains(&p.dst.port()) {
            Proto::Dhcp4
        } else {
            let client = if direction == Direction::ClientToServer {
                p.src
            } else {
                p.dst
            };
            if direction == Direction::ClientToServer && p.dst.port() == 69 {
                tftp_clients.insert(client);
            }
            if tftp_clients.contains(&client) {
                Proto::Tftp
            } else {
                report.skipped += 1;
                continue;
            }
        };
        if packets.len() >= MAX_PACKETS {
            return Err(ConvertError::TooMany);
        }
        let base = *first_ns.get_or_insert(r.ts_ns);
        let since = u64::try_from(r.ts_ns.saturating_sub(base) / 1000)
            .map_err(|_| ConvertError::Malformed)?;
        // Capture order is arrival order. A clock step backwards holds time still.
        let time_us = packets.last().map_or(since, |p| since.max(p.time_us));
        packets.push(Packet {
            proto,
            direction,
            time_us,
            src: p.src,
            dst: p.dst,
            data: p.payload.to_vec(),
        });
    }
    if packets.is_empty() {
        return Err(ConvertError::NoUsablePackets);
    }
    Ok((
        Fixture {
            meta: opts.meta.clone(),
            packets,
        },
        report,
    ))
}
