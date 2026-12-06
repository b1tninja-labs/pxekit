use std::fmt::Write as _;
use std::net::SocketAddr;
use std::str::FromStr;

use crate::error::{ErrorKind, ParseError, WriteError};
use crate::limits::{
    BYTES_PER_LINE, MAX_INPUT_BYTES, MAX_LINE_LEN, MAX_PACKET_LEN, MAX_PACKETS, MAX_SOURCES,
    MAX_VALUE_LEN,
};
use crate::model::{Direction, Fixture, Meta, NicType, Packet, Proto, Provenance};

const MAGIC: &str = "pxekit-fixture v1";
const NONE: &str = "none";

// ---------------------------------------------------------------- shared value rules

fn check_free_text(key: &'static str, v: &str) -> Result<(), ErrorKind> {
    if v.is_empty() || v.len() > MAX_VALUE_LEN || v != v.trim() || v.chars().any(char::is_control) {
        return Err(ErrorKind::BadValue(key));
    }
    Ok(())
}

fn check_optional_text(key: &'static str, v: Option<&String>) -> Result<(), ErrorKind> {
    match v {
        None => Ok(()),
        Some(s) if s == NONE => Err(ErrorKind::BadValue(key)),
        Some(s) => check_free_text(key, s),
    }
}

fn check_name(v: &str) -> Result<(), ErrorKind> {
    let ok = !v.is_empty()
        && v.len() <= 64
        && v.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'-' | b'_')
        });
    if ok {
        Ok(())
    } else {
        Err(ErrorKind::BadValue("name"))
    }
}

fn check_date(v: &str) -> Result<(), ErrorKind> {
    let b = v.as_bytes();
    let digits = |r: std::ops::Range<usize>| b[r].iter().all(u8::is_ascii_digit);
    if b.len() == 10
        && b[4] == b'-'
        && b[7] == b'-'
        && digits(0..4)
        && digits(5..7)
        && digits(8..10)
    {
        let month = (b[5] - b'0') * 10 + (b[6] - b'0');
        let day = (b[8] - b'0') * 10 + (b[9] - b'0');
        if (1..=12).contains(&month) && (1..=31).contains(&day) {
            return Ok(());
        }
    }
    Err(ErrorKind::BadValue("capture-date"))
}

/// The labelling rules that keep real and synthetic fixtures apart.
fn check_meta(m: &Meta) -> Result<(), ErrorKind> {
    check_name(&m.name)?;
    if let Some(d) = &m.capture_date {
        check_date(d)?;
    }
    check_optional_text("host-os-build", m.host_os_build.as_ref())?;
    check_optional_text("guest-firmware", m.guest_firmware.as_ref())?;
    if !matches!(m.guest_generation, None | Some(1 | 2)) {
        return Err(ErrorKind::BadValue("guest-generation"));
    }
    if m.sources.is_empty() {
        return Err(ErrorKind::MissingKey("source"));
    }
    if m.sources.len() > MAX_SOURCES {
        return Err(ErrorKind::BadValue("source"));
    }
    for s in &m.sources {
        check_free_text("source", s)?;
    }
    match m.provenance {
        Provenance::Real => {
            if m.capture_date.is_none() {
                return Err(ErrorKind::RealFixtureIncomplete("capture-date"));
            }
            if m.host_os_build.is_none() {
                return Err(ErrorKind::RealFixtureIncomplete("host-os-build"));
            }
            if m.guest_generation.is_none() {
                return Err(ErrorKind::RealFixtureIncomplete("guest-generation"));
            }
            if m.guest_firmware.is_none() {
                return Err(ErrorKind::RealFixtureIncomplete("guest-firmware"));
            }
            if m.nic_type.is_none() {
                return Err(ErrorKind::RealFixtureIncomplete("nic-type"));
            }
        }
        Provenance::Emulated => {
            if m.capture_date.is_none() {
                return Err(ErrorKind::EmulatedFixtureIncomplete("capture-date"));
            }
            if m.host_os_build.is_none() {
                return Err(ErrorKind::EmulatedFixtureIncomplete("host-os-build"));
            }
            if m.guest_firmware.is_none() {
                return Err(ErrorKind::EmulatedFixtureIncomplete("guest-firmware"));
            }
            if m.guest_generation.is_some() {
                return Err(ErrorKind::EmulatedFixtureLabelled("guest-generation"));
            }
            if m.nic_type.is_some() {
                return Err(ErrorKind::EmulatedFixtureLabelled("nic-type"));
            }
        }
        Provenance::Synthetic => {
            if m.capture_date.is_some() {
                return Err(ErrorKind::SyntheticFixtureLabelled("capture-date"));
            }
            if m.host_os_build.is_some() {
                return Err(ErrorKind::SyntheticFixtureLabelled("host-os-build"));
            }
            if m.guest_generation.is_some() {
                return Err(ErrorKind::SyntheticFixtureLabelled("guest-generation"));
            }
            if m.guest_firmware.is_some() {
                return Err(ErrorKind::SyntheticFixtureLabelled("guest-firmware"));
            }
            if m.nic_type.is_some() {
                return Err(ErrorKind::SyntheticFixtureLabelled("nic-type"));
            }
        }
    }
    Ok(())
}

fn check_addr(key: &'static str, a: &SocketAddr) -> Result<(), ErrorKind> {
    match a {
        SocketAddr::V6(v6) if v6.flowinfo() != 0 || v6.scope_id() != 0 => {
            Err(ErrorKind::BadValue(key))
        }
        _ => Ok(()),
    }
}

// ---------------------------------------------------------------- parser

fn parse_time(v: &str) -> Option<u64> {
    let (secs, frac) = v.split_once('.')?;
    let digits = |s: &str| s.bytes().all(|b| b.is_ascii_digit());
    if secs.is_empty() || secs.len() > 12 || frac.len() != 6 || !digits(secs) || !digits(frac) {
        return None;
    }
    secs.parse::<u64>()
        .ok()?
        .checked_mul(1_000_000)?
        .checked_add(frac.parse::<u64>().ok()?)
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn parse_hex_byte(tok: &str) -> Option<u8> {
    match tok.as_bytes() {
        [h, l] => Some(hex_val(*h)? << 4 | hex_val(*l)?),
        _ => None,
    }
}

fn parse_offset(tok: &str) -> Option<usize> {
    if tok.len() != 4 {
        return None;
    }
    tok.bytes()
        .try_fold(0usize, |n, b| Some(n << 4 | usize::from(hex_val(b)?)))
}

fn set<T>(slot: &mut Option<T>, key: &'static str, v: T) -> Result<(), ErrorKind> {
    if slot.is_some() {
        return Err(ErrorKind::DuplicateKey(key));
    }
    *slot = Some(v);
    Ok(())
}

fn optional(v: &str) -> Option<&str> {
    if v == NONE { None } else { Some(v) }
}

/// A header field that must be present but may say `none`.
#[derive(Default)]
enum Seen<T> {
    #[default]
    Absent,
    Present(Option<T>),
}

impl<T> Seen<T> {
    fn take(self, key: &'static str) -> Result<Option<T>, ErrorKind> {
        match self {
            Self::Absent => Err(ErrorKind::MissingKey(key)),
            Self::Present(v) => Ok(v),
        }
    }
}

fn seen<T>(slot: &mut Seen<T>, key: &'static str, v: Option<T>) -> Result<(), ErrorKind> {
    if matches!(slot, Seen::Present(_)) {
        return Err(ErrorKind::DuplicateKey(key));
    }
    *slot = Seen::Present(v);
    Ok(())
}

#[derive(Default)]
struct HeaderBuilder {
    name: Option<String>,
    provenance: Option<Provenance>,
    capture_date: Seen<String>,
    host_os_build: Seen<String>,
    guest_generation: Seen<u8>,
    guest_firmware: Seen<String>,
    nic_type: Seen<NicType>,
    sources: Vec<String>,
}

impl HeaderBuilder {
    fn key(&mut self, key: &str, value: &str) -> Result<(), ErrorKind> {
        let canon: &'static str = match key {
            "name" => "name",
            "provenance" => "provenance",
            "capture-date" => "capture-date",
            "host-os-build" => "host-os-build",
            "guest-generation" => "guest-generation",
            "guest-firmware" => "guest-firmware",
            "nic-type" => "nic-type",
            "source" => "source",
            other => return Err(ErrorKind::UnknownKey(other.to_owned())),
        };
        if value.is_empty() || value.len() > MAX_VALUE_LEN || value.chars().any(char::is_control) {
            return Err(ErrorKind::BadValue(canon));
        }
        match key {
            "name" => set(&mut self.name, "name", value.to_owned()),
            "provenance" => {
                let p = match value {
                    "real" => Provenance::Real,
                    "synthetic" => Provenance::Synthetic,
                    "emulated" => Provenance::Emulated,
                    _ => return Err(ErrorKind::BadValue("provenance")),
                };
                set(&mut self.provenance, "provenance", p)
            }
            "capture-date" => seen(
                &mut self.capture_date,
                "capture-date",
                optional(value).map(str::to_owned),
            ),
            "host-os-build" => seen(
                &mut self.host_os_build,
                "host-os-build",
                optional(value).map(str::to_owned),
            ),
            "guest-generation" => {
                let g = match value {
                    "1" => Some(1),
                    "2" => Some(2),
                    NONE => None,
                    _ => return Err(ErrorKind::BadValue("guest-generation")),
                };
                seen(&mut self.guest_generation, "guest-generation", g)
            }
            "guest-firmware" => seen(
                &mut self.guest_firmware,
                "guest-firmware",
                optional(value).map(str::to_owned),
            ),
            "nic-type" => {
                let n = match value {
                    "legacy" => Some(NicType::Legacy),
                    "synthetic" => Some(NicType::Synthetic),
                    NONE => None,
                    _ => return Err(ErrorKind::BadValue("nic-type")),
                };
                seen(&mut self.nic_type, "nic-type", n)
            }
            "source" => {
                if self.sources.len() >= MAX_SOURCES {
                    return Err(ErrorKind::BadValue("source"));
                }
                self.sources.push(value.to_owned());
                Ok(())
            }
            other => Err(ErrorKind::UnknownKey(other.to_owned())),
        }
    }

    fn finish(self) -> Result<Meta, ErrorKind> {
        let meta = Meta {
            name: self.name.ok_or(ErrorKind::MissingKey("name"))?,
            provenance: self.provenance.ok_or(ErrorKind::MissingKey("provenance"))?,
            capture_date: self.capture_date.take("capture-date")?,
            host_os_build: self.host_os_build.take("host-os-build")?,
            guest_generation: self.guest_generation.take("guest-generation")?,
            guest_firmware: self.guest_firmware.take("guest-firmware")?,
            nic_type: self.nic_type.take("nic-type")?,
            sources: self.sources,
        };
        check_meta(&meta)?;
        Ok(meta)
    }
}

#[derive(Default)]
struct PacketBuilder {
    proto: Option<Proto>,
    direction: Option<Direction>,
    time_us: Option<u64>,
    src: Option<SocketAddr>,
    dst: Option<SocketAddr>,
    len: Option<usize>,
    data: Vec<u8>,
}

impl PacketBuilder {
    fn key(&mut self, key: &str, value: &str) -> Result<(), ErrorKind> {
        match key {
            "proto" => {
                let p = match value {
                    "dhcp4" => Proto::Dhcp4,
                    "dhcp6" => Proto::Dhcp6,
                    "tftp" => Proto::Tftp,
                    "http" => Proto::Http,
                    _ => return Err(ErrorKind::BadValue("proto")),
                };
                set(&mut self.proto, "proto", p)
            }
            "dir" => {
                let d = match value {
                    "c2s" => Direction::ClientToServer,
                    "s2c" => Direction::ServerToClient,
                    _ => return Err(ErrorKind::BadValue("dir")),
                };
                set(&mut self.direction, "dir", d)
            }
            "time" => {
                let t = parse_time(value).ok_or(ErrorKind::BadValue("time"))?;
                set(&mut self.time_us, "time", t)
            }
            "src" => {
                let a = SocketAddr::from_str(value).map_err(|_| ErrorKind::BadValue("src"))?;
                set(&mut self.src, "src", a)
            }
            "dst" => {
                let a = SocketAddr::from_str(value).map_err(|_| ErrorKind::BadValue("dst"))?;
                set(&mut self.dst, "dst", a)
            }
            "len" => {
                let n = value
                    .parse::<usize>()
                    .ok()
                    .filter(|n| (1..=MAX_PACKET_LEN).contains(n))
                    .ok_or(ErrorKind::BadValue("len"))?;
                set(&mut self.len, "len", n)
            }
            other => Err(ErrorKind::UnknownKey(other.to_owned())),
        }
    }

    fn check_complete(&self) -> Result<(), ErrorKind> {
        let missing = if self.proto.is_none() {
            "proto"
        } else if self.direction.is_none() {
            "dir"
        } else if self.time_us.is_none() {
            "time"
        } else if self.src.is_none() {
            "src"
        } else if self.dst.is_none() {
            "dst"
        } else if self.len.is_none() {
            "len"
        } else {
            return Ok(());
        };
        Err(ErrorKind::MissingKey(missing))
    }

    fn finish(self, previous_time: Option<u64>) -> Result<Packet, ErrorKind> {
        self.check_complete()?;
        if self.data.is_empty() {
            return Err(ErrorKind::EmptyPacket);
        }
        let declared = self.len.unwrap_or(0);
        if declared != self.data.len() {
            return Err(ErrorKind::LengthMismatch {
                declared,
                actual: self.data.len(),
            });
        }
        let time_us = self.time_us.unwrap_or(0);
        if previous_time.is_some_and(|p| time_us < p) {
            return Err(ErrorKind::TimeBackwards);
        }
        match (self.proto, self.direction, self.src, self.dst) {
            (Some(proto), Some(direction), Some(src), Some(dst)) => Ok(Packet {
                proto,
                direction,
                time_us,
                src,
                dst,
                data: self.data,
            }),
            _ => Err(ErrorKind::Malformed),
        }
    }
}

enum Section {
    Magic,
    Header(HeaderBuilder),
    Keys(Meta, PacketBuilder),
    Data(Meta, PacketBuilder),
    Between(Meta),
}

fn err(line: usize, kind: ErrorKind) -> ParseError {
    ParseError { line, kind }
}

/// Parse the fixture text format.
///
/// Never panics. Input over [`MAX_INPUT_BYTES`], lines over [`MAX_LINE_LEN`], more than
/// [`MAX_PACKETS`] packets and packets over [`MAX_PACKET_LEN`] bytes are refused before any
/// allocation is sized by them.
///
/// # Errors
/// A [`ParseError`] naming the line and the [`ErrorKind`]. Unknown keys, duplicate keys,
/// a wrong hex offset, a `len:` that disagrees with the data, backwards time and a real
/// fixture without full labelling are all errors, not warnings.
pub fn parse(input: &[u8]) -> Result<Fixture, ParseError> {
    if input.len() > MAX_INPUT_BYTES {
        return Err(err(0, ErrorKind::InputTooLarge));
    }
    let text = std::str::from_utf8(input).map_err(|_| err(0, ErrorKind::NotUtf8))?;

    let mut section = Section::Magic;
    let mut packets: Vec<Packet> = Vec::new();
    let mut last_line = 0;

    for (idx, raw) in text.lines().enumerate() {
        let n = idx + 1;
        last_line = n;
        if raw.len() > MAX_LINE_LEN {
            return Err(err(n, ErrorKind::LineTooLong));
        }
        let line = raw.trim_end();
        if line.is_empty() || line.starts_with('#') {
            // A blank line ends a packet's data; comments are ignored everywhere.
            if line.is_empty() {
                section = match section {
                    Section::Data(meta, pb) => {
                        push_packet(&mut packets, pb, n)?;
                        Section::Between(meta)
                    }
                    other => other,
                };
            }
            continue;
        }
        section = match section {
            Section::Magic => {
                if line == MAGIC {
                    Section::Header(HeaderBuilder::default())
                } else {
                    return Err(err(n, ErrorKind::BadMagic));
                }
            }
            Section::Header(mut hb) => {
                if line == "packet" {
                    let meta = hb.finish().map_err(|k| err(n, k))?;
                    Section::Keys(meta, PacketBuilder::default())
                } else {
                    let (k, v) = split_key(line).ok_or_else(|| err(n, ErrorKind::Malformed))?;
                    hb.key(k, v).map_err(|e| err(n, e))?;
                    Section::Header(hb)
                }
            }
            Section::Between(meta) => {
                if line == "packet" {
                    Section::Keys(meta, PacketBuilder::default())
                } else {
                    return Err(err(n, ErrorKind::Malformed));
                }
            }
            Section::Keys(meta, mut pb) => {
                if line == "packet" {
                    pb.check_complete().map_err(|k| err(n, k))?;
                    return Err(err(n, ErrorKind::EmptyPacket));
                }
                if line.contains(':') {
                    let (k, v) = split_key(line).ok_or_else(|| err(n, ErrorKind::Malformed))?;
                    pb.key(k, v).map_err(|e| err(n, e))?;
                    Section::Keys(meta, pb)
                } else {
                    pb.check_complete()
                        .map_err(|_| err(n, ErrorKind::DataBeforeHeader))?;
                    hex_line(&mut pb, line).map_err(|e| err(n, e))?;
                    Section::Data(meta, pb)
                }
            }
            Section::Data(meta, mut pb) => {
                if line == "packet" {
                    push_packet(&mut packets, pb, n)?;
                    Section::Keys(meta, PacketBuilder::default())
                } else if line.contains(':') {
                    return Err(err(n, ErrorKind::KeyAfterData));
                } else {
                    hex_line(&mut pb, line).map_err(|e| err(n, e))?;
                    Section::Data(meta, pb)
                }
            }
        };
    }

    match section {
        Section::Magic => Err(err(last_line, ErrorKind::BadMagic)),
        Section::Header(hb) => {
            hb.finish().map_err(|k| err(last_line, k))?;
            Err(err(last_line, ErrorKind::NoPackets))
        }
        Section::Keys(_, pb) => {
            pb.check_complete().map_err(|k| err(last_line, k))?;
            Err(err(last_line, ErrorKind::EmptyPacket))
        }
        Section::Data(meta, pb) => {
            push_packet(&mut packets, pb, last_line)?;
            Ok(Fixture { meta, packets })
        }
        Section::Between(meta) => Ok(Fixture { meta, packets }),
    }
}

fn split_key(line: &str) -> Option<(&str, &str)> {
    let (k, v) = line.split_once(':')?;
    Some((k.trim(), v.trim()))
}

fn push_packet(
    packets: &mut Vec<Packet>,
    pb: PacketBuilder,
    line: usize,
) -> Result<(), ParseError> {
    if packets.len() >= MAX_PACKETS {
        return Err(err(line, ErrorKind::TooManyPackets));
    }
    let prev = packets.last().map(|p| p.time_us);
    packets.push(pb.finish(prev).map_err(|k| err(line, k))?);
    Ok(())
}

fn hex_line(pb: &mut PacketBuilder, line: &str) -> Result<(), ErrorKind> {
    let mut toks = line.split_ascii_whitespace();
    let off = toks
        .next()
        .and_then(parse_offset)
        .ok_or(ErrorKind::BadHex)?;
    if off != pb.data.len() {
        return Err(ErrorKind::BadOffset {
            expected: pb.data.len(),
        });
    }
    let mut count = 0;
    for tok in toks {
        count += 1;
        if count > BYTES_PER_LINE {
            return Err(ErrorKind::BadHex);
        }
        if pb.data.len() >= MAX_PACKET_LEN {
            return Err(ErrorKind::PacketTooLong);
        }
        pb.data.push(parse_hex_byte(tok).ok_or(ErrorKind::BadHex)?);
    }
    if count == 0 {
        return Err(ErrorKind::BadHex);
    }
    Ok(())
}

// ---------------------------------------------------------------- writer

fn opt_text(v: Option<&String>) -> &str {
    v.map_or(NONE, String::as_str)
}

/// Render a fixture in the text format. The output always parses back to an equal fixture.
///
/// # Errors
/// A [`WriteError`] when the fixture breaks a rule the parser enforces (including the real
/// versus synthetic labelling rules), so a file that would not read back is never produced.
pub fn write(fx: &Fixture) -> Result<String, WriteError> {
    write_inner(fx).map_err(WriteError)
}

fn write_inner(fx: &Fixture) -> Result<String, ErrorKind> {
    check_meta(&fx.meta)?;
    if fx.packets.is_empty() {
        return Err(ErrorKind::NoPackets);
    }
    if fx.packets.len() > MAX_PACKETS {
        return Err(ErrorKind::TooManyPackets);
    }
    let mut out = String::new();
    write_meta(&mut out, &fx.meta);
    write_packets(&mut out, &fx.packets)?;
    Ok(out)
}

fn write_meta(out: &mut String, m: &Meta) {
    let _ = writeln!(out, "{MAGIC}");
    let _ = writeln!(out, "name: {}", m.name);
    let _ = writeln!(
        out,
        "provenance: {}",
        match m.provenance {
            Provenance::Real => "real",
            Provenance::Synthetic => "synthetic",
            Provenance::Emulated => "emulated",
        }
    );
    let _ = writeln!(out, "capture-date: {}", opt_text(m.capture_date.as_ref()));
    let _ = writeln!(out, "host-os-build: {}", opt_text(m.host_os_build.as_ref()));
    match m.guest_generation {
        Some(g) => {
            let _ = writeln!(out, "guest-generation: {g}");
        }
        None => {
            let _ = writeln!(out, "guest-generation: {NONE}");
        }
    }
    let _ = writeln!(
        out,
        "guest-firmware: {}",
        opt_text(m.guest_firmware.as_ref())
    );
    let _ = writeln!(
        out,
        "nic-type: {}",
        match m.nic_type {
            Some(NicType::Legacy) => "legacy",
            Some(NicType::Synthetic) => "synthetic",
            None => NONE,
        }
    );
    for s in &m.sources {
        let _ = writeln!(out, "source: {s}");
    }
}

fn write_packets(out: &mut String, packets: &[Packet]) -> Result<(), ErrorKind> {
    let mut prev: Option<u64> = None;
    for p in packets {
        if p.data.is_empty() {
            return Err(ErrorKind::EmptyPacket);
        }
        if p.data.len() > MAX_PACKET_LEN {
            return Err(ErrorKind::PacketTooLong);
        }
        if prev.is_some_and(|t| p.time_us < t) {
            return Err(ErrorKind::TimeBackwards);
        }
        prev = Some(p.time_us);
        check_addr("src", &p.src)?;
        check_addr("dst", &p.dst)?;
        if p.time_us / 1_000_000 >= 1_000_000_000_000 {
            return Err(ErrorKind::BadValue("time"));
        }
        let _ = writeln!(out, "\npacket");
        let _ = writeln!(
            out,
            "proto: {}",
            match p.proto {
                Proto::Dhcp4 => "dhcp4",
                Proto::Dhcp6 => "dhcp6",
                Proto::Tftp => "tftp",
                Proto::Http => "http",
            }
        );
        let _ = writeln!(
            out,
            "dir: {}",
            match p.direction {
                Direction::ClientToServer => "c2s",
                Direction::ServerToClient => "s2c",
            }
        );
        let _ = writeln!(
            out,
            "time: {}.{:06}",
            p.time_us / 1_000_000,
            p.time_us % 1_000_000
        );
        let _ = writeln!(out, "src: {}", p.src);
        let _ = writeln!(out, "dst: {}", p.dst);
        let _ = writeln!(out, "len: {}", p.data.len());
        for (i, chunk) in p.data.chunks(BYTES_PER_LINE).enumerate() {
            let _ = write!(out, "{:04x} ", i * BYTES_PER_LINE);
            for b in chunk {
                let _ = write!(out, " {b:02x}");
            }
            out.push('\n');
        }
        if out.len() > MAX_INPUT_BYTES {
            return Err(ErrorKind::InputTooLarge);
        }
    }
    Ok(())
}
