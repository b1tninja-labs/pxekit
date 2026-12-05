//! `DHCPv4` option storage, parsing and packing (RFC 2132, RFC 3396).

use std::collections::VecDeque;
use std::net::Ipv4Addr;

use crate::error::{DecodeError, EncodeError};

/// Option codes used by this crate (RFC 2132 unless noted).
pub mod code {
    /// Pad (RFC 2132 section 3.1).
    pub const PAD: u8 = 0;
    /// Subnet mask (section 3.3).
    pub const SUBNET_MASK: u8 = 1;
    /// Router (section 3.5).
    pub const ROUTER: u8 = 3;
    /// Domain name server (section 3.8).
    pub const DNS: u8 = 6;
    /// Host name (section 3.14).
    pub const HOST_NAME: u8 = 12;
    /// Domain name (section 3.17).
    pub const DOMAIN_NAME: u8 = 15;
    /// Broadcast address (section 5.3).
    pub const BROADCAST: u8 = 28;
    /// Vendor specific information (section 8.4).
    pub const VENDOR_SPECIFIC: u8 = 43;
    /// Requested IP address (section 9.1).
    pub const REQUESTED_IP: u8 = 50;
    /// IP address lease time (section 9.2).
    pub const LEASE_TIME: u8 = 51;
    /// Option overload (section 9.3).
    pub const OVERLOAD: u8 = 52;
    /// TFTP server name (section 9.4, code 66).
    pub const TFTP_SERVER_NAME: u8 = 66;
    /// Bootfile name (section 9.5, code 67).
    pub const BOOTFILE_NAME: u8 = 67;
    /// DHCP message type (section 9.6).
    pub const MESSAGE_TYPE: u8 = 53;
    /// Server identifier (section 9.7).
    pub const SERVER_ID: u8 = 54;
    /// Parameter request list (section 9.8).
    pub const PARAM_REQUEST_LIST: u8 = 55;
    /// Message (section 9.9).
    pub const MESSAGE: u8 = 56;
    /// Maximum DHCP message size (section 9.10).
    pub const MAX_MESSAGE_SIZE: u8 = 57;
    /// Renewal (T1) time (section 9.11).
    pub const RENEWAL_TIME: u8 = 58;
    /// Rebinding (T2) time (section 9.12).
    pub const REBINDING_TIME: u8 = 59;
    /// Vendor class identifier (section 9.13).
    pub const VENDOR_CLASS: u8 = 60;
    /// Client identifier (section 9.14).
    pub const CLIENT_ID: u8 = 61;
    /// User class (RFC 3004 section 4).
    pub const USER_CLASS: u8 = 77;
    /// Client system architecture (RFC 4578 section 2.1).
    pub const CLIENT_ARCH: u8 = 93;
    /// Client network interface identifier (RFC 4578 section 2.2).
    pub const CLIENT_NDI: u8 = 94;
    /// Client machine identifier (RFC 4578 section 2.3).
    pub const CLIENT_UUID: u8 = 97;
    /// End (section 3.2).
    pub const END: u8 = 255;
}

/// An ordered set of options, one entry per option code. Repeated codes seen
/// while parsing are concatenated (RFC 3396 section 7).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Options {
    items: Vec<(u8, Vec<u8>)>,
}

impl Options {
    /// An empty set.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// The value of option `code`, if present.
    #[must_use]
    pub fn get(&self, code: u8) -> Option<&[u8]> {
        self.items
            .iter()
            .find(|(c, _)| *c == code)
            .map(|(_, v)| v.as_slice())
    }

    /// Whether option `code` is present.
    #[must_use]
    pub fn contains(&self, code: u8) -> bool {
        self.get(code).is_some()
    }

    /// Set (replace or append) option `code`. `PAD` and `END` are ignored
    /// because they cannot carry data.
    pub fn set(&mut self, code: u8, value: impl Into<Vec<u8>>) {
        if code == code::PAD || code == code::END {
            return;
        }
        let value = value.into();
        if let Some(slot) = self.items.iter_mut().find(|(c, _)| *c == code) {
            slot.1 = value;
        } else {
            self.items.push((code, value));
        }
    }

    /// Remove option `code`, returning its value.
    pub fn remove(&mut self, code: u8) -> Option<Vec<u8>> {
        let idx = self.items.iter().position(|(c, _)| *c == code)?;
        Some(self.items.remove(idx).1)
    }

    /// Iterate `(code, value)` in insertion order.
    pub fn iter(&self) -> impl Iterator<Item = (u8, &[u8])> {
        self.items.iter().map(|(c, v)| (*c, v.as_slice()))
    }

    /// Number of distinct option codes.
    #[must_use]
    pub fn len(&self) -> usize {
        self.items.len()
    }

    /// Whether no options are set.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    /// A one-octet option.
    #[must_use]
    pub fn get_u8(&self, code: u8) -> Option<u8> {
        match self.get(code)? {
            [b] => Some(*b),
            _ => None,
        }
    }

    /// A 16-bit option.
    #[must_use]
    pub fn get_u16(&self, code: u8) -> Option<u16> {
        Some(u16::from_be_bytes(self.get(code)?.try_into().ok()?))
    }

    /// A 32-bit option.
    #[must_use]
    pub fn get_u32(&self, code: u8) -> Option<u32> {
        Some(u32::from_be_bytes(self.get(code)?.try_into().ok()?))
    }

    /// An IPv4 address option.
    #[must_use]
    pub fn get_ipv4(&self, code: u8) -> Option<Ipv4Addr> {
        let b: [u8; 4] = self.get(code)?.try_into().ok()?;
        Some(Ipv4Addr::from(b))
    }

    /// Set a 32-bit option.
    pub fn set_u32(&mut self, code: u8, v: u32) {
        self.set(code, v.to_be_bytes());
    }

    /// Set an IPv4 address option.
    pub fn set_ipv4(&mut self, code: u8, a: Ipv4Addr) {
        self.set(code, a.octets());
    }

    /// Set an option holding a list of IPv4 addresses.
    pub fn set_ipv4_list(&mut self, code: u8, list: &[Ipv4Addr]) {
        self.set(
            code,
            list.iter()
                .flat_map(std::net::Ipv4Addr::octets)
                .collect::<Vec<_>>(),
        );
    }

    /// Append `data` to option `code`, creating it if needed (RFC 3396).
    fn append(&mut self, code: u8, data: &[u8]) {
        if let Some(slot) = self.items.iter_mut().find(|(c, _)| *c == code) {
            slot.1.extend_from_slice(data);
        } else {
            self.items.push((code, data.to_vec()));
        }
    }
}

/// Parse one option area (the options field, `file` or `sname`) into `out`.
/// Stops at END; PAD is skipped. Used for the encapsulated vendor options of
/// option 43 too, which share the syntax but carry no magic cookie
/// (RFC 2132 section 8.4).
pub(crate) fn parse_area(buf: &[u8], out: &mut Options) -> Result<(), DecodeError> {
    let mut i = 0;
    while i < buf.len() {
        let c = buf[i];
        i += 1;
        match c {
            code::PAD => {}
            code::END => break,
            _ => {
                let len = usize::from(*buf.get(i).ok_or(DecodeError::OptionTruncated(c.into()))?);
                i += 1;
                let end = i + len;
                let data = buf
                    .get(i..end)
                    .ok_or(DecodeError::OptionTruncated(c.into()))?;
                out.append(c, data);
                i = end;
            }
        }
    }
    Ok(())
}

/// Which of `file` / `sname` hold options.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Overload {
    File,
    Sname,
    Both,
}

impl Overload {
    pub(crate) fn from_u8(v: u8) -> Result<Self, DecodeError> {
        match v {
            1 => Ok(Self::File),
            2 => Ok(Self::Sname),
            3 => Ok(Self::Both),
            other => Err(DecodeError::BadOverload(other)),
        }
    }

    pub(crate) fn uses_file(self) -> bool {
        matches!(self, Self::File | Self::Both)
    }

    pub(crate) fn uses_sname(self) -> bool {
        matches!(self, Self::Sname | Self::Both)
    }
}

/// Pieces of at most 255 octets awaiting placement.
type Queue<'a> = VecDeque<(u8, &'a [u8])>;

fn queue_options(opts: &Options) -> Queue<'_> {
    let mut q = VecDeque::new();
    for (c, v) in opts.iter() {
        if v.is_empty() {
            q.push_back((c, v));
        } else {
            for piece in v.chunks(255) {
                q.push_back((c, piece));
            }
        }
    }
    q
}

/// Place as many pieces as fit in `cap` octets. A piece that does not fit
/// whole is split (RFC 3396 section 6) when at least one data octet fits.
fn fill(area: &mut Vec<u8>, cap: usize, q: &mut Queue<'_>) {
    while let Some(&(c, data)) = q.front() {
        let room = cap.saturating_sub(area.len());
        if room >= 2 + data.len() {
            area.push(c);
            area.push(u8::try_from(data.len()).unwrap_or(255));
            area.extend_from_slice(data);
            q.pop_front();
        } else if room >= 3 {
            let take = room - 2;
            area.push(c);
            area.push(u8::try_from(take).unwrap_or(255));
            area.extend_from_slice(&data[..take]);
            q.pop_front();
            q.push_front((c, &data[take..]));
            break;
        } else {
            break;
        }
    }
}

/// The packed option areas of a message.
pub(crate) struct Packed {
    pub options: Vec<u8>,
    pub file: Option<Vec<u8>>,
    pub sname: Option<Vec<u8>>,
}

/// Pack `opts` into the options field (capacity `main_cap`, including the
/// END octet) and, if that overflows, into `file` (127 usable octets) and
/// `sname` (63) with an option 52 announcing which were used.
pub(crate) fn pack(
    opts: &Options,
    main_cap: usize,
    file_free: bool,
    sname_free: bool,
) -> Result<Packed, EncodeError> {
    let usable = main_cap.checked_sub(1).ok_or(EncodeError::TooLarge)?;
    let mut q = queue_options(opts);
    let mut main = Vec::new();
    fill(&mut main, usable, &mut q);
    if q.is_empty() {
        main.push(code::END);
        return Ok(Packed {
            options: main,
            file: None,
            sname: None,
        });
    }
    if !file_free && !sname_free {
        return Err(EncodeError::TooLarge);
    }
    // Start again with room for the overload option (3 octets).
    let usable = usable.checked_sub(3).ok_or(EncodeError::TooLarge)?;
    let mut q = queue_options(opts);
    let mut main = Vec::new();
    fill(&mut main, usable, &mut q);
    let mut file = Vec::new();
    if file_free {
        fill(&mut file, 127, &mut q);
    }
    let mut sname = Vec::new();
    if sname_free {
        fill(&mut sname, 63, &mut q);
    }
    if !q.is_empty() {
        return Err(EncodeError::TooLarge);
    }
    let ov = match (!file.is_empty(), !sname.is_empty()) {
        (true, true) => 3,
        (true, false) => 1,
        (false, true) => 2,
        // Unreachable in practice (the first pass would have fit) but keep
        // the arithmetic honest rather than panic.
        (false, false) => return Err(EncodeError::TooLarge),
    };
    let mut options = vec![code::OVERLOAD, 1, ov];
    options.extend_from_slice(&main);
    options.push(code::END);
    let end_if = |mut v: Vec<u8>| {
        if v.is_empty() {
            None
        } else {
            v.push(code::END);
            Some(v)
        }
    };
    Ok(Packed {
        options,
        file: end_if(file),
        sname: end_if(sname),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_pad_end_and_trailing_garbage() {
        let mut o = Options::new();
        // pad, option 53 len 1 value 1, pad, end, then bytes after END that
        // must be ignored.
        parse_area(&[0, 53, 1, 1, 0, 255, 99, 99, 99], &mut o).unwrap();
        assert_eq!(o.get_u8(code::MESSAGE_TYPE), Some(1));
        assert_eq!(o.len(), 1);
    }

    #[test]
    fn rfc3396_section8_example_concatenates() {
        // RFC 3396 section 8: option 67 "/diskless/foo" split into 7 + 6.
        let mut o = Options::new();
        let mut buf = vec![67, 7];
        buf.extend_from_slice(b"/diskle");
        buf.extend_from_slice(&[67, 6]);
        buf.extend_from_slice(b"ss/foo");
        parse_area(&buf, &mut o).unwrap();
        assert_eq!(o.get(67), Some(&b"/diskless/foo"[..]));
    }

    #[test]
    fn truncated_option_is_an_error_at_every_cut() {
        let full = [53u8, 1, 1, 12, 3, b'a', b'b', b'c', 255];
        for cut in 0..full.len() {
            let mut o = Options::new();
            // Must not panic; a cut that lands mid-option must be an error.
            let r = parse_area(&full[..cut], &mut o);
            let mid_option = matches!(cut, 1 | 2 | 4 | 5 | 6 | 7);
            assert_eq!(r.is_err(), mid_option, "cut {cut}");
        }
    }

    #[test]
    fn pack_splits_long_option_into_255_pieces() {
        let mut o = Options::new();
        o.set(67, vec![b'x'; 300]);
        let p = pack(&o, 400, true, true).unwrap();
        assert!(p.file.is_none());
        assert_eq!(p.options[0], 67);
        assert_eq!(p.options[1], 255);
        assert_eq!(p.options[2 + 255], 67);
        assert_eq!(p.options[2 + 255 + 1], 45);
        let mut back = Options::new();
        parse_area(&p.options, &mut back).unwrap();
        assert_eq!(back, o);
    }

    #[test]
    fn pack_overloads_file_then_sname() {
        let mut o = Options::new();
        o.set(12, vec![b'a'; 60]);
        o.set(15, vec![b'b'; 60]);
        o.set(56, vec![b'c'; 60]);
        // 60 octets of main area: 3 for overload, 1 for END, 56 for data.
        let p = pack(&o, 60, true, true).unwrap();
        assert_eq!(&p.options[..3], &[code::OVERLOAD, 1, 3]);
        let mut back = Options::new();
        parse_area(&p.options, &mut back).unwrap();
        parse_area(p.file.as_deref().unwrap(), &mut back).unwrap();
        parse_area(p.sname.as_deref().unwrap(), &mut back).unwrap();
        back.remove(code::OVERLOAD);
        for c in [12u8, 15, 56] {
            assert_eq!(back.get(c), o.get(c), "option {c}");
        }
    }

    #[test]
    fn pack_too_large_without_spill_areas() {
        let mut o = Options::new();
        o.set(12, vec![b'a'; 200]);
        assert!(pack(&o, 100, false, false).is_err());
        assert!(pack(&o, 100, true, true).is_ok());
        assert!(pack(&o, 100, false, true).is_err());
    }
}
