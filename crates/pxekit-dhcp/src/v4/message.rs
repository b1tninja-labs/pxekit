//! The `DHCPv4` / BOOTP fixed header and message codec (RFC 2131 section 2,
//! RFC 951).

use std::net::Ipv4Addr;

use super::options::{Options, Overload, code, pack, parse_area};
use crate::error::{DecodeError, EncodeError};

/// Octets of the fixed BOOTP header (RFC 2131 figure 1, without options).
pub const HEADER_LEN: usize = 236;
/// The magic cookie that starts the options field (RFC 2131 section 3).
pub const MAGIC_COOKIE: [u8; 4] = [99, 130, 83, 99];
/// Header plus cookie.
pub const FIXED_LEN: usize = HEADER_LEN + 4;
/// Replies are zero padded to this size, the BOOTP minimum (RFC 951 section 3
/// gives the 300-octet BOOTP packet).
pub const MIN_PACKET: usize = 300;

/// BOOTP `op` field.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Op {
    /// BOOTREQUEST (1).
    Request,
    /// BOOTREPLY (2).
    Reply,
}

impl Op {
    fn from_u8(v: u8) -> Result<Self, DecodeError> {
        match v {
            1 => Ok(Self::Request),
            2 => Ok(Self::Reply),
            other => Err(DecodeError::BadOp(other)),
        }
    }

    fn to_u8(self) -> u8 {
        match self {
            Self::Request => 1,
            Self::Reply => 2,
        }
    }
}

/// DHCP message type, option 53 (RFC 2132 section 9.6).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MessageType {
    /// DHCPDISCOVER (1).
    Discover,
    /// DHCPOFFER (2).
    Offer,
    /// DHCPREQUEST (3).
    Request,
    /// DHCPDECLINE (4).
    Decline,
    /// DHCPACK (5).
    Ack,
    /// DHCPNAK (6).
    Nak,
    /// DHCPRELEASE (7).
    Release,
    /// DHCPINFORM (8).
    Inform,
}

impl MessageType {
    /// Decode the option 53 value.
    #[must_use]
    pub fn from_u8(v: u8) -> Option<Self> {
        Some(match v {
            1 => Self::Discover,
            2 => Self::Offer,
            3 => Self::Request,
            4 => Self::Decline,
            5 => Self::Ack,
            6 => Self::Nak,
            7 => Self::Release,
            8 => Self::Inform,
            _ => return None,
        })
    }

    /// The option 53 value.
    #[must_use]
    pub fn to_u8(self) -> u8 {
        match self {
            Self::Discover => 1,
            Self::Offer => 2,
            Self::Request => 3,
            Self::Decline => 4,
            Self::Ack => 5,
            Self::Nak => 6,
            Self::Release => 7,
            Self::Inform => 8,
        }
    }
}

/// A decoded `DHCPv4` (or BOOTP) message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Message {
    /// BOOTREQUEST or BOOTREPLY.
    pub op: Op,
    /// Hardware address type (1 = Ethernet).
    pub htype: u8,
    /// Hardware address length, at most 16.
    pub hlen: u8,
    /// Relay hop count.
    pub hops: u8,
    /// Transaction id.
    pub xid: u32,
    /// Seconds since the client began.
    pub secs: u16,
    /// Flags; the top bit is BROADCAST.
    pub flags: u16,
    /// Client address.
    pub ciaddr: Ipv4Addr,
    /// "Your" address.
    pub yiaddr: Ipv4Addr,
    /// Next server address.
    pub siaddr: Ipv4Addr,
    /// Relay agent address.
    pub giaddr: Ipv4Addr,
    /// Client hardware address, zero padded.
    pub chaddr: [u8; 16],
    /// Server host name (no NUL). Empty when the field carries options.
    pub sname: Vec<u8>,
    /// Boot file name (no NUL). Empty when the field carries options.
    pub file: Vec<u8>,
    /// Options, with overload and long-option concatenation already applied.
    pub options: Options,
    /// Whether the magic cookie was present. A cookie-less packet is plain
    /// BOOTP: its vendor area is ignored and `options` is empty.
    pub has_cookie: bool,
}

fn ip(buf: &[u8], at: usize) -> Ipv4Addr {
    Ipv4Addr::new(buf[at], buf[at + 1], buf[at + 2], buf[at + 3])
}

fn cstr(field: &[u8]) -> Vec<u8> {
    let end = field.iter().position(|&b| b == 0).unwrap_or(field.len());
    field[..end].to_vec()
}

impl Message {
    /// A blank message of the given op with the cookie flag set.
    #[must_use]
    pub fn new(op: Op) -> Self {
        Self {
            op,
            htype: 1,
            hlen: 6,
            hops: 0,
            xid: 0,
            secs: 0,
            flags: 0,
            ciaddr: Ipv4Addr::UNSPECIFIED,
            yiaddr: Ipv4Addr::UNSPECIFIED,
            siaddr: Ipv4Addr::UNSPECIFIED,
            giaddr: Ipv4Addr::UNSPECIFIED,
            chaddr: [0; 16],
            sname: Vec::new(),
            file: Vec::new(),
            options: Options::new(),
            has_cookie: true,
        }
    }

    /// Decode a datagram payload. Never panics; allocation is bounded by the
    /// input length.
    ///
    /// # Errors
    /// Returns a [`DecodeError`] for truncated headers, bad `op`/`hlen`, an
    /// option running off its area, or an invalid overload value.
    pub fn decode(buf: &[u8]) -> Result<Self, DecodeError> {
        if buf.len() < HEADER_LEN {
            return Err(DecodeError::Truncated("BOOTP header"));
        }
        let op = Op::from_u8(buf[0])?;
        let hlen = buf[2];
        if hlen > 16 {
            return Err(DecodeError::BadHlen(hlen));
        }
        let mut chaddr = [0u8; 16];
        chaddr.copy_from_slice(&buf[28..44]);
        let mut m = Self {
            op,
            htype: buf[1],
            hlen,
            hops: buf[3],
            xid: u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]),
            secs: u16::from_be_bytes([buf[8], buf[9]]),
            flags: u16::from_be_bytes([buf[10], buf[11]]),
            ciaddr: ip(buf, 12),
            yiaddr: ip(buf, 16),
            siaddr: ip(buf, 20),
            giaddr: ip(buf, 24),
            chaddr,
            sname: cstr(&buf[44..108]),
            file: cstr(&buf[108..236]),
            options: Options::new(),
            has_cookie: false,
        };
        if buf.len() >= FIXED_LEN && buf[HEADER_LEN..FIXED_LEN] == MAGIC_COOKIE {
            m.has_cookie = true;
            parse_area(&buf[FIXED_LEN..], &mut m.options)?;
            // RFC 3396 section 5: the aggregate buffer is options, then
            // file, then sname.
            if let Some(v) = m.options.remove(code::OVERLOAD) {
                let [v] = v[..] else {
                    return Err(DecodeError::BadLength {
                        what: "option overload",
                        len: v.len(),
                    });
                };
                let ov = Overload::from_u8(v)?;
                if ov.uses_file() {
                    parse_area(&buf[108..236], &mut m.options)?;
                    m.file.clear();
                }
                if ov.uses_sname() {
                    parse_area(&buf[44..108], &mut m.options)?;
                    m.sname.clear();
                }
                m.options.remove(code::OVERLOAD);
            }
        }
        Ok(m)
    }

    /// Encode into a datagram payload no larger than `max_len` (clamped to
    /// at least 300 octets). Long options are split (RFC 3396) and, when the
    /// options field overflows, spilled into `file` / `sname` with an
    /// overload option. The result is zero padded to 300 octets.
    ///
    /// # Errors
    /// [`EncodeError::TooLarge`] when the options cannot fit, or
    /// [`EncodeError::FieldTooLong`] for an oversized `file` / `sname`.
    pub fn encode(&self, max_len: usize) -> Result<Vec<u8>, EncodeError> {
        if self.sname.len() > 63 {
            return Err(EncodeError::FieldTooLong("sname"));
        }
        if self.file.len() > 127 {
            return Err(EncodeError::FieldTooLong("file"));
        }
        let max_len = max_len.max(MIN_PACKET);
        let packed = pack(
            &self.options,
            max_len - FIXED_LEN,
            self.file.is_empty(),
            self.sname.is_empty(),
        )?;
        let mut out = Vec::with_capacity(MIN_PACKET.max(FIXED_LEN + packed.options.len()));
        out.extend_from_slice(&[self.op.to_u8(), self.htype, self.hlen, self.hops]);
        out.extend_from_slice(&self.xid.to_be_bytes());
        out.extend_from_slice(&self.secs.to_be_bytes());
        out.extend_from_slice(&self.flags.to_be_bytes());
        for a in [self.ciaddr, self.yiaddr, self.siaddr, self.giaddr] {
            out.extend_from_slice(&a.octets());
        }
        out.extend_from_slice(&self.chaddr);
        let mut sname = [0u8; 64];
        let mut file = [0u8; 128];
        let s = packed.sname.as_deref().unwrap_or(&self.sname);
        sname[..s.len()].copy_from_slice(s);
        let f = packed.file.as_deref().unwrap_or(&self.file);
        file[..f.len()].copy_from_slice(f);
        out.extend_from_slice(&sname);
        out.extend_from_slice(&file);
        out.extend_from_slice(&MAGIC_COOKIE);
        out.extend_from_slice(&packed.options);
        if out.len() < MIN_PACKET {
            out.resize(MIN_PACKET, 0);
        }
        Ok(out)
    }

    /// The DHCP message type, if option 53 is present and valid.
    #[must_use]
    pub fn message_type(&self) -> Option<MessageType> {
        MessageType::from_u8(self.options.get_u8(code::MESSAGE_TYPE)?)
    }

    /// Whether the BROADCAST flag is set.
    #[must_use]
    pub fn broadcast(&self) -> bool {
        self.flags & 0x8000 != 0
    }

    /// The hardware address (`chaddr[..hlen]`).
    #[must_use]
    pub fn hw_addr(&self) -> &[u8] {
        &self.chaddr[..usize::from(self.hlen.min(16))]
    }

    /// The identity used to key a client: option 61 if present, otherwise
    /// `htype` followed by the hardware address (RFC 2131 section 2.1).
    #[must_use]
    pub fn client_key(&self) -> Vec<u8> {
        if let Some(id) = self.options.get(code::CLIENT_ID) {
            let mut k = vec![1];
            k.extend_from_slice(id);
            k
        } else {
            let mut k = vec![0, self.htype];
            k.extend_from_slice(self.hw_addr());
            k
        }
    }

    /// A reply skeleton: BOOTREPLY echoing `xid`, `flags`, `giaddr`,
    /// `chaddr` and hardware type (RFC 2131 table 3).
    #[must_use]
    pub fn reply_skeleton(&self) -> Self {
        let mut r = Self::new(Op::Reply);
        r.htype = self.htype;
        r.hlen = self.hlen;
        r.xid = self.xid;
        r.flags = self.flags;
        r.giaddr = self.giaddr;
        r.chaddr = self.chaddr;
        r
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Hand-built DHCPDISCOVER laid out per RFC 2131 figure 1.
    fn discover_bytes() -> Vec<u8> {
        let mut b = vec![0u8; FIXED_LEN];
        b[0] = 1; // op BOOTREQUEST
        b[1] = 1; // htype ethernet
        b[2] = 6; // hlen
        b[4..8].copy_from_slice(&[0x39, 0x03, 0xF3, 0x26]); // xid
        b[10] = 0x80; // flags: BROADCAST
        b[28..34].copy_from_slice(&[0, 0x0b, 0x82, 0x01, 0xfc, 0x42]); // chaddr
        b[HEADER_LEN..FIXED_LEN].copy_from_slice(&MAGIC_COOKIE);
        // option 53 = DISCOVER, option 55 = [1,3,6], END
        b.extend_from_slice(&[53, 1, 1, 55, 3, 1, 3, 6, 255]);
        b
    }

    #[test]
    fn decodes_hand_built_discover() {
        let m = Message::decode(&discover_bytes()).unwrap();
        assert_eq!(m.op, Op::Request);
        assert_eq!(m.xid, 0x3903_F326);
        assert!(m.broadcast());
        assert_eq!(m.hw_addr(), &[0, 0x0b, 0x82, 0x01, 0xfc, 0x42]);
        assert_eq!(m.message_type(), Some(MessageType::Discover));
        assert_eq!(
            m.options.get(code::PARAM_REQUEST_LIST),
            Some(&[1, 3, 6][..])
        );
        assert!(m.has_cookie);
    }

    #[test]
    fn every_truncation_is_handled() {
        let full = discover_bytes();
        for cut in 0..full.len() {
            let r = Message::decode(&full[..cut]);
            if cut < HEADER_LEN {
                assert_eq!(r, Err(DecodeError::Truncated("BOOTP header")), "cut {cut}");
            } else if cut < FIXED_LEN {
                // BOOTP without a cookie: accepted, no options.
                let m = r.unwrap();
                assert!(!m.has_cookie && m.options.is_empty(), "cut {cut}");
            }
        }
        // Cutting inside option 55 (after its length byte) is an error.
        assert!(Message::decode(&full[..full.len() - 3]).is_err());
    }

    #[test]
    fn rejects_bad_op_and_hlen() {
        let mut b = discover_bytes();
        b[0] = 3;
        assert_eq!(Message::decode(&b), Err(DecodeError::BadOp(3)));
        let mut b = discover_bytes();
        b[2] = 17;
        assert_eq!(Message::decode(&b), Err(DecodeError::BadHlen(17)));
    }

    #[test]
    fn bootp_without_cookie_has_no_options() {
        // RFC 951: a 300-octet packet with a 64-octet vendor area that does
        // not start with the DHCP cookie.
        let mut b = vec![0u8; 300];
        b[0] = 1;
        b[1] = 1;
        b[2] = 6;
        b[HEADER_LEN] = 1;
        let m = Message::decode(&b).unwrap();
        assert!(!m.has_cookie);
        assert!(m.options.is_empty());
        assert_eq!(m.message_type(), None);
    }

    #[test]
    fn option_overload_file_and_sname_decode() {
        // Option 52 = 3 in the options field; option 12 in `file`, option 15
        // in `sname`; RFC 3396 aggregate order options, file, sname.
        let mut b = discover_bytes();
        b.truncate(FIXED_LEN);
        b.extend_from_slice(&[53, 1, 1, 52, 1, 3, 255]);
        b[108..108 + 6].copy_from_slice(&[12, 3, b'f', b'o', b'o', 255]);
        b[44..44 + 6].copy_from_slice(&[15, 3, b'b', b'a', b'r', 255]);
        let m = Message::decode(&b).unwrap();
        assert_eq!(m.options.get(12), Some(&b"foo"[..]));
        assert_eq!(m.options.get(15), Some(&b"bar"[..]));
        assert!(!m.options.contains(code::OVERLOAD));
        assert!(m.file.is_empty() && m.sname.is_empty());
    }

    #[test]
    fn overload_value_validation() {
        for bad in [0u8, 4, 255] {
            let mut b = discover_bytes();
            b.truncate(FIXED_LEN);
            b.extend_from_slice(&[52, 1, bad, 255]);
            assert_eq!(Message::decode(&b), Err(DecodeError::BadOverload(bad)));
        }
        let mut b = discover_bytes();
        b.truncate(FIXED_LEN);
        b.extend_from_slice(&[52, 2, 1, 1, 255]);
        assert!(matches!(
            Message::decode(&b),
            Err(DecodeError::BadLength { .. })
        ));
    }

    #[test]
    fn file_and_sname_are_nul_terminated_strings() {
        let mut b = discover_bytes();
        b[108..108 + 8].copy_from_slice(b"boot.bin");
        b[108 + 8] = 0;
        b[108 + 9] = b'x'; // after the NUL: ignored
        b[44..44 + 3].copy_from_slice(b"srv");
        let m = Message::decode(&b).unwrap();
        assert_eq!(m.file, b"boot.bin");
        assert_eq!(m.sname, b"srv");
    }

    #[test]
    fn round_trip() {
        let mut m = Message::new(Op::Reply);
        m.xid = 7;
        m.yiaddr = Ipv4Addr::new(10, 0, 0, 5);
        m.siaddr = Ipv4Addr::new(10, 0, 0, 1);
        m.chaddr[..6].copy_from_slice(&[1, 2, 3, 4, 5, 6]);
        m.file = b"pxelinux.0".to_vec();
        m.sname = b"tftp".to_vec();
        m.options.set(code::MESSAGE_TYPE, [2]);
        m.options.set(code::SERVER_ID, [10, 0, 0, 1]);
        m.options.set(code::BOOTFILE_NAME, vec![b'u'; 600]); // forces splitting
        let bytes = m.encode(1472).unwrap();
        assert!(bytes.len() >= MIN_PACKET);
        assert_eq!(Message::decode(&bytes).unwrap(), m);
    }

    #[test]
    fn encode_overloads_when_options_field_is_small() {
        let mut m = Message::new(Op::Reply);
        m.options.set(code::MESSAGE_TYPE, [2]);
        m.options.set(code::DOMAIN_NAME, vec![b'd'; 200]);
        // 300 - 240 = 60 octets of options field: must overload.
        let bytes = m.encode(300).unwrap();
        assert_eq!(bytes.len(), 300);
        let back = Message::decode(&bytes).unwrap();
        assert_eq!(back.options.get(code::DOMAIN_NAME), Some(&[b'd'; 200][..]));
        // With `file` and `sname` both in use there is nowhere to spill.
        m.file = b"f".to_vec();
        m.sname = b"s".to_vec();
        assert_eq!(m.encode(300), Err(EncodeError::TooLarge));
    }

    #[test]
    fn encode_rejects_oversize_fields() {
        let mut m = Message::new(Op::Reply);
        m.file = vec![b'a'; 128];
        assert_eq!(m.encode(576), Err(EncodeError::FieldTooLong("file")));
        m.file.clear();
        m.sname = vec![b'a'; 64];
        assert_eq!(m.encode(576), Err(EncodeError::FieldTooLong("sname")));
    }

    #[test]
    fn client_key_prefers_client_identifier() {
        let mut m = Message::decode(&discover_bytes()).unwrap();
        let by_mac = m.client_key();
        m.options.set(code::CLIENT_ID, [1, 9, 9]);
        assert_ne!(m.client_key(), by_mac);
    }

    #[test]
    fn encode_places_every_header_field_at_its_rfc2131_offset() {
        // RFC 2131 section 2, figure 1: op htype hlen hops | xid | secs flags
        // | ciaddr | yiaddr | siaddr | giaddr | chaddr(16) | sname(64) |
        // file(128) | cookie.
        let mut m = Message::new(Op::Reply);
        m.htype = 1;
        m.hlen = 6;
        m.hops = 3;
        m.xid = 0x0102_0304;
        m.secs = 0x0506;
        m.flags = 0x8000;
        m.ciaddr = Ipv4Addr::new(10, 0, 0, 1);
        m.yiaddr = Ipv4Addr::new(10, 0, 0, 2);
        m.siaddr = Ipv4Addr::new(10, 0, 0, 3);
        m.giaddr = Ipv4Addr::new(10, 0, 0, 4);
        m.chaddr[..6].copy_from_slice(&[1, 2, 3, 4, 5, 6]);
        m.sname = b"srv".to_vec();
        m.file = b"boot".to_vec();
        m.options.set(code::MESSAGE_TYPE, [2]);
        let b = m.encode(576).unwrap();
        assert_eq!(&b[..4], &[2, 1, 6, 3]);
        assert_eq!(&b[4..8], &[1, 2, 3, 4]);
        assert_eq!(&b[8..12], &[5, 6, 0x80, 0]);
        assert_eq!(&b[12..16], &[10, 0, 0, 1]);
        assert_eq!(&b[16..20], &[10, 0, 0, 2]);
        assert_eq!(&b[20..24], &[10, 0, 0, 3]);
        assert_eq!(&b[24..28], &[10, 0, 0, 4]);
        assert_eq!(&b[28..34], &[1, 2, 3, 4, 5, 6]);
        assert_eq!(&b[44..48], b"srv\0");
        assert_eq!(&b[108..113], b"boot\0");
        assert_eq!(&b[236..240], &MAGIC_COOKIE);
        assert_eq!(&b[240..244], &[53, 1, 2, 255]);
    }

    #[test]
    fn overload_areas_are_one_aggregate_without_recursion() {
        // RFC 3396 section 5: options, then file, then sname are one buffer, so
        // option 12 split over the three areas is concatenated in that order.
        // An option 52 inside an overloaded area is not followed again.
        let mut b = discover_bytes();
        b.truncate(FIXED_LEN);
        b.extend_from_slice(&[53, 1, 1, 52, 1, 3, 12, 2, b'a', b'b', 255]);
        b[108..108 + 8].copy_from_slice(&[12, 2, b'c', b'd', 52, 1, 1, 255]);
        b[44..44 + 4].copy_from_slice(&[12, 1, b'e', 255]);
        let m = Message::decode(&b).unwrap();
        assert_eq!(m.options.get(12), Some(&b"abcde"[..]));
        assert!(!m.options.contains(code::OVERLOAD));
    }

    #[test]
    fn message_type_is_a_closed_enum_and_the_raw_value_stays_readable() {
        // RFC 2132 section 9.6 and erratum 486: the valid values are 1 to 8.
        for v in 1u8..=8 {
            assert_eq!(MessageType::from_u8(v).unwrap().to_u8(), v);
        }
        for v in [0u8, 9, 10, 255] {
            assert_eq!(MessageType::from_u8(v), None, "{v}");
            let mut b = discover_bytes();
            b[HEADER_LEN + 4 + 2] = v; // the value octet of option 53
            let m = Message::decode(&b).unwrap();
            assert_eq!(m.message_type(), None);
            assert_eq!(m.options.get_u8(code::MESSAGE_TYPE), Some(v));
        }
    }
}
