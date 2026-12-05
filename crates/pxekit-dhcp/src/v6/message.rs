//! `DHCPv6` client/server message and option codec.
//!
//! Message formats: RFC 9915 section 8 (the same layout as RFC 8415). Option
//! codes: RFC 9915 section 21 and RFC 5970 section 6. Relay messages
//! (RELAY-FORW / RELAY-REPL) are not decoded.

use std::net::Ipv6Addr;

use crate::error::{DecodeError, EncodeError};
use crate::pxe::{Arch, Ndi, encode_arch_list, parse_arch_list};

/// Option codes.
pub mod code {
    /// `OPTION_CLIENTID` (RFC 9915 section 21.2).
    pub const CLIENTID: u16 = 1;
    /// `OPTION_SERVERID` (21.3).
    pub const SERVERID: u16 = 2;
    /// `OPTION_IA_NA` (21.4).
    pub const IA_NA: u16 = 3;
    /// `OPTION_IAADDR` (21.6).
    pub const IAADDR: u16 = 5;
    /// `OPTION_ORO` (21.7).
    pub const ORO: u16 = 6;
    /// `OPTION_PREFERENCE` (21.8).
    pub const PREFERENCE: u16 = 7;
    /// `OPTION_ELAPSED_TIME` (21.9).
    pub const ELAPSED_TIME: u16 = 8;
    /// `OPTION_STATUS_CODE` (21.13).
    pub const STATUS_CODE: u16 = 13;
    /// `OPTION_RAPID_COMMIT` (21.14).
    pub const RAPID_COMMIT: u16 = 14;
    /// `OPTION_INFORMATION_REFRESH_TIME` (21.23).
    pub const INFORMATION_REFRESH_TIME: u16 = 32;
    /// `OPT_BOOTFILE_URL` (RFC 5970 section 3.1).
    pub const BOOTFILE_URL: u16 = 59;
    /// `OPT_BOOTFILE_PARAM` (RFC 5970 section 3.2).
    pub const BOOTFILE_PARAM: u16 = 60;
    /// `OPTION_CLIENT_ARCH_TYPE` (RFC 5970 section 3.3).
    pub const CLIENT_ARCH_TYPE: u16 = 61;
    /// `OPTION_NII` (RFC 5970 section 3.4).
    pub const NII: u16 = 62;
}

/// `DHCPv6` client/server message types (RFC 9915 section 7.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MessageType {
    /// SOLICIT (1).
    Solicit,
    /// ADVERTISE (2).
    Advertise,
    /// REQUEST (3).
    Request,
    /// CONFIRM (4).
    Confirm,
    /// RENEW (5).
    Renew,
    /// REBIND (6).
    Rebind,
    /// REPLY (7).
    Reply,
    /// RELEASE (8).
    Release,
    /// DECLINE (9).
    Decline,
    /// RECONFIGURE (10).
    Reconfigure,
    /// INFORMATION-REQUEST (11).
    InformationRequest,
}

impl MessageType {
    fn from_u8(v: u8) -> Result<Self, DecodeError> {
        Ok(match v {
            1 => Self::Solicit,
            2 => Self::Advertise,
            3 => Self::Request,
            4 => Self::Confirm,
            5 => Self::Renew,
            6 => Self::Rebind,
            7 => Self::Reply,
            8 => Self::Release,
            9 => Self::Decline,
            10 => Self::Reconfigure,
            11 => Self::InformationRequest,
            other => return Err(DecodeError::Unsupported(other)),
        })
    }

    /// The wire value.
    #[must_use]
    pub fn to_u8(self) -> u8 {
        match self {
            Self::Solicit => 1,
            Self::Advertise => 2,
            Self::Request => 3,
            Self::Confirm => 4,
            Self::Renew => 5,
            Self::Rebind => 6,
            Self::Reply => 7,
            Self::Release => 8,
            Self::Decline => 9,
            Self::Reconfigure => 10,
            Self::InformationRequest => 11,
        }
    }
}

/// One option: code and raw value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Opt {
    /// Option code.
    pub code: u16,
    /// Option value.
    pub data: Vec<u8>,
}

impl Opt {
    /// Build an option.
    #[must_use]
    pub fn new(code: u16, data: impl Into<Vec<u8>>) -> Self {
        Self {
            code,
            data: data.into(),
        }
    }
}

fn parse_opts(mut buf: &[u8]) -> Result<Vec<Opt>, DecodeError> {
    let mut out = Vec::new();
    while !buf.is_empty() {
        let hdr = buf
            .get(..4)
            .ok_or(DecodeError::Truncated("DHCPv6 option header"))?;
        let code = u16::from_be_bytes([hdr[0], hdr[1]]);
        let len = usize::from(u16::from_be_bytes([hdr[2], hdr[3]]));
        let data = buf
            .get(4..4 + len)
            .ok_or(DecodeError::OptionTruncated(code.into()))?;
        out.push(Opt::new(code, data));
        buf = &buf[4 + len..];
    }
    Ok(out)
}

fn put_opts(out: &mut Vec<u8>, opts: &[Opt]) -> Result<(), EncodeError> {
    for o in opts {
        let len =
            u16::try_from(o.data.len()).map_err(|_| EncodeError::ValueTooLong("DHCPv6 option"))?;
        out.extend_from_slice(&o.code.to_be_bytes());
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(&o.data);
    }
    Ok(())
}

/// An IA Address option (RFC 9915 section 21.6).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IaAddr {
    /// The address.
    pub addr: Ipv6Addr,
    /// Preferred lifetime.
    pub preferred: u32,
    /// Valid lifetime.
    pub valid: u32,
    /// Nested options (for example a status code).
    pub options: Vec<Opt>,
}

/// An `IA_NA` option (RFC 9915 section 21.4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IaNa {
    /// Identity association id.
    pub iaid: u32,
    /// T1.
    pub t1: u32,
    /// T2.
    pub t2: u32,
    /// Nested options (addresses, status code).
    pub options: Vec<Opt>,
}

impl IaNa {
    /// Decode the value of an `IA_NA` option.
    ///
    /// # Errors
    /// A [`DecodeError`] when shorter than 12 octets or the nested options
    /// are malformed.
    pub fn decode(v: &[u8]) -> Result<Self, DecodeError> {
        let h = v.get(..12).ok_or(DecodeError::Truncated("IA_NA"))?;
        Ok(Self {
            iaid: u32::from_be_bytes([h[0], h[1], h[2], h[3]]),
            t1: u32::from_be_bytes([h[4], h[5], h[6], h[7]]),
            t2: u32::from_be_bytes([h[8], h[9], h[10], h[11]]),
            options: parse_opts(&v[12..])?,
        })
    }

    /// Encode as an option value.
    ///
    /// # Errors
    /// [`EncodeError::ValueTooLong`] for oversized nested options.
    pub fn encode(&self) -> Result<Vec<u8>, EncodeError> {
        let mut o = Vec::new();
        o.extend_from_slice(&self.iaid.to_be_bytes());
        o.extend_from_slice(&self.t1.to_be_bytes());
        o.extend_from_slice(&self.t2.to_be_bytes());
        put_opts(&mut o, &self.options)?;
        Ok(o)
    }

    /// The nested IA address options.
    #[must_use]
    pub fn addresses(&self) -> Vec<IaAddr> {
        self.options
            .iter()
            .filter(|o| o.code == code::IAADDR)
            .filter_map(|o| IaAddr::decode(&o.data).ok())
            .collect()
    }
}

impl IaAddr {
    /// Decode the value of an IAADDR option.
    ///
    /// # Errors
    /// A [`DecodeError`] when shorter than 24 octets or nested options are
    /// malformed.
    pub fn decode(v: &[u8]) -> Result<Self, DecodeError> {
        let h = v.get(..24).ok_or(DecodeError::Truncated("IAADDR"))?;
        let mut a = [0u8; 16];
        a.copy_from_slice(&h[..16]);
        Ok(Self {
            addr: Ipv6Addr::from(a),
            preferred: u32::from_be_bytes([h[16], h[17], h[18], h[19]]),
            valid: u32::from_be_bytes([h[20], h[21], h[22], h[23]]),
            options: parse_opts(&v[24..])?,
        })
    }

    /// Encode as an option value.
    ///
    /// # Errors
    /// [`EncodeError::ValueTooLong`] for oversized nested options.
    pub fn encode(&self) -> Result<Vec<u8>, EncodeError> {
        let mut o = self.addr.octets().to_vec();
        o.extend_from_slice(&self.preferred.to_be_bytes());
        o.extend_from_slice(&self.valid.to_be_bytes());
        put_opts(&mut o, &self.options)?;
        Ok(o)
    }
}

/// A Status Code option value (RFC 9915 section 21.13).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StatusCode {
    /// Status code; 0 is Success, 2 is `NoAddrsAvail`.
    pub status: u16,
    /// UTF-8 message.
    pub message: String,
}

impl StatusCode {
    /// Success (0).
    pub const SUCCESS: u16 = 0;
    /// `NoAddrsAvail` (2).
    pub const NO_ADDRS_AVAIL: u16 = 2;

    /// Decode the option value; the message is lossily converted.
    ///
    /// # Errors
    /// [`DecodeError::Truncated`] under two octets.
    pub fn decode(v: &[u8]) -> Result<Self, DecodeError> {
        let h = v.get(..2).ok_or(DecodeError::Truncated("status code"))?;
        Ok(Self {
            status: u16::from_be_bytes([h[0], h[1]]),
            message: String::from_utf8_lossy(&v[2..]).into_owned(),
        })
    }

    /// Encode as an option value.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut o = self.status.to_be_bytes().to_vec();
        o.extend_from_slice(self.message.as_bytes());
        o
    }
}

/// Decode `OPT_BOOTFILE_PARAM` (RFC 5970 section 3.2): repeated
/// `param-len(2) parameter`.
///
/// # Errors
/// A [`DecodeError`] when a parameter runs past the option.
pub fn parse_bootfile_params(mut v: &[u8]) -> Result<Vec<Vec<u8>>, DecodeError> {
    let mut out = Vec::new();
    while !v.is_empty() {
        let h = v
            .get(..2)
            .ok_or(DecodeError::Truncated("boot file parameter"))?;
        let len = usize::from(u16::from_be_bytes([h[0], h[1]]));
        let p = v
            .get(2..2 + len)
            .ok_or(DecodeError::Truncated("boot file parameter"))?;
        out.push(p.to_vec());
        v = &v[2 + len..];
    }
    Ok(out)
}

/// A `DHCPv6` client/server message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Message {
    /// Message type.
    pub msg_type: MessageType,
    /// 24-bit transaction id.
    pub xid: [u8; 3],
    /// Options in wire order.
    pub options: Vec<Opt>,
}

impl Message {
    /// A message with no options.
    #[must_use]
    pub fn new(msg_type: MessageType, xid: [u8; 3]) -> Self {
        Self {
            msg_type,
            xid,
            options: Vec::new(),
        }
    }

    /// Decode a datagram payload. Never panics; allocation is bounded by the
    /// input length.
    ///
    /// # Errors
    /// A [`DecodeError`] for short input, unsupported types (including relay
    /// messages) and malformed options.
    pub fn decode(buf: &[u8]) -> Result<Self, DecodeError> {
        let h = buf
            .get(..4)
            .ok_or(DecodeError::Truncated("DHCPv6 header"))?;
        Ok(Self {
            msg_type: MessageType::from_u8(h[0])?,
            xid: [h[1], h[2], h[3]],
            options: parse_opts(&buf[4..])?,
        })
    }

    /// Encode to a datagram payload.
    ///
    /// # Errors
    /// [`EncodeError::ValueTooLong`] for an option over 65535 octets.
    pub fn encode(&self) -> Result<Vec<u8>, EncodeError> {
        let mut o = vec![self.msg_type.to_u8(), self.xid[0], self.xid[1], self.xid[2]];
        put_opts(&mut o, &self.options)?;
        Ok(o)
    }

    /// The first option with `code`.
    #[must_use]
    pub fn get(&self, code: u16) -> Option<&[u8]> {
        self.options
            .iter()
            .find(|o| o.code == code)
            .map(|o| o.data.as_slice())
    }

    /// Replace or append an option.
    pub fn set(&mut self, code: u16, data: impl Into<Vec<u8>>) {
        let data = data.into();
        if let Some(o) = self.options.iter_mut().find(|o| o.code == code) {
            o.data = data;
        } else {
            self.options.push(Opt { code, data });
        }
    }

    /// The Client Identifier (a DUID, opaque here).
    #[must_use]
    pub fn client_id(&self) -> Option<&[u8]> {
        self.get(code::CLIENTID)
    }

    /// The Server Identifier.
    #[must_use]
    pub fn server_id(&self) -> Option<&[u8]> {
        self.get(code::SERVERID)
    }

    /// The codes in the Option Request option (a list of 16-bit codes); an
    /// odd-length option yields `None`.
    #[must_use]
    pub fn oro(&self) -> Option<Vec<u16>> {
        let v = self.get(code::ORO)?;
        if v.len() % 2 != 0 {
            return None;
        }
        Some(
            v.chunks_exact(2)
                .map(|c| u16::from_be_bytes([c[0], c[1]]))
                .collect(),
        )
    }

    /// Every `IA_NA` option, decoded; malformed ones are skipped.
    #[must_use]
    pub fn ia_nas(&self) -> Vec<IaNa> {
        self.options
            .iter()
            .filter(|o| o.code == code::IA_NA)
            .filter_map(|o| IaNa::decode(&o.data).ok())
            .collect()
    }

    /// The client architecture types (RFC 5970 section 3.3).
    ///
    /// # Errors
    /// A [`DecodeError`] if the option is present but malformed.
    pub fn client_arch(&self) -> Result<Option<Vec<Arch>>, DecodeError> {
        self.get(code::CLIENT_ARCH_TYPE)
            .map(parse_arch_list)
            .transpose()
    }

    /// The client network interface identifier (RFC 5970 section 3.4).
    ///
    /// # Errors
    /// A [`DecodeError`] if the option is present but malformed.
    pub fn nii(&self) -> Result<Option<Ndi>, DecodeError> {
        self.get(code::NII).map(Ndi::parse).transpose()
    }

    /// Set the architecture option.
    pub fn set_client_arch(&mut self, archs: &[Arch]) {
        self.set(code::CLIENT_ARCH_TYPE, encode_arch_list(archs));
    }

    /// Set the Option Request option.
    pub fn set_oro(&mut self, codes: &[u16]) {
        self.set(
            code::ORO,
            codes
                .iter()
                .flat_map(|c| c.to_be_bytes())
                .collect::<Vec<_>>(),
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hand_built_information_request() {
        // RFC 9915 section 8: msg-type(1) transaction-id(3) options. One
        // ORO (code 6) asking for boot file URL (59) and params (60), one
        // client id (code 1).
        let b = [
            11, 0xAB, 0xCD, 0xEF, //
            0, 1, 0, 4, 0xDE, 0xAD, 0xBE, 0xEF, //
            0, 6, 0, 4, 0, 59, 0, 60,
        ];
        let m = Message::decode(&b).unwrap();
        assert_eq!(m.msg_type, MessageType::InformationRequest);
        assert_eq!(m.xid, [0xAB, 0xCD, 0xEF]);
        assert_eq!(m.client_id(), Some(&[0xDE, 0xAD, 0xBE, 0xEF][..]));
        assert_eq!(
            m.oro(),
            Some(vec![code::BOOTFILE_URL, code::BOOTFILE_PARAM])
        );
        assert_eq!(m.encode().unwrap(), b);
    }

    #[test]
    fn rfc5970_option_numbers() {
        // RFC 5970 section 6 table.
        assert_eq!(
            (
                code::BOOTFILE_URL,
                code::BOOTFILE_PARAM,
                code::CLIENT_ARCH_TYPE,
                code::NII
            ),
            (59, 60, 61, 62)
        );
    }

    #[test]
    fn arch_and_nii_options() {
        // RFC 5970 sections 3.3 / 3.4: arch list of 16-bit types, NII of 3.
        let mut m = Message::new(MessageType::Solicit, [0, 0, 1]);
        m.set(code::CLIENT_ARCH_TYPE, [0, 7, 0, 0]);
        m.set(code::NII, [1, 3, 16]);
        assert_eq!(m.client_arch().unwrap(), Some(vec![Arch(7), Arch(0)]));
        let n = m.nii().unwrap().unwrap();
        assert_eq!((n.kind, n.major, n.minor), (1, 3, 16));
        m.set(code::CLIENT_ARCH_TYPE, [0, 7, 0]);
        assert!(m.client_arch().is_err());
        m.set(code::CLIENT_ARCH_TYPE, []);
        assert!(m.client_arch().is_err());
        m.set(code::NII, [1, 3]);
        assert!(m.nii().is_err());
    }

    #[test]
    fn bootfile_params_rfc5970_layout() {
        // Section 3.2: sequence of param-len(2) + UTF-8 parameter.
        let v = [0, 3, b'a', b'b', b'c', 0, 0, 0, 1, b'z'];
        assert_eq!(
            parse_bootfile_params(&v).unwrap(),
            vec![b"abc".to_vec(), vec![], b"z".to_vec()]
        );
        assert!(parse_bootfile_params(&[0]).is_err());
        assert!(parse_bootfile_params(&[0, 2, 1]).is_err());
        assert_eq!(parse_bootfile_params(&[]).unwrap(), Vec::<Vec<u8>>::new());
    }

    #[test]
    fn ia_na_round_trip_and_truncation() {
        let ia = IaNa {
            iaid: 1,
            t1: 2,
            t2: 3,
            options: vec![Opt::new(
                code::STATUS_CODE,
                StatusCode {
                    status: StatusCode::NO_ADDRS_AVAIL,
                    message: "none".into(),
                }
                .encode(),
            )],
        };
        let b = ia.encode().unwrap();
        assert_eq!(IaNa::decode(&b).unwrap(), ia);
        for cut in 0..b.len() {
            let r = IaNa::decode(&b[..cut]);
            // 12 = header only (no options): fine. Within the status option: error.
            assert_eq!(r.is_ok(), cut == 12, "cut {cut}");
        }
        let ad = IaAddr {
            addr: "2001:db8::1".parse().unwrap(),
            preferred: 10,
            valid: 20,
            options: vec![],
        };
        assert_eq!(IaAddr::decode(&ad.encode().unwrap()).unwrap(), ad);
        assert!(IaAddr::decode(&[0; 23]).is_err());
    }

    #[test]
    fn rejects_short_unsupported_and_truncated() {
        assert!(Message::decode(&[]).is_err());
        assert!(Message::decode(&[1, 0, 0]).is_err());
        // RELAY-FORW (12) and unknown types are unsupported.
        assert_eq!(
            Message::decode(&[12, 0, 0, 0]),
            Err(DecodeError::Unsupported(12))
        );
        assert_eq!(
            Message::decode(&[0, 0, 0, 0]),
            Err(DecodeError::Unsupported(0))
        );
        let full = [1u8, 0, 0, 1, 0, 1, 0, 2, 9, 9];
        for cut in 4..full.len() {
            let r = Message::decode(&full[..cut]);
            assert_eq!(r.is_ok(), cut == 4 || cut == full.len(), "cut {cut}");
        }
    }

    #[test]
    fn status_code_codec() {
        let s = StatusCode::decode(&[0, 2, b'h', b'i']).unwrap();
        assert_eq!((s.status, s.message.as_str()), (2, "hi"));
        assert!(StatusCode::decode(&[0]).is_err());
        assert_eq!(s.encode(), [0, 2, b'h', b'i']);
    }

    #[test]
    fn oro_odd_length_is_none() {
        let mut m = Message::new(MessageType::Solicit, [0; 3]);
        m.set(code::ORO, [0, 59, 0]);
        assert_eq!(m.oro(), None);
    }

    #[test]
    fn encode_rejects_huge_option() {
        let mut m = Message::new(MessageType::Reply, [0; 3]);
        m.set(code::CLIENTID, vec![0u8; 70_000]);
        assert!(m.encode().is_err());
    }
}
