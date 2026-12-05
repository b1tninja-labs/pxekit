//! Composes the URL that `DHCPv4` option 67 or `DHCPv6` option 59 should carry.
//!
//! * `DHCPv4` option 67 is "Bootfile name", code 67, one-octet length (RFC 2132 section 9.5), so
//!   the URL is limited to 255 octets.
//! * `DHCPv6` option 59 `OPT_BOOTFILE_URL` carries the URL (RFC 5970 section 3.1); an IPv6 address
//!   host MUST be enclosed in `[` `]` (RFC 5970 section 3.1, paragraph 6).
//!
//! The builder only emits paths that [`crate::sanitize_path`] accepts, so it can never advertise
//! a file the server in this crate would refuse.

use core::fmt::{self, Write as _};
use core::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::sandbox::sanitize_path;

/// The host part of a boot URL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BootHost {
    /// An IPv4 address.
    V4(Ipv4Addr),
    /// An IPv6 address (emitted in brackets). Link-local addresses need a zone, which is not
    /// supported: use a global or ULA address.
    V6(Ipv6Addr),
    /// A DNS name (letters, digits, `-`, `.`).
    Name(String),
}

impl From<IpAddr> for BootHost {
    fn from(ip: IpAddr) -> Self {
        match ip {
            IpAddr::V4(a) => Self::V4(a),
            IpAddr::V6(a) => Self::V6(a),
        }
    }
}

/// Why a URL could not be built.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BootUrlError {
    /// Unspecified, multicast or broadcast address, or a link-local IPv6 address (no zone support).
    UnusableHost,
    /// A name that is empty, too long or has characters outside letters, digits, `-`, `.`.
    BadName,
    /// Port 0.
    BadPort,
    /// The path is empty or fails the sandbox (the server would refuse it).
    BadPath,
    /// The URL does not fit the option (255 octets for `DHCPv4` option 67).
    TooLong,
}

impl fmt::Display for BootUrlError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "boot URL refused: {self:?}")
    }
}

impl std::error::Error for BootUrlError {}

fn encode_segment(seg: &str, out: &mut String) {
    for b in seg.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(char::from(b));
        } else {
            let _ = write!(out, "%{b:02X}");
        }
    }
}

/// Builds `http://host[:port]/path`. Port 80 is omitted. `path` is the plain, unencoded file path
/// (`boot/x64/bootx64.efi` or with a leading `/`); each segment is percent-encoded here.
///
/// # Errors
///
/// See [`BootUrlError`].
pub fn boot_url(host: &BootHost, port: u16, path: &str) -> Result<String, BootUrlError> {
    if port == 0 {
        return Err(BootUrlError::BadPort);
    }
    let mut url = String::from("http://");
    match host {
        BootHost::V4(a) => {
            if a.is_unspecified() || a.is_multicast() || a.is_broadcast() {
                return Err(BootUrlError::UnusableHost);
            }
            url.push_str(&a.to_string());
        }
        BootHost::V6(a) => {
            if a.is_unspecified() || a.is_multicast() || (a.segments()[0] & 0xffc0) == 0xfe80 {
                return Err(BootUrlError::UnusableHost);
            }
            url.push('[');
            url.push_str(&a.to_string());
            url.push(']');
        }
        BootHost::Name(n) => {
            let ok = !n.is_empty()
                && n.len() <= 253
                && !n.starts_with(['.', '-'])
                && n.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.');
            if !ok {
                return Err(BootUrlError::BadName);
            }
            url.push_str(n);
        }
    }
    if port != 80 {
        url.push(':');
        url.push_str(&port.to_string());
    }
    let trimmed = path.strip_prefix('/').unwrap_or(path);
    if trimmed.is_empty() {
        return Err(BootUrlError::BadPath);
    }
    let mut encoded = String::new();
    for seg in trimmed.split('/') {
        encoded.push('/');
        encode_segment(seg, &mut encoded);
    }
    if sanitize_path(&encoded).is_err() {
        return Err(BootUrlError::BadPath);
    }
    url.push_str(&encoded);
    Ok(url)
}

/// The option-data octets for `DHCPv4` option 67 (the URL itself); the caller adds code and length.
///
/// # Errors
///
/// [`BootUrlError::TooLong`] above 255 octets.
pub fn dhcpv4_option67(url: &str) -> Result<&[u8], BootUrlError> {
    if url.len() > 255 {
        return Err(BootUrlError::TooLong);
    }
    Ok(url.as_bytes())
}

/// The option-data octets for `DHCPv6` option 59 (the URL itself); the caller adds code and length.
///
/// # Errors
///
/// [`BootUrlError::TooLong`] above 65535 octets.
pub fn dhcpv6_option59(url: &str) -> Result<&[u8], BootUrlError> {
    if url.len() > usize::from(u16::MAX) {
        return Err(BootUrlError::TooLong);
    }
    Ok(url.as_bytes())
}
