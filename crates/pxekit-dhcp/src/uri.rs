//! Boot URIs: the RFC 3986 grammar check, and the two boot-URI policies built on it.
//!
//! The grammar is RFC 3986 Appendix A (read through the `rfc_*` tools, 2026-12-05): `URI`, `hier-part`,
//! `authority`, `host`, `IP-literal`, `IPv6address`, `IPv4address`, `reg-name`, `path-abempty`, `pchar`,
//! `query`, `fragment` and `pct-encoded`. The `host` rule is ambiguous between `IPv4address` and
//! `reg-name`, and section 3.2.2 settles it with "first match wins": a host that matches `IPv4address`
//! is an address, so `01.2.3.4` (a leading zero is not a `dec-octet`) is a registered name, never the
//! address `1.2.3.4`.
//!
//! Two policies sit on top, each with the source that says it:
//!
//! - [`BootUri::http_boot`]: the URI a `DHCPv4` server puts in option 67 for UEFI HTTP Boot. UEFI 2.11
//!   24.7.8 shows `http://reg-name:port/boot/image`, `http://ipv4:port/boot/image` and
//!   `http://ipv6:port/boot/image`, the port optional; 24.7.3 mentions TLS only as "consumed if HTTPS is
//!   needed", and the lab server has no TLS, so `https` is refused (ROADMAP `httpboot.uri`).
//! - [`BootUri::boot_file_url`]: the Boot File URL of `DHCPv6` option 59. RFC 5970 section 3.1 says the
//!   string "MUST comply with STD 66" (RFC 3986) and that an IPv6 host is enclosed in `[` and `]`; section
//!   5 puts no constraint on the protocol, so allowing only `tftp` (RFC 3617) and `http` is this lab
//!   server's choice (ROADMAP `dhcp6.bootfile-url`).
//!
//! Neither policy accepts user information or a fragment. That is policy, not grammar: a boot loader asks
//! for what comes before the fragment, and credentials in an address that is broadcast to a whole link
//! are an accident waiting to happen.

use std::fmt;
use std::net::{Ipv4Addr, Ipv6Addr};

/// Why a string is not an acceptable boot URI.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UriError {
    /// Nothing at all.
    Empty,
    /// A byte outside the URI character set (controls, space, non-ASCII, and the delimiters that RFC 3986
    /// leaves out of every component), at this offset within the component that holds it (within the
    /// whole text for a control or non-ASCII byte).
    BadChar(usize),
    /// A `%` not followed by two hexadecimal digits.
    BadPercentEncoding,
    /// The text before the first `:` is not a `scheme`.
    BadScheme,
    /// The `host` is neither an `IP-literal`, an `IPv4address` nor a `reg-name`, or a `[` has no `]`.
    BadHost,
    /// The `port` is not digits, or is above 65535.
    BadPort,
    /// The scheme requires an authority (`//host`) and there is none.
    MissingAuthority,
    /// An empty host: RFC 3986 3.2.2 says `http` considers it invalid, and the other accepted scheme
    /// names a server too.
    EmptyHost,
    /// The URI carries user information (`user@`), which the policy does not accept.
    UserInfo,
    /// The URI carries a fragment, which the policy does not accept.
    Fragment,
    /// `https`: refused in version 1, the lab server has no TLS.
    HttpsRefused,
    /// A scheme the policy does not accept.
    SchemeNotAllowed,
    /// The URI is longer than the option that carries it can hold.
    TooLong,
    /// The host is a registered name and the policy needs an address.
    NotAnAddress,
}

impl fmt::Display for UriError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Empty => "empty URI",
            Self::BadChar(_) => "character not allowed in a URI",
            Self::BadPercentEncoding => "bad percent-encoding",
            Self::BadScheme => "bad scheme",
            Self::BadHost => "bad host",
            Self::BadPort => "bad port",
            Self::MissingAuthority => "no authority",
            Self::EmptyHost => "empty host",
            Self::UserInfo => "user information is not accepted",
            Self::Fragment => "fragment is not accepted",
            Self::HttpsRefused => "https is refused: no TLS",
            Self::SchemeNotAllowed => "scheme not allowed",
            Self::TooLong => "URI too long for its option",
            Self::NotAnAddress => "host is a name, not an address",
        })
    }
}

impl std::error::Error for UriError {}

/// What the `host` rule matched, after "first match wins" (RFC 3986 3.2.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostKind {
    /// `IPv4address`.
    Ipv4(Ipv4Addr),
    /// `[` `IPv6address` `]`.
    Ipv6(Ipv6Addr),
    /// `[` `IPvFuture` `]`: grammatical, but nothing here can resolve it.
    IpvFuture,
    /// `reg-name`: needs a name server to become an address.
    RegName,
}

/// The components of a URI that matched the grammar. Borrowed from the input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Uri<'a> {
    /// The scheme as written (case-insensitive, RFC 3986 3.1).
    pub scheme: &'a str,
    /// The authority, when the URI has `//`.
    pub authority: Option<Authority<'a>>,
    /// The path, possibly empty.
    pub path: &'a str,
    /// The query, without the `?`.
    pub query: Option<&'a str>,
    /// The fragment, without the `#`.
    pub fragment: Option<&'a str>,
}

/// An `authority`: `[ userinfo "@" ] host [ ":" port ]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Authority<'a> {
    /// The user information, without the `@`.
    pub userinfo: Option<&'a str>,
    /// The host text (brackets included for an IP literal).
    pub host: &'a str,
    /// What the host is.
    pub kind: HostKind,
    /// The port, when digits follow the colon.
    pub port: Option<u16>,
}

fn unreserved(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~')
}

fn sub_delim(b: u8) -> bool {
    matches!(
        b,
        b'!' | b'$' | b'&' | b'\'' | b'(' | b')' | b'*' | b'+' | b',' | b';' | b'='
    )
}

/// Check that every octet of `s` is in `allowed` or part of a `pct-encoded`; returns the offset of the
/// first offender.
fn check_chars(s: &str, allowed: impl Fn(u8) -> bool) -> Result<(), UriError> {
    let b = s.as_bytes();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' {
            let ok = b.get(i + 1).is_some_and(u8::is_ascii_hexdigit)
                && b.get(i + 2).is_some_and(u8::is_ascii_hexdigit);
            if !ok {
                return Err(UriError::BadPercentEncoding);
            }
            i += 3;
        } else if allowed(b[i]) {
            i += 1;
        } else {
            return Err(UriError::BadChar(i));
        }
    }
    Ok(())
}

fn pchar(b: u8) -> bool {
    unreserved(b) || sub_delim(b) || b == b':' || b == b'@'
}

/// `dec-octet` (RFC 3986 Appendix A): no leading zero, 0 to 255.
fn dec_octet(s: &str) -> Option<u8> {
    let b = s.as_bytes();
    if b.is_empty() || b.len() > 3 || !b.iter().all(u8::is_ascii_digit) {
        return None;
    }
    if b.len() > 1 && b[0] == b'0' {
        return None;
    }
    s.parse().ok()
}

/// `IPv4address`.
fn ipv4(s: &str) -> Option<Ipv4Addr> {
    let mut o = [0u8; 4];
    let mut parts = s.split('.');
    for slot in &mut o {
        *slot = dec_octet(parts.next()?)?;
    }
    parts.next().is_none().then(|| Ipv4Addr::from(o))
}

fn h16(s: &str) -> Option<u16> {
    if s.is_empty() || s.len() > 4 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    u16::from_str_radix(s, 16).ok()
}

/// `IPv6address`, by counting the 16-bit groups on each side of the one `::` the grammar allows. Eight
/// groups without `::`; with it, the groups on both sides total at most seven (the nine alternatives
/// of the rule allow exactly the pairs `left + right <= 7`); an embedded `IPv4address` is the last
/// two groups.
fn ipv6(s: &str) -> Option<Ipv6Addr> {
    fn groups(part: &str, last_may_be_v4: bool, out: &mut Vec<u16>) -> Option<()> {
        if part.is_empty() {
            return Some(());
        }
        let mut it = part.split(':').peekable();
        while let Some(g) = it.next() {
            if it.peek().is_none() && last_may_be_v4 && g.contains('.') {
                let a = ipv4(g)?.octets();
                out.push(u16::from_be_bytes([a[0], a[1]]));
                out.push(u16::from_be_bytes([a[2], a[3]]));
            } else {
                out.push(h16(g)?);
            }
        }
        Some(())
    }
    let (mut left, mut right) = (Vec::new(), Vec::new());
    match s.split_once("::") {
        None => {
            groups(s, true, &mut left)?;
            if left.len() != 8 {
                return None;
            }
        }
        Some((l, r)) => {
            if r.contains("::") {
                return None;
            }
            // A part that ends in ':' (":::") leaves an empty group, which h16 refuses.
            groups(l, false, &mut left)?;
            groups(r, true, &mut right)?;
            if left.len() + right.len() > 7 {
                return None;
            }
        }
    }
    let mut all = [0u16; 8];
    let tail = right.len();
    all[..left.len()].copy_from_slice(&left);
    if s.contains("::") {
        all[8 - tail..].copy_from_slice(&right);
    }
    Some(Ipv6Addr::from(all))
}

/// `IPvFuture = "v" 1*HEXDIG "." 1*( unreserved / sub-delims / ":" )`.
fn ipv_future(s: &str) -> bool {
    let b = s.as_bytes();
    if !b.first().is_some_and(|c| c.eq_ignore_ascii_case(&b'v')) {
        return false;
    }
    let rest = &s[1..];
    let Some((hex, tail)) = rest.split_once('.') else {
        return false;
    };
    !hex.is_empty()
        && hex.bytes().all(|c| c.is_ascii_hexdigit())
        && !tail.is_empty()
        && tail
            .bytes()
            .all(|c| unreserved(c) || sub_delim(c) || c == b':')
}

fn port(s: &str) -> Result<Option<u16>, UriError> {
    if s.is_empty() {
        return Ok(None); // `port = *DIGIT`: the colon may stand alone.
    }
    if s.len() > 5 || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(UriError::BadPort);
    }
    s.parse().map(Some).map_err(|_| UriError::BadPort)
}

fn authority(a: &str) -> Result<Authority<'_>, UriError> {
    let (userinfo, hostport) = match a.split_once('@') {
        Some((u, h)) => {
            check_chars(u, |b| unreserved(b) || sub_delim(b) || b == b':')?;
            (Some(u), h)
        }
        None => (None, a),
    };
    let (host, kind, port_text) = if let Some(rest) = hostport.strip_prefix('[') {
        let end = rest.find(']').ok_or(UriError::BadHost)?;
        let (inner, after) = (&rest[..end], &rest[end + 1..]);
        let kind = if let Some(v6) = ipv6(inner) {
            HostKind::Ipv6(v6)
        } else if ipv_future(inner) {
            HostKind::IpvFuture
        } else {
            return Err(UriError::BadHost);
        };
        let port_text = match after {
            "" => "",
            _ => after.strip_prefix(':').ok_or(UriError::BadHost)?,
        };
        (&hostport[..end + 2], kind, port_text)
    } else {
        let (host, port_text) = match hostport.rfind(':') {
            Some(i) => (&hostport[..i], &hostport[i + 1..]),
            None => (hostport, ""),
        };
        let kind = if let Some(a) = ipv4(host) {
            HostKind::Ipv4(a)
        } else {
            // reg-name = *( unreserved / pct-encoded / sub-delims )
            check_chars(host, |b| unreserved(b) || sub_delim(b)).map_err(|_| UriError::BadHost)?;
            HostKind::RegName
        };
        (host, kind, port_text)
    };
    Ok(Authority {
        userinfo,
        host,
        kind,
        port: port(port_text)?,
    })
}

fn scheme(s: &str) -> bool {
    let b = s.as_bytes();
    b.first().is_some_and(u8::is_ascii_alphabetic)
        && b.iter()
            .all(|&c| c.is_ascii_alphanumeric() || matches!(c, b'+' | b'-' | b'.'))
}

/// Check `s` against the `URI` rule of RFC 3986 Appendix A and split it into its components.
///
/// # Errors
/// A [`UriError`] naming the first rule `s` breaks. The grammar allows an empty `reg-name`, so
/// `http:///x` parses here; the policies reject it.
pub fn parse(s: &str) -> Result<Uri<'_>, UriError> {
    if s.is_empty() {
        return Err(UriError::Empty);
    }
    if let Some(i) = s
        .bytes()
        .position(|b| !b.is_ascii() || b.is_ascii_control())
    {
        return Err(UriError::BadChar(i));
    }
    let (before_fragment, fragment) = match s.split_once('#') {
        Some((a, f)) => (a, Some(f)),
        None => (s, None),
    };
    let (before_query, query) = match before_fragment.split_once('?') {
        Some((a, q)) => (a, Some(q)),
        None => (before_fragment, None),
    };
    let query_ok = |b: u8| pchar(b) || b == b'/' || b == b'?';
    for part in [query, fragment].into_iter().flatten() {
        check_chars(part, query_ok)?;
    }
    let (scheme_text, rest) = before_query.split_once(':').ok_or(UriError::BadScheme)?;
    if !scheme(scheme_text) {
        return Err(UriError::BadScheme);
    }
    let (authority, path) = match rest.strip_prefix("//") {
        Some(after) => {
            let end = after.find('/').unwrap_or(after.len());
            (Some(self::authority(&after[..end])?), &after[end..])
        }
        None => (None, rest),
    };
    // path-abempty / path-absolute / path-rootless / path-empty all use pchar and "/".
    check_chars(path, |b| pchar(b) || b == b'/')?;
    Ok(Uri {
        scheme: scheme_text,
        authority,
        path,
        query,
        fragment,
    })
}

/// The schemes the boot policies accept.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BootScheme {
    /// `http`.
    Http,
    /// `tftp` (RFC 3617).
    Tftp,
}

/// A boot URI that passed the grammar and one of the two policies.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BootUri {
    text: String,
    scheme: BootScheme,
    host: HostKind,
    port: Option<u16>,
}

/// The longest value a `DHCPv4` option holds (RFC 2132 section 2).
pub const MAX_V4_OPTION_VALUE: usize = 255;

impl BootUri {
    fn build(text: &str, allowed: &[BootScheme]) -> Result<Self, UriError> {
        let u = parse(text)?;
        let scheme = if u.scheme.eq_ignore_ascii_case("http") {
            BootScheme::Http
        } else if u.scheme.eq_ignore_ascii_case("tftp") {
            BootScheme::Tftp
        } else if u.scheme.eq_ignore_ascii_case("https") {
            return Err(UriError::HttpsRefused);
        } else {
            return Err(UriError::SchemeNotAllowed);
        };
        if !allowed.contains(&scheme) {
            return Err(UriError::SchemeNotAllowed);
        }
        let a = u.authority.ok_or(UriError::MissingAuthority)?;
        if a.userinfo.is_some() {
            return Err(UriError::UserInfo);
        }
        if u.fragment.is_some() {
            return Err(UriError::Fragment);
        }
        if a.host.is_empty() {
            return Err(UriError::EmptyHost);
        }
        Ok(Self {
            text: text.to_owned(),
            scheme,
            host: a.kind,
            port: a.port,
        })
    }

    /// The UEFI HTTP Boot URI of option 67: an absolute `http` URI that fits in one option.
    ///
    /// # Errors
    /// A [`UriError`]: grammar, `https` ([`UriError::HttpsRefused`]), any other scheme, no host, user
    /// information, a fragment, or more than [`MAX_V4_OPTION_VALUE`] octets.
    pub fn http_boot(text: &str) -> Result<Self, UriError> {
        if text.len() > MAX_V4_OPTION_VALUE {
            return Err(UriError::TooLong);
        }
        Self::build(text, &[BootScheme::Http])
    }

    /// As [`Self::http_boot`] with no 255-octet limit, for a value the server splits over several
    /// instances of the option (RFC 3396) or the `file` field's reach does not matter. The 65535-octet
    /// ceiling of the longest option still holds.
    ///
    /// # Errors
    /// As [`Self::http_boot`] except [`UriError::TooLong`] needs over 65535 octets.
    pub fn http_boot_long(text: &str) -> Result<Self, UriError> {
        if text.len() > usize::from(u16::MAX) {
            return Err(UriError::TooLong);
        }
        Self::build(text, &[BootScheme::Http])
    }

    /// The Boot File URL of `DHCPv6` option 59: `tftp` or `http`.
    ///
    /// # Errors
    /// A [`UriError`], as [`Self::http_boot`] but with `tftp` accepted and no length limit below the
    /// 65535 octets of a `DHCPv6` option.
    pub fn boot_file_url(text: &str) -> Result<Self, UriError> {
        if text.len() > usize::from(u16::MAX) {
            return Err(UriError::TooLong);
        }
        Self::build(text, &[BootScheme::Http, BootScheme::Tftp])
    }

    /// The URI as given.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.text
    }

    /// The scheme.
    #[must_use]
    pub fn scheme(&self) -> BootScheme {
        self.scheme
    }

    /// What the host is.
    #[must_use]
    pub fn host(&self) -> HostKind {
        self.host
    }

    /// The port, if the URI names one.
    #[must_use]
    pub fn port(&self) -> Option<u16> {
        self.port
    }

    /// Whether a client needs a name server to use this URI: the host is a registered name.
    #[must_use]
    pub fn needs_name_server(&self) -> bool {
        matches!(self.host, HostKind::RegName)
    }

    /// The lab-server rule of ROADMAP `httpboot.uri`: the host is an `IPv4address` or an `IPv6address`,
    /// so no DNS is needed.
    ///
    /// # Errors
    /// [`UriError::NotAnAddress`] for a registered name or an `IPvFuture`.
    pub fn require_ip_literal(&self) -> Result<(), UriError> {
        match self.host {
            HostKind::Ipv4(_) | HostKind::Ipv6(_) => Ok(()),
            HostKind::IpvFuture | HostKind::RegName => Err(UriError::NotAnAddress),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uefi_24_7_8_forms_parse() {
        // UEFI 2.11 24.7.8 prints three forms, the port optional.
        let u = parse("http://boot.example:8080/boot/image").unwrap();
        let a = u.authority.unwrap();
        assert_eq!(a.kind, HostKind::RegName);
        assert_eq!(a.port, Some(8080));
        assert_eq!(u.path, "/boot/image");
        let u = parse("http://192.168.1.1:80/boot/image").unwrap();
        assert_eq!(
            u.authority.unwrap().kind,
            HostKind::Ipv4(Ipv4Addr::new(192, 168, 1, 1))
        );
        let u = parse("http://[2001:db8::1]:8080/boot/image").unwrap();
        assert_eq!(
            u.authority.unwrap().kind,
            HostKind::Ipv6("2001:db8::1".parse().unwrap())
        );
        assert_eq!(
            parse("http://[::1]/boot").unwrap().authority.unwrap().port,
            None
        );
    }

    #[test]
    fn first_match_wins_makes_leading_zero_hosts_names() {
        // RFC 3986 3.2.2: only a dec-octet without a leading zero makes an IPv4address.
        for h in ["01.2.3.4", "1.2.3", "1.2.3.4.5", "256.1.1.1", "1.2.3.04"] {
            let s = format!("http://{h}/x");
            let a = parse(&s).unwrap().authority.unwrap();
            assert_eq!(a.kind, HostKind::RegName, "{h}");
        }
        for h in ["0.0.0.0", "255.255.255.255", "10.0.0.1"] {
            let s = format!("http://{h}/x");
            let a = parse(&s).unwrap().authority.unwrap();
            assert!(matches!(a.kind, HostKind::Ipv4(_)), "{h}");
        }
    }

    #[test]
    fn ipv6_literal_groups_follow_the_nine_alternatives() {
        let ok = [
            "::",
            "::1",
            "1::",
            "1:2:3:4:5:6:7:8",
            "1:2:3:4:5:6:7::",
            "::2:3:4:5:6:7:8",
            "::ffff:192.0.2.1",
            "1:2:3:4:5:6:1.2.3.4",
            "fedc:ba98:7654:3210:fedc:ba98:7654:3210",
            "1::8",
            "0:0:0:0:0:0:0:0",
        ];
        for s in ok {
            assert!(ipv6(s).is_some(), "{s}");
            // The standard library agrees on every accepted form.
            assert_eq!(ipv6(s), s.parse::<Ipv6Addr>().ok(), "{s}");
        }
        let bad = [
            "",
            ":",
            ":::",
            "1:2:3:4:5:6:7",
            "1:2:3:4:5:6:7:8:9",
            "1::2::3",
            "12345::",
            "00001::",
            "g::",
            "1:2:3:4:5:6:7:8::",
            "::1:2:3:4:5:6:7:8",
            "1:2:3:4:5:6::1.2.3.4",
            "::1.2.3",
            "::1.2.3.4:1",
            "::01.2.3.4",
            ":1:2:3:4:5:6:7",
            "1:2:3:4:5:6:7:",
        ];
        for s in bad {
            assert!(ipv6(s).is_none(), "{s}");
        }
    }

    #[test]
    fn ipv6_values_match_the_standard_library_for_every_split() {
        // Cross-check: build every legal shape from eight distinct groups and compare.
        let g = ["1", "2", "3", "4", "5", "6", "7", "8"];
        for left in 0..=7 {
            for right in 0..=(7 - left) {
                let l = g[..left].join(":");
                let r = g[8 - right..].join(":");
                let s = format!("{l}::{r}");
                assert_eq!(ipv6(&s), s.parse::<Ipv6Addr>().ok(), "{s}");
                assert!(ipv6(&s).is_some(), "{s}");
            }
        }
    }

    #[test]
    fn ipvfuture_is_grammatical_but_not_an_address() {
        let u = parse("http://[v1.fe80]/x").unwrap();
        assert_eq!(u.authority.unwrap().kind, HostKind::IpvFuture);
        for bad in [
            "http://[v.x]/",
            "http://[v1.]/",
            "http://[v1]/",
            "http://[x1.a]/",
        ] {
            assert_eq!(parse(bad), Err(UriError::BadHost), "{bad}");
        }
    }

    #[test]
    fn grammar_rejections() {
        let cases = [
            ("", UriError::Empty),
            ("//h/x", UriError::BadScheme),
            ("1http://h/x", UriError::BadScheme),
            ("ht tp://h/x", UriError::BadScheme),
            ("http//h/x", UriError::BadScheme),
            ("http://h:99999/x", UriError::BadPort),
            ("http://h:65536/x", UriError::BadPort),
            ("http://h:8o/x", UriError::BadPort),
            ("http://[::1/x", UriError::BadHost),
            ("http://[::1]x/y", UriError::BadHost),
            ("http://2001:db8::1/x", UriError::BadHost),
            ("http://h%2/x", UriError::BadHost),
            ("http://h/a%zz", UriError::BadPercentEncoding),
            ("http://h/a%2", UriError::BadPercentEncoding),
            ("http://h/a b", UriError::BadChar(2)),
            ("http://h/a\u{e9}", UriError::BadChar(10)),
            ("http://h/a\0", UriError::BadChar(10)),
            ("http://h/a[b]", UriError::BadChar(2)),
            ("http://h/a\\b", UriError::BadChar(2)),
            ("http://h/a<b", UriError::BadChar(2)),
            ("http://h/a?b c", UriError::BadChar(1)),
            ("http://h/a#b#c", UriError::BadChar(1)),
        ];
        for (s, want) in cases {
            assert_eq!(parse(s).unwrap_err(), want, "{s:?}");
        }
    }

    #[test]
    fn grammar_accepts_what_the_rule_allows() {
        for s in [
            "http://h",
            "http://h/",
            "http://h:/x",
            "http://h/a%20b",
            "http://h/a;b=c",
            "http://h/a:b@c",
            "http://h/a?q=1/2?3",
            "http://u:p@h/x",
            "http:///x",
            "tftp://[fedc:ba98:7654:3210:fedc:ba98:7654:3210]/f;mode=octet",
            "mailto:a@b",
            "urn:x:y",
        ] {
            assert!(parse(s).is_ok(), "{s}");
        }
    }

    #[test]
    fn uefi_server_only_example_is_not_rfc_3986() {
        // UEFI 2.11 24.3.18.1 prints "tftp://[addr];mode=octet" for a server-only Boot File URL. After the
        // authority RFC 3986 allows only path-abempty ("/" or nothing), so ";" there is not the grammar's
        // and RFC 5970 3.1 ("MUST comply with STD 66") makes this server refuse it. The second form,
        // with a file name, is valid.
        let bad = "tftp://[FEDC:BA98:7654:3210:FEDC:BA98:7654:3210];mode=octet";
        assert_eq!(parse(bad), Err(UriError::BadHost));
        assert_eq!(BootUri::boot_file_url(bad), Err(UriError::BadHost));
        let ok = "tftp://[FEDC:BA98:7654:3210:FEDC:BA98:7654:3210]/BOOTFILE_NAME;mode=octet";
        assert!(BootUri::boot_file_url(ok).is_ok());
    }

    #[test]
    fn http_boot_policy() {
        let ok = BootUri::http_boot("http://192.168.1.1/boot/x64.efi").unwrap();
        assert_eq!(ok.scheme(), BootScheme::Http);
        assert_eq!(ok.require_ip_literal(), Ok(()));
        assert!(!ok.needs_name_server());
        // The scheme is case-insensitive (RFC 3986 3.1).
        assert!(BootUri::http_boot("HTTP://[::1]:8080/x").is_ok());
        let name = BootUri::http_boot("http://boot.lab/x").unwrap();
        assert!(name.needs_name_server());
        assert_eq!(name.require_ip_literal(), Err(UriError::NotAnAddress));
        // 01.2.3.4 is a name by first-match-wins, so it needs DNS.
        assert!(
            BootUri::http_boot("http://01.2.3.4/x")
                .unwrap()
                .needs_name_server()
        );
        let refusals = [
            ("https://192.168.1.1/x", UriError::HttpsRefused),
            ("HTTPS://192.168.1.1/x", UriError::HttpsRefused),
            ("tftp://192.168.1.1/x", UriError::SchemeNotAllowed),
            ("ftp://192.168.1.1/x", UriError::SchemeNotAllowed),
            ("http:/x", UriError::MissingAuthority),
            ("http:x", UriError::MissingAuthority),
            ("http:///x", UriError::EmptyHost),
            ("http://u@192.168.1.1/x", UriError::UserInfo),
            ("http://192.168.1.1/x#f", UriError::Fragment),
            ("http://192.168.1.1/a b", UriError::BadChar(2)),
        ];
        for (s, want) in refusals {
            assert_eq!(BootUri::http_boot(s).unwrap_err(), want, "{s}");
        }
    }

    #[test]
    fn http_boot_fits_one_option() {
        let base = "http://192.168.1.1/";
        let ok = format!("{base}{}", "a".repeat(MAX_V4_OPTION_VALUE - base.len()));
        assert!(BootUri::http_boot(&ok).is_ok());
        let long = format!("{ok}a");
        assert_eq!(BootUri::http_boot(&long), Err(UriError::TooLong));
        // DHCPv6 has no such limit.
        assert!(BootUri::boot_file_url(&long).is_ok());
    }

    #[test]
    fn boot_file_url_policy() {
        for ok in [
            "tftp://[2001:db8::1]/snp.efi",
            "tftp://h/f",
            "TFTP://10.0.0.1/f;mode=octet",
            "http://[2001:db8::1]:8080/boot/x64.efi",
        ] {
            assert!(BootUri::boot_file_url(ok).is_ok(), "{ok}");
        }
        // RFC 5970 3.1: an IPv6 host must be in brackets.
        assert_eq!(
            BootUri::boot_file_url("tftp://2001:db8::1/f"),
            Err(UriError::BadHost)
        );
        assert_eq!(
            BootUri::boot_file_url("https://h/f"),
            Err(UriError::HttpsRefused)
        );
        assert_eq!(
            BootUri::boot_file_url("iscsi://h/f"),
            Err(UriError::SchemeNotAllowed)
        );
        assert_eq!(BootUri::boot_file_url(""), Err(UriError::Empty));
        assert_eq!(
            BootUri::boot_file_url("tftp:///f"),
            Err(UriError::EmptyHost)
        );
    }

    #[test]
    fn every_prefix_and_bit_flip_of_a_valid_uri_is_decided_without_panic() {
        let seed = b"http://u:p@[2001:db8::1]:8080/a%20b;c=d?q=1/2#frag";
        for n in 0..=seed.len() {
            if let Ok(s) = std::str::from_utf8(&seed[..n]) {
                let _ = parse(s);
                let _ = BootUri::http_boot(s);
            }
        }
        for i in 0..seed.len() {
            for bit in 0..8 {
                let mut b = seed.to_vec();
                b[i] ^= 1 << bit;
                if let Ok(s) = std::str::from_utf8(&b) {
                    let _ = parse(s);
                    let _ = BootUri::boot_file_url(s);
                }
            }
        }
        // A prefix of a valid URI is rarely valid: "http://[2001:db8::1" has no "]".
        assert_eq!(parse("http://[2001:db8::1"), Err(UriError::BadHost));
        assert_eq!(
            parse("http:"),
            Ok(Uri {
                scheme: "http",
                authority: None,
                path: "",
                query: None,
                fragment: None
            })
        );
    }
}
