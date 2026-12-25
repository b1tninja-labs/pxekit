//! The boot-URL composer.
#![allow(clippy::cast_possible_truncation, clippy::too_many_lines)] // test code: fixture sizes are tiny
use core::net::{Ipv4Addr, Ipv6Addr};

use pxekit_http::{
    BootHost, BootUrlError, boot_url, dhcpv4_option67, dhcpv6_option59, sanitize_path,
};

#[test]
fn forms() {
    let v4 = BootHost::V4(Ipv4Addr::new(192, 168, 1, 10));
    assert_eq!(
        boot_url(&v4, 80, "boot/bootx64.efi").unwrap(),
        "http://192.168.1.10/boot/bootx64.efi"
    );
    assert_eq!(
        boot_url(&v4, 8080, "/boot/bootx64.efi").unwrap(),
        "http://192.168.1.10:8080/boot/bootx64.efi"
    );
    let v6 = BootHost::V6("2001:db8::1".parse().unwrap());
    assert_eq!(
        boot_url(&v6, 8080, "a.efi").unwrap(),
        "http://[2001:db8::1]:8080/a.efi"
    );
    assert_eq!(
        boot_url(&v6, 80, "a.efi").unwrap(),
        "http://[2001:db8::1]/a.efi"
    );
    let n = BootHost::Name("boot.lab-1.example".into());
    assert_eq!(
        boot_url(&n, 8000, "a b/c.wim").unwrap(),
        "http://boot.lab-1.example:8000/a%20b/c.wim"
    );
    assert_eq!(
        BootHost::from(core::net::IpAddr::V4(Ipv4Addr::LOCALHOST)),
        BootHost::V4(Ipv4Addr::LOCALHOST)
    );
}

#[test]
fn refusals() {
    let v4 = BootHost::V4(Ipv4Addr::new(10, 0, 0, 1));
    assert_eq!(boot_url(&v4, 0, "a"), Err(BootUrlError::BadPort));
    for p in [
        "", "/", "a//b", "../x", "a/..", "a\\b", "C:/x", "con", "a/", "a%2fb/c",
    ] {
        // "a%2fb" is encoded by the builder to %252f, which the sandbox rejects as double-encoding.
        assert_eq!(boot_url(&v4, 80, p), Err(BootUrlError::BadPath), "{p:?}");
    }
    for h in [
        Ipv4Addr::UNSPECIFIED,
        Ipv4Addr::BROADCAST,
        Ipv4Addr::new(224, 0, 0, 1),
    ] {
        assert_eq!(
            boot_url(&BootHost::V4(h), 80, "a"),
            Err(BootUrlError::UnusableHost)
        );
    }
    for h in [
        Ipv6Addr::UNSPECIFIED,
        "ff02::1".parse().unwrap(),
        "fe80::1".parse().unwrap(),
    ] {
        assert_eq!(
            boot_url(&BootHost::V6(h), 80, "a"),
            Err(BootUrlError::UnusableHost)
        );
    }
    for n in ["", "-a", ".a", "a b", "a/b", "a:80", "a@b", "[::1]", "a%41"] {
        assert_eq!(
            boot_url(&BootHost::Name(n.into()), 80, "a"),
            Err(BootUrlError::BadName),
            "{n:?}"
        );
    }
}

#[test]
fn option_lengths() {
    let ok = format!("http://h/{}", "a".repeat(255 - 9));
    assert_eq!(ok.len(), 255);
    assert!(dhcpv4_option67(&ok).is_ok());
    assert_eq!(
        dhcpv4_option67(&format!("{ok}a")),
        Err(BootUrlError::TooLong)
    );
    assert!(dhcpv6_option59(&format!("{ok}a")).is_ok());
    assert_eq!(
        dhcpv6_option59(&"a".repeat(65536)),
        Err(BootUrlError::TooLong)
    );
}

#[test]
fn every_built_url_is_servable() {
    // Round trip: the path part of any URL the builder emits passes the server's sandbox.
    let v4 = BootHost::V4(Ipv4Addr::new(10, 0, 0, 1));
    for p in ["a", "a b", "x/y/z.efi", "ü", "a~b", "a%b", "100%", "q?x"] {
        match boot_url(&v4, 81, p) {
            Ok(u) => {
                let path = &u[u.find('/').map(|_| "http://10.0.0.1:81".len()).unwrap()..];
                assert!(sanitize_path(path).is_ok(), "{p:?} -> {u}");
            }
            Err(e) => assert_eq!(e, BootUrlError::BadPath, "{p:?}"),
        }
    }
}

/// O02: a host name of exactly 253 octets is usable, 254 is not.
#[test]
fn boot_url_name_length_limit_is_inclusive() {
    let name = |n: usize| BootHost::Name("a".repeat(n));
    assert!(boot_url(&name(253), 8080, "x").is_ok());
    assert_eq!(
        boot_url(&name(254), 8080, "x").unwrap_err(),
        BootUrlError::BadName
    );
}

#[test]
fn the_whole_link_local_prefix_fe80_10_is_refused() {
    for h in ["fe80:1::1", "fe90::1", "febf::1"] {
        assert_eq!(
            boot_url(&BootHost::V6(h.parse().unwrap()), 80, "a"),
            Err(BootUrlError::UnusableHost),
            "{h}"
        );
    }
    assert!(boot_url(&BootHost::V6("fec0::1".parse().unwrap()), 80, "a").is_ok());
}
