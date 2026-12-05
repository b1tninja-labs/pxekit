//! Hostile-input tests for option negotiation (RFC 2347, 2348, 2349, 7440): lies, overflow,
//! duplicates, case, and the invariants the answer must keep whatever the request says.
#![allow(clippy::cast_possible_truncation, clippy::field_reassign_with_default)]
#![allow(
    clippy::assert_is_empty,
    clippy::similar_names,
    clippy::semicolon_if_nothing_returned,
    clippy::wrong_self_convention,
    clippy::items_after_statements,
    clippy::needless_pass_by_value,
    clippy::manual_assert,
    clippy::unreadable_literal,
    clippy::too_many_lines
)] // test code

#[path = "common/hostile_rig.rs"]
mod rig;

use std::time::Duration;

use pxekit_tftp::options::negotiate_read;
use pxekit_tftp::{Options, ServerConfig};
use rig::{Xorshift, iterations};

fn opts(v: &[(&str, &str)]) -> Options {
    let mut o = Options::new();
    for (n, val) in v {
        o.push(n, *val);
    }
    o
}

fn answer(cfg: &ServerConfig, v: &[(&str, &str)], size: u64) -> Vec<(String, String)> {
    negotiate_read(cfg, &opts(v), size)
        .oack
        .iter()
        .map(|(n, v)| (n.to_owned(), v.to_owned()))
        .collect()
}

#[test]
fn blksize_edges() {
    let cfg = ServerConfig::default(); // max 1456
    let b = |v: &str| negotiate_read(&cfg, &opts(&[("blksize", v)]), 10).blksize;
    assert_eq!(b("8"), 8);
    assert_eq!(b("7"), 512, "below 8 is omitted");
    assert_eq!(b("0"), 512);
    assert_eq!(b("1456"), 1456);
    assert_eq!(
        b("1457"),
        1456,
        "above the server maximum is answered with the smaller value"
    );
    assert_eq!(b("65464"), 1456);
    assert_eq!(b("65465"), 1456);
    assert_eq!(b("65535"), 1456);
    assert_eq!(b("65536"), 1456, "does not wrap to 0");
    assert_eq!(b("4294967296"), 1456, "2^32 does not wrap");
    assert_eq!(
        b("18446744073709551616"),
        512,
        "u64 overflow is not a number"
    );
    assert_eq!(b("99999999999999999999999"), 512);
    assert_eq!(b("-8"), 512);
    assert_eq!(b("+8"), 512);
    assert_eq!(b(" 8"), 512);
    assert_eq!(b("8 "), 512);
    assert_eq!(b("0x20"), 512);
    assert_eq!(b("1e3"), 512);
    assert_eq!(b("٨"), 512, "non-ASCII digits");
    assert_eq!(b(""), 512);
    assert_eq!(b("0000000000000000008"), 8, "leading zeros are digits");
    assert_eq!(
        b("000000000000000000008"),
        512,
        "21 characters is over the length cap"
    );
}

#[test]
fn blksize_edges_with_a_wide_server_limit() {
    let mut cfg = ServerConfig::default();
    cfg.max_blksize = u16::MAX;
    let b = |v: &str| negotiate_read(&cfg, &opts(&[("blksize", v)]), 10).blksize;
    assert_eq!(b("65464"), 65464);
    assert_eq!(b("65465"), 65464, "RFC 2348 upper bound");
    assert_eq!(b("65535"), 65464);
    cfg.max_blksize = 0;
    assert_eq!(
        negotiate_read(&cfg, &opts(&[("blksize", "512")]), 1).blksize,
        8,
        "limit below 8 is lifted to 8"
    );
}

#[test]
fn timeout_edges() {
    let cfg = ServerConfig::default(); // 1..=60
    let t = |v: &str| negotiate_read(&cfg, &opts(&[("timeout", v)]), 10);
    assert_eq!(t("1").timeout, Duration::from_secs(1));
    assert_eq!(t("60").timeout, Duration::from_secs(60));
    for v in [
        "0",
        "61",
        "255",
        "256",
        "300",
        "65537",
        "4294967297",
        "-1",
        "abc",
        "",
    ] {
        let n = t(v);
        assert!(
            n.oack.is_empty(),
            "timeout {v:?} must be omitted, not altered: {:?}",
            n.oack
        );
        assert_eq!(n.timeout, cfg.default_timeout, "{v:?}");
    }
    // 257 would be 1 if truncated to u8; 256+60 would be 60
    assert!(t("257").oack.is_empty());
    assert!(t("316").oack.is_empty());
    let n = t("30");
    assert_eq!(n.oack.get("timeout"), Some("30"), "echoed unchanged");
}

#[test]
fn windowsize_edges() {
    let cfg = ServerConfig::default(); // 8
    let w = |v: &str| negotiate_read(&cfg, &opts(&[("windowsize", v)]), 10).windowsize;
    assert_eq!(w("1"), 1);
    assert_eq!(w("8"), 8);
    assert_eq!(w("9"), 8);
    assert_eq!(w("65535"), 8);
    assert_eq!(w("65536"), 8, "does not wrap to 0 and become invalid");
    assert_eq!(w("4294967297"), 8, "2^32+1 does not wrap to 1");
    assert_eq!(w("0"), 1);
    assert_eq!(w("-1"), 1);
    assert_eq!(w(""), 1);
    assert!(
        negotiate_read(&cfg, &opts(&[("windowsize", "0")]), 10)
            .oack
            .is_empty()
    );
    // the byte budget wins over the window the client wants
    let mut cfg = ServerConfig::default();
    cfg.max_windowsize = 65535;
    cfg.max_window_bytes = 1000;
    let n = negotiate_read(
        &cfg,
        &opts(&[("windowsize", "100"), ("blksize", "512")]),
        10,
    );
    assert_eq!((n.blksize, n.windowsize), (512, 1));
    cfg.max_window_bytes = 0;
    let n = negotiate_read(
        &cfg,
        &opts(&[("windowsize", "100"), ("blksize", "512")]),
        10,
    );
    assert_eq!(n.windowsize, 1, "a zero budget still leaves one block");
    cfg.max_windowsize = 0;
    cfg.max_window_bytes = 1 << 20;
    let n = negotiate_read(&cfg, &opts(&[("windowsize", "100")]), 10);
    assert_eq!(n.windowsize, 1, "limit 0 is lifted to 1");
}

#[test]
fn tsize_is_answered_with_the_real_size_whatever_the_request_holds() {
    let cfg = ServerConfig::default();
    for v in ["0", "1", "123456789", "18446744073709551615", "007"] {
        let a = answer(&cfg, &[("tsize", v)], 4242);
        assert_eq!(a, [("tsize".into(), "4242".into())], "{v}");
    }
    for v in ["", "abc", "-1", "18446744073709551616", "1.5"] {
        assert!(answer(&cfg, &[("tsize", v)], 4242).is_empty(), "{v:?}");
    }
    let a = answer(&cfg, &[("tsize", "0")], u64::MAX);
    assert_eq!(a[0].1, "18446744073709551615");
}

#[test]
fn names_are_case_insensitive_and_unknown_ones_are_dropped() {
    let cfg = ServerConfig::default();
    let a = answer(
        &cfg,
        &[
            ("BLKSIZE", "1024"),
            ("WindowSize", "4"),
            ("TIMEOUT", "5"),
            ("TsIzE", "0"),
            ("rollover", "1"),
            ("", "1"),
            ("blk size", "9"),
        ],
        77,
    );
    assert_eq!(
        a,
        [
            ("blksize".into(), "1024".into()),
            ("windowsize".into(), "4".into()),
            ("timeout".into(), "5".into()),
            ("tsize".into(), "77".into()),
        ]
    );
}

/// `Options` can be built with a repeated name by a caller that bypasses the decoder (which
/// rejects them). The answer must still carry each option at most once (RFC 2347: an option
/// "may only be specified once").
#[test]
fn repeated_names_never_produce_a_repeated_answer() {
    let cfg = ServerConfig::default();
    for pair in [
        [("blksize", "1024"), ("BLKSIZE", "2048")],
        [("tsize", "0"), ("TSIZE", "0")],
        [("timeout", "5"), ("timeout", "6")],
        [("windowsize", "2"), ("WINDOWSIZE", "3")],
    ] {
        let a = answer(&cfg, &pair, 10);
        let mut names: Vec<_> = a.iter().map(|(n, _)| n.clone()).collect();
        let before = names.len();
        names.sort();
        names.dedup();
        assert_eq!(names.len(), before, "{pair:?} -> {a:?}");
    }
}

/// Invariants of every answer, for random requests.
#[test]
fn random_requests_keep_the_invariants() {
    let mut rng = Xorshift(0x0975_10E5);
    let names = [
        "blksize",
        "windowsize",
        "timeout",
        "tsize",
        "BLKSIZE",
        "x",
        "TIMEOUT",
        "WindowSize",
    ];
    let values = [
        "0",
        "1",
        "7",
        "8",
        "9",
        "512",
        "1456",
        "1457",
        "65464",
        "65465",
        "65535",
        "65536",
        "255",
        "256",
        "60",
        "61",
        "4294967296",
        "18446744073709551615",
        "18446744073709551616",
        "abc",
        "",
        "-1",
        "+1",
        " 1",
    ];
    for _ in 0..iterations(20_000) {
        let mut cfg = ServerConfig::default();
        cfg.max_blksize = [0u16, 8, 512, 1456, 65535][rng.below(5) as usize];
        cfg.max_windowsize = [0u16, 1, 8, 65535][rng.below(4) as usize];
        cfg.max_window_bytes = [0usize, 1, 4096, 1 << 20, usize::MAX][rng.below(5) as usize];
        cfg.min_timeout_secs = [0u8, 1, 10, 255][rng.below(4) as usize];
        cfg.max_timeout_secs = [0u8, 1, 60, 255][rng.below(4) as usize];
        let mut req = Options::new();
        for _ in 0..rng.below(8) {
            req.push(
                names[rng.below(names.len() as u64) as usize],
                values[rng.below(values.len() as u64) as usize],
            );
        }
        let size = rng.next_u64() >> rng.below(64);
        let n = negotiate_read(&cfg, &req, size);
        assert!((8..=65464).contains(&n.blksize) || n.blksize == 512);
        assert!(n.windowsize >= 1);
        assert!(
            usize::from(n.windowsize) * usize::from(n.blksize)
                <= cfg.max_window_bytes.max(usize::from(n.blksize)),
            "{cfg:?} {req:?} -> {n:?}"
        );
        let mut seen = Vec::new();
        for (name, value) in n.oack.iter() {
            assert!(!seen.contains(&name), "{name} twice in {:?}", n.oack);
            seen.push(name);
            assert!(
                req.iter().any(|(rn, _)| rn.eq_ignore_ascii_case(name)),
                "unrequested {name}"
            );
            assert!(value.bytes().all(|b| b.is_ascii_digit()) && !value.is_empty());
            match name {
                "blksize" => {
                    assert_eq!(value, n.blksize.to_string());
                    let asked: u64 = req
                        .iter()
                        .filter(|(rn, _)| *rn == "blksize")
                        .filter_map(|(_, v)| v.parse().ok())
                        .max()
                        .unwrap();
                    assert!(
                        u64::from(n.blksize) <= asked,
                        "RFC 2348: not larger than asked"
                    );
                    assert!(n.blksize <= cfg.max_blksize.clamp(8, 65464));
                }
                "windowsize" => {
                    assert_eq!(value, n.windowsize.to_string());
                    assert!(n.windowsize <= cfg.max_windowsize.max(1));
                }
                "timeout" => {
                    assert!(
                        req.iter().any(|(rn, rv)| rn == "timeout" && rv == value),
                        "timeout must match the request"
                    );
                    assert_eq!(n.timeout, Duration::from_secs(value.parse().unwrap()));
                    assert!((1..=255).contains(&value.parse::<u64>().unwrap()));
                }
                "tsize" => assert_eq!(value, size.to_string()),
                other => panic!("unknown option {other} answered"),
            }
        }
    }
}

/// Where a hand-built list repeats an option, the first usable value wins and an unusable first
/// value does not block a later usable one. Pinned so the choice cannot flip unnoticed.
#[test]
fn first_usable_value_of_a_repeated_option_wins() {
    let cfg = ServerConfig::default();
    let one = |v: &[(&str, &str)]| answer(&cfg, v, 10);
    assert_eq!(
        one(&[("blksize", "1024"), ("blksize", "600")]),
        [("blksize".into(), "1024".into())]
    );
    assert_eq!(
        one(&[("blksize", "7"), ("blksize", "600")]),
        [("blksize".into(), "600".into())]
    );
    assert_eq!(
        one(&[("timeout", "5"), ("timeout", "6")]),
        [("timeout".into(), "5".into())]
    );
    assert_eq!(
        one(&[("timeout", "0"), ("timeout", "6")]),
        [("timeout".into(), "6".into())]
    );
    assert_eq!(
        one(&[("windowsize", "2"), ("windowsize", "4")]),
        [("windowsize".into(), "2".into())]
    );
    assert_eq!(
        one(&[("windowsize", "0"), ("windowsize", "4")]),
        [("windowsize".into(), "4".into())]
    );
    assert_eq!(
        negotiate_read(&cfg, &opts(&[("timeout", "5"), ("timeout", "6")]), 1).timeout,
        Duration::from_secs(5)
    );
}
