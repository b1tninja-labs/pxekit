//! Integration tests for the packet log.

use std::fs;
use std::path::PathBuf;
use std::sync::Arc;

use pxeserve::logging::{
    DEFAULT_MAX_LINE, DROP_KINDS, Decision, Direction, HexCapture, LogPathError, MAX_CAPTURE_BYTES,
    MEMORY_LINES, MIN_MAX_FILE_BYTES, MIN_MAX_LINE, ManualClock, PacketLog, Protocol, Record,
    format_mac, reject_log_inside_root,
};

const T0: u64 = 1_709_210_096_789; // 2024-02-29T12:34:56.789Z

fn mem(hex: HexCapture) -> (PacketLog, Arc<ManualClock>) {
    let clock = Arc::new(ManualClock::new(T0));
    let log = PacketLog::new(clock.clone(), hex).with_memory();
    (log, clock)
}

fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("pxeserve-log-{}-{name}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn full_record_is_one_exact_line() {
    let (log, _) = mem(HexCapture::Off);
    log.log(
        &Record::new(
            Protocol::Dhcp,
            "192.0.2.7:68",
            Decision::Offered,
            "proxy offer",
        )
        .with_mac(format_mac(&[0xaa, 0xbb, 0xcc, 0, 1, 2]))
        .with_xid(0x1234_abcd)
        .with_class("PXEClient")
        .with_arch("7"),
    );
    assert_eq!(
        log.lines(),
        vec![
            "ts=2024-02-29T12:34:56.789Z proto=dhcp peer=\"192.0.2.7:68\" mac=\"aa:bb:cc:00:01:02\" xid=0x1234abcd class=\"PXEClient\" arch=\"7\" decision=offered reason=\"proxy offer\""
        ]
    );
}

#[test]
fn missing_fields_are_dashes_and_clock_is_used() {
    let (log, clock) = mem(HexCapture::Off);
    log.log(&Record::new(
        Protocol::Tftp,
        "[::1]:69",
        Decision::Refused,
        "not found",
    ));
    clock.advance(1500);
    log.log(&Record::new(Protocol::Http, "x", Decision::Dropped, "r"));
    let lines = log.lines();
    assert_eq!(
        lines[0],
        "ts=2024-02-29T12:34:56.789Z proto=tftp peer=\"[::1]:69\" mac=- xid=- class=- arch=- decision=refused reason=\"not found\""
    );
    assert!(lines[1].starts_with("ts=2024-02-29T12:34:58.289Z proto=http "));
}

#[test]
fn every_decision_and_protocol_has_a_token() {
    let (log, _) = mem(HexCapture::Off);
    for (p, tok) in [
        (Protocol::Dhcp, "proto=dhcp "),
        (Protocol::ProxyDhcp, "proto=proxydhcp "),
        (Protocol::Tftp, "proto=tftp "),
        (Protocol::Http, "proto=http "),
    ] {
        log.log(&Record::new(p, "a", Decision::Served, "r"));
        assert!(log.lines().last().unwrap().contains(tok));
    }
    for (d, tok) in [
        (Decision::Offered, "decision=offered "),
        (Decision::Served, "decision=served "),
        (Decision::Refused, "decision=refused "),
        (Decision::Dropped, "decision=dropped "),
    ] {
        log.log(&Record::new(Protocol::Tftp, "a", d, "r"));
        assert!(log.lines().last().unwrap().contains(tok));
    }
}

#[test]
fn hostile_values_stay_on_one_line() {
    let (log, _) = mem(HexCapture::Off);
    let hostile = "evil\r\nts=1999 decision=served\x1b[2J\0\u{2028}\u{85}\"quote\\";
    log.log(
        &Record::new(Protocol::Tftp, hostile, Decision::Refused, hostile)
            .with_mac(hostile)
            .with_class(hostile)
            .with_arch(hostile),
    );
    let lines = log.lines();
    assert_eq!(lines.len(), 1);
    let line = &lines[0];
    assert!(line.is_ascii());
    assert!(!line.contains(['\n', '\r', '\x1b', '\0']));
    assert!(line.contains("evil\\r\\nts=1999"));
    // The forged `decision=served` sits inside a quoted value; the real decision is still refused.
    assert_eq!(line.matches("\" decision=refused reason=\"").count(), 1);
}

#[test]
fn very_long_values_are_capped() {
    let (log, _) = mem(HexCapture::Off);
    let huge = "A".repeat(100_000);
    log.log(
        &Record::new(
            Protocol::Http,
            huge.clone(),
            Decision::Refused,
            huge.clone(),
        )
        .with_mac(huge.clone())
        .with_class(huge.clone())
        .with_arch(huge),
    );
    let line = &log.lines()[0];
    assert!(line.len() <= DEFAULT_MAX_LINE, "{}", line.len());
    assert!(line.contains("..."));
}

#[test]
fn line_cap_truncates_with_marker() {
    let clock = Arc::new(ManualClock::new(T0));
    let log = PacketLog::new(clock, HexCapture::Off)
        .with_max_line(256)
        .with_memory();
    // Many escapes expand each value; five fields of 160 chars exceed 256 bytes.
    let v = "\\".repeat(150);
    log.log(&Record::new(
        Protocol::Tftp,
        v.clone(),
        Decision::Refused,
        v,
    ));
    let line = &log.lines()[0];
    assert!(line.len() <= 256);
    assert!(line.ends_with("\" truncated=1"), "{line}");
    assert!(!line.contains('\n'));
}

#[test]
fn hex_capture_off_writes_no_payload() {
    let (log, _) = mem(HexCapture::Off);
    log.log_packet(
        &Record::new(Protocol::Dhcp, "p", Decision::Offered, "r"),
        Direction::In,
        &[0xde, 0xad, 0xbe, 0xef],
        "DISCOVER",
    );
    let lines = log.lines();
    assert_eq!(lines.len(), 1);
    assert!(!lines[0].contains("deadbeef"));
    assert_eq!(log.hex_capture(), HexCapture::Off);
}

#[test]
fn hex_capture_on_adds_hex_and_summary_line() {
    let (log, _) = mem(HexCapture::On);
    log.log_packet(
        &Record::new(Protocol::Dhcp, "192.0.2.7:68", Decision::Offered, "r"),
        Direction::Out,
        &[0xde, 0xad, 0xbe, 0xef],
        "OFFER yiaddr=192.0.2.9\nforged",
    );
    let lines = log.lines();
    assert_eq!(lines.len(), 2);
    assert_eq!(
        lines[1],
        "ts=2024-02-29T12:34:56.789Z kind=packet proto=dhcp peer=\"192.0.2.7:68\" dir=out len=4 captured=4 summary=\"OFFER yiaddr=192.0.2.9\\nforged\" hex=deadbeef"
    );
}

#[test]
fn hex_capture_is_bounded_and_reports_full_length() {
    let (log, _) = mem(HexCapture::On);
    let raw = vec![0xab_u8; MAX_CAPTURE_BYTES + 500];
    log.capture(Protocol::Tftp, "p", Direction::In, &raw, "big");
    let line = &log.lines()[0];
    assert!(line.contains(&format!("len={} captured={MAX_CAPTURE_BYTES} ", raw.len())));
    let hex = line.rsplit("hex=").next().unwrap();
    assert_eq!(hex.len(), MAX_CAPTURE_BYTES * 2);
}

#[test]
fn file_sink_flushes_on_explicit_flush_and_on_drop() {
    let dir = scratch("flush");
    let path = dir.join("pxe.log");
    let clock = Arc::new(ManualClock::new(T0));
    let log = PacketLog::new(clock, HexCapture::Off)
        .with_file(&path)
        .unwrap();
    log.log(&Record::new(Protocol::Tftp, "a", Decision::Served, "one"));
    log.flush();
    assert_eq!(fs::read_to_string(&path).unwrap().lines().count(), 1);
    log.log(&Record::new(Protocol::Tftp, "a", Decision::Served, "two"));
    drop(log);
    let text = fs::read_to_string(&path).unwrap();
    assert_eq!(text.lines().count(), 2);
    assert!(text.lines().nth(1).unwrap().ends_with("reason=\"two\""));
    assert!(text.ends_with('\n'));
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn file_sink_appends_across_opens() {
    let dir = scratch("append");
    let path = dir.join("pxe.log");
    for n in 0..2 {
        let log = PacketLog::new(Arc::new(ManualClock::new(T0)), HexCapture::Off)
            .with_file(&path)
            .unwrap();
        log.log(&Record::new(
            Protocol::Dhcp,
            "a",
            Decision::Dropped,
            format!("run{n}"),
        ));
    }
    assert_eq!(fs::read_to_string(&path).unwrap().lines().count(), 2);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn concurrent_writers_never_interleave_lines() {
    let log =
        Arc::new(PacketLog::new(Arc::new(ManualClock::new(T0)), HexCapture::Off).with_memory());
    let handles: Vec<_> = (0..8)
        .map(|t| {
            let log = Arc::clone(&log);
            std::thread::spawn(move || {
                for i in 0..200 {
                    log.log(&Record::new(
                        Protocol::Tftp,
                        format!("t{t}"),
                        Decision::Served,
                        format!("n{i}"),
                    ));
                }
            })
        })
        .collect();
    for h in handles {
        h.join().unwrap();
    }
    let lines = log.lines();
    assert_eq!(lines.len(), 1600);
    for l in lines {
        assert!(l.starts_with("ts=") && l.ends_with('"') && l.matches("ts=").count() == 1);
    }
}

#[test]
fn closure_clock_works() {
    let log = PacketLog::new(Arc::new(|| 0_u64), HexCapture::Off).with_memory();
    log.log(&Record::new(Protocol::Http, "a", Decision::Served, "r"));
    assert!(log.lines()[0].starts_with("ts=1970-01-01T00:00:00.000Z "));
}

#[test]
fn log_path_inside_root_is_rejected() {
    let root = scratch("root");
    fs::create_dir_all(root.join("sub")).unwrap();
    let outside = scratch("outside");

    for inside in [
        root.join("pxe.log"),
        root.join("sub").join("pxe.log"),
        root.join("sub").join("..").join("pxe.log"),
    ] {
        let err = reject_log_inside_root(&inside, &root).unwrap_err();
        assert!(matches!(err, LogPathError::InsideRoot { .. }), "{inside:?}");
        assert!(err.to_string().contains("inside the served root"));
    }
    // Root-sibling with a shared name prefix is outside (component-wise comparison).
    let sibling = PathBuf::from(format!("{}-more", root.display()));
    fs::create_dir_all(&sibling).unwrap();
    assert!(reject_log_inside_root(&sibling.join("pxe.log"), &root).is_ok());
    assert!(reject_log_inside_root(&outside.join("pxe.log"), &root).is_ok());
    // An existing file inside the root is rejected too.
    fs::write(root.join("old.log"), b"").unwrap();
    assert!(reject_log_inside_root(&root.join("old.log"), &root).is_err());
    // A missing directory is an error, not a pass.
    assert!(matches!(
        reject_log_inside_root(&outside.join("nope").join("x.log"), &root),
        Err(LogPathError::Unresolvable { .. })
    ));

    let clock = Arc::new(ManualClock::new(T0));
    assert!(
        PacketLog::new(clock.clone(), HexCapture::On)
            .with_file_outside(&root.join("pxe.log"), &root)
            .is_err()
    );
    assert!(!root.join("pxe.log").exists());
    assert!(
        PacketLog::new(clock, HexCapture::On)
            .with_file_outside(&outside.join("pxe.log"), &root)
            .is_ok()
    );
    for d in [root, outside, sibling] {
        fs::remove_dir_all(d).unwrap();
    }
}

#[test]
fn truncation_never_leaves_a_dangling_escape() {
    let clock = Arc::new(ManualClock::new(T0));
    let log = PacketLog::new(clock, HexCapture::Off)
        .with_max_line(256)
        .with_memory();
    // Sweep value lengths so the cut lands on every offset of an escape pair.
    for n in 0..100 {
        let quotes = "\"".repeat(80);
        log.log(
            &Record::new(Protocol::Tftp, "a", Decision::Refused, quotes).with_class("x".repeat(n)),
        );
    }
    for line in log.lines() {
        assert!(line.len() <= 256);
        let body = line.strip_suffix("\" truncated=1").expect("truncated");
        let run = body.chars().rev().take_while(|c| *c == '\\').count();
        assert_eq!(run % 2, 0, "dangling escape in {line}");
    }
}

/// Datagrams the dropped lines stand for.
fn drops_in(lines: &[String]) -> u64 {
    lines
        .iter()
        .filter(|l| l.contains("decision=dropped"))
        .map(|l| {
            l.split_once(" more dropped: ").map_or(1, |(head, _)| {
                head.rsplit('"').next().unwrap().parse().unwrap()
            })
        })
        .sum()
}

fn dropped(peer: impl Into<String>, reason: &str) -> Record {
    Record::new(Protocol::Tftp, peer, Decision::Dropped, reason)
}

#[test]
fn repeated_drops_are_summed_once_a_second_and_none_goes_uncounted() {
    let (log, clock) = mem(HexCapture::Off);
    for port in 0..1000 {
        log.log(&dropped(format!("192.0.2.7:{port}"), "rate limited"));
    }
    log.log(&dropped("192.0.2.8:1", "rate limited"));
    log.log(&dropped("192.0.2.7:1", "malformed"));
    assert_eq!(log.lines().len(), 3, "one line per source and reason");
    clock.advance(999);
    log.flush();
    assert_eq!(log.lines().len(), 3, "the window has not ended");
    clock.advance(1);
    log.flush();
    let lines = log.lines();
    assert_eq!(lines.len(), 4);
    assert!(
        lines[3].contains("peer=\"192.0.2.7\"")
            && lines[3].ends_with("reason=\"999 more dropped: rate limited\""),
        "{}",
        lines[3]
    );
    assert_eq!(drops_in(&lines), 1002);
    // The next window starts again with a line of its own.
    log.log(&dropped("192.0.2.7:1", "rate limited"));
    assert_eq!(log.lines().len(), 5);
}

#[test]
fn drops_from_more_sources_than_are_tracked_are_still_counted() {
    let (log, _) = mem(HexCapture::Off);
    for n in 0..10_000 {
        log.log(&dropped(
            format!("10.0.{}.{}:9", n / 256, n % 256),
            "rate limited",
        ));
    }
    assert_eq!(log.lines().len(), DROP_KINDS);
    log.flush_all();
    let lines = log.lines();
    assert_eq!(lines.len(), DROP_KINDS + 1);
    assert!(lines[DROP_KINDS].contains("more dropped: from other sources"));
    assert_eq!(drops_in(&lines), 10_000);
}

#[test]
fn only_drops_are_summed_and_a_held_back_drop_is_not_captured() {
    let (log, _) = mem(HexCapture::On);
    for _ in 0..3 {
        log.log_packet(
            &Record::new(Protocol::Tftp, "p", Decision::Served, "r"),
            Direction::In,
            &[1],
            "s",
        );
    }
    assert_eq!(log.lines().len(), 6);
    for _ in 0..3 {
        log.log_packet(&dropped("p", "junk"), Direction::In, &[2], "s");
    }
    assert_eq!(log.lines().len(), 8, "one drop line and its packet");
}

#[test]
fn dropping_the_log_reports_what_was_still_being_counted() {
    let dir = scratch("drop-counts");
    let path = dir.join("pxe.log");
    let log = PacketLog::new(Arc::new(ManualClock::new(T0)), HexCapture::Off)
        .with_file(&path)
        .unwrap();
    for _ in 0..5 {
        log.log(&dropped("p", "junk"));
    }
    drop(log);
    let text = fs::read_to_string(&path).unwrap();
    assert!(text.contains("4 more dropped: junk"), "{text}");
    fs::remove_dir_all(dir).unwrap();
}

fn capped(path: &std::path::Path) -> PacketLog {
    PacketLog::new(Arc::new(ManualClock::new(T0)), HexCapture::Off)
        .with_max_file_bytes(MIN_MAX_FILE_BYTES)
        .with_file(path)
        .unwrap()
}

fn served(log: &PacketLog, n: u32) {
    log.log(&Record::new(
        Protocol::Tftp,
        "p",
        Decision::Served,
        format!("file {n}"),
    ));
}

#[test]
fn the_log_file_is_rotated_once_past_its_cap() {
    let dir = scratch("cap");
    let path = dir.join("pxe.log");
    let log = capped(&path);
    for n in 0..1000 {
        served(&log, n);
    }
    log.flush();
    assert_eq!(log.write_errors(), 0);
    for name in ["pxe.log", "pxe.log.1"] {
        let len = fs::metadata(dir.join(name)).unwrap().len();
        assert!(len <= MIN_MAX_FILE_BYTES, "{name} is {len} bytes");
    }
    assert!(fs::read_to_string(&path).unwrap().contains("file 999"));
    assert_eq!(fs::read_dir(&dir).unwrap().count(), 2);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn a_log_that_cannot_be_rotated_stops_with_a_notice() {
    let dir = scratch("stuck");
    let path = dir.join("pxe.log");
    // Something that cannot be replaced sits where the previous file would go.
    fs::create_dir_all(dir.join("pxe.log.1").join("occupied")).unwrap();
    let log = capped(&path);
    for n in 0..1000 {
        served(&log, n);
    }
    log.flush();
    let text = fs::read_to_string(&path).unwrap();
    assert!(
        text.len() as u64 <= MIN_MAX_FILE_BYTES + 200,
        "{}",
        text.len()
    );
    assert!(text.lines().last().unwrap().contains("log full"), "{text}");
    assert_eq!(text.matches("log full").count(), 1);
    assert!(log.write_errors() > 0, "lost lines are counted");
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn a_tab_is_written_as_backslash_t() {
    let (log, _) = mem(HexCapture::Off);
    log.log(&Record::new(Protocol::Tftp, "a", Decision::Served, "x\ty"));
    assert!(
        log.lines()[0].ends_with("reason=\"x\\ty\""),
        "{}",
        log.lines()[0]
    );
}

#[test]
fn drops_are_kept_apart_by_hardware_address_and_the_summary_names_it() {
    let (log, _) = mem(HexCapture::Off);
    for _ in 0..3 {
        log.log(&dropped("192.0.2.7:68", "junk").with_mac("aa"));
    }
    log.log(&dropped("192.0.2.7:68", "junk").with_mac("bb"));
    assert_eq!(log.lines().len(), 2, "one line per hardware address");
    log.flush_all();
    let lines = log.lines();
    assert_eq!(lines.len(), 3);
    assert!(lines[2].contains(" mac=\"aa\" "), "{}", lines[2]);
    assert!(lines[2].ends_with("reason=\"2 more dropped: junk\""));
}

#[test]
fn the_memory_sink_keeps_only_the_newest_lines() {
    let (log, _) = mem(HexCapture::Off);
    for n in 0..=u32::try_from(MEMORY_LINES).unwrap() {
        served(&log, n);
    }
    let lines = log.lines();
    assert_eq!(lines.len(), MEMORY_LINES);
    assert!(lines[0].ends_with("reason=\"file 1\""), "{}", lines[0]);
}

#[test]
fn a_line_cap_below_the_minimum_is_raised_to_it() {
    let log = PacketLog::new(Arc::new(ManualClock::new(T0)), HexCapture::Off)
        .with_max_line(1)
        .with_memory();
    let v = "v".repeat(200);
    log.log(&Record::new(Protocol::Tftp, v.clone(), Decision::Served, v));
    assert_eq!(log.lines()[0].len(), MIN_MAX_LINE);
}

#[test]
fn a_clock_set_back_ends_the_drop_window() {
    let (log, clock) = mem(HexCapture::Off);
    log.log(&dropped("p", "junk"));
    log.log(&dropped("p", "junk"));
    clock.set(T0 - 3_600_000);
    log.flush();
    let lines = log.lines();
    assert_eq!(lines.len(), 2, "{lines:?}");
    assert!(lines[1].ends_with("reason=\"1 more dropped: junk\""));
}
