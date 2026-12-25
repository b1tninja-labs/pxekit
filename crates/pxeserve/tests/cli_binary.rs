//! Tests that run the built `pxeserve` binary: the JSON lines on standard output and the exit codes
//! that `docs/hyperward-contract.md` promises.
//!
//! Only loopback addresses and ports chosen at run time are used; nothing here touches 67 or 68.

use pxeserve::udp::recv_within;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, UdpSocket};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver};
use std::thread;
use std::time::{Duration, Instant};

const BIN: &str = env!("CARGO_BIN_EXE_pxeserve");
const WAIT: Duration = Duration::from_secs(20);

// ---------------------------------------------------------------------------------------------
// A strict, minimal JSON reader, so the tests check the line really is JSON and read values back.
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq)]
enum Json {
    Null,
    Bool(bool),
    Num(u64),
    Str(String),
    Arr(Vec<Json>),
    Obj(Vec<(String, Json)>),
}

impl Json {
    fn get(&self, key: &str) -> &Json {
        match self {
            Json::Obj(items) => items
                .iter()
                .find(|(k, _)| k == key)
                .map_or_else(|| panic!("no key `{key}` in {self:?}"), |(_, v)| v),
            other => panic!("not an object: {other:?}"),
        }
    }
    fn str(&self) -> &str {
        match self {
            Json::Str(s) => s,
            other => panic!("not a string: {other:?}"),
        }
    }
    fn num(&self) -> u64 {
        match self {
            Json::Num(n) => *n,
            other => panic!("not a number: {other:?}"),
        }
    }
    fn strings(&self) -> Vec<&str> {
        match self {
            Json::Arr(a) => a.iter().map(Json::str).collect(),
            other => panic!("not an array: {other:?}"),
        }
    }
    fn keys(&self) -> Vec<&str> {
        match self {
            Json::Obj(items) => items.iter().map(|(k, _)| k.as_str()).collect(),
            other => panic!("not an object: {other:?}"),
        }
    }
}

struct Parser<'a> {
    s: &'a [u8],
    i: usize,
}

impl Parser<'_> {
    fn ws(&mut self) {
        while matches!(self.s.get(self.i), Some(b' ' | b'\t')) {
            self.i += 1;
        }
    }
    fn eat(&mut self, b: u8) {
        assert_eq!(
            self.s.get(self.i),
            Some(&b),
            "expected `{}` at {}",
            b as char,
            self.i
        );
        self.i += 1;
    }
    fn value(&mut self) -> Json {
        self.ws();
        match self.s.get(self.i).copied() {
            Some(b'{') => {
                self.i += 1;
                let mut items = Vec::new();
                self.ws();
                if self.s.get(self.i) == Some(&b'}') {
                    self.i += 1;
                    return Json::Obj(items);
                }
                loop {
                    self.ws();
                    let k = self.string();
                    self.ws();
                    self.eat(b':');
                    let v = self.value();
                    items.push((k, v));
                    self.ws();
                    match self.s.get(self.i) {
                        Some(b',') => self.i += 1,
                        Some(b'}') => {
                            self.i += 1;
                            return Json::Obj(items);
                        }
                        other => panic!("bad object separator {other:?} at {}", self.i),
                    }
                }
            }
            Some(b'[') => {
                self.i += 1;
                let mut items = Vec::new();
                self.ws();
                if self.s.get(self.i) == Some(&b']') {
                    self.i += 1;
                    return Json::Arr(items);
                }
                loop {
                    items.push(self.value());
                    self.ws();
                    match self.s.get(self.i) {
                        Some(b',') => self.i += 1,
                        Some(b']') => {
                            self.i += 1;
                            return Json::Arr(items);
                        }
                        other => panic!("bad array separator {other:?} at {}", self.i),
                    }
                }
            }
            Some(b'"') => Json::Str(self.string()),
            Some(b't') => self.word("true", Json::Bool(true)),
            Some(b'f') => self.word("false", Json::Bool(false)),
            Some(b'n') => self.word("null", Json::Null),
            Some(b'0'..=b'9') => {
                let start = self.i;
                while matches!(self.s.get(self.i), Some(b'0'..=b'9')) {
                    self.i += 1;
                }
                let text = std::str::from_utf8(&self.s[start..self.i]).unwrap();
                Json::Num(
                    text.parse()
                        .unwrap_or_else(|_| panic!("bad number `{text}`")),
                )
            }
            other => panic!("unexpected {other:?} at {}", self.i),
        }
    }
    fn word(&mut self, w: &str, v: Json) -> Json {
        assert!(self.s[self.i..].starts_with(w.as_bytes()), "expected {w}");
        self.i += w.len();
        v
    }
    fn hex4(&mut self) -> u32 {
        let h = std::str::from_utf8(&self.s[self.i..self.i + 4]).unwrap();
        self.i += 4;
        u32::from_str_radix(h, 16).unwrap()
    }
    fn string(&mut self) -> String {
        self.eat(b'"');
        let mut out = Vec::new();
        loop {
            let b = *self.s.get(self.i).expect("unterminated string");
            self.i += 1;
            match b {
                b'"' => return String::from_utf8(out).expect("string is not UTF-8"),
                b'\\' => {
                    let e = self.s[self.i];
                    self.i += 1;
                    let ch = match e {
                        b'"' => '"',
                        b'\\' => '\\',
                        b'/' => '/',
                        b'b' => '\u{8}',
                        b'f' => '\u{c}',
                        b'n' => '\n',
                        b'r' => '\r',
                        b't' => '\t',
                        b'u' => {
                            let mut cp = self.hex4();
                            if (0xd800..0xdc00).contains(&cp) {
                                self.eat(b'\\');
                                self.eat(b'u');
                                let lo = self.hex4();
                                cp = 0x10000 + ((cp - 0xd800) << 10) + (lo - 0xdc00);
                            }
                            char::from_u32(cp).expect("bad code point")
                        }
                        other => panic!("bad escape \\{}", other as char),
                    };
                    let mut buf = [0u8; 4];
                    out.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
                }
                b if b < 0x20 => panic!("raw control byte {b:#x} inside a JSON string"),
                b => out.push(b),
            }
        }
    }
}

fn parse_json(line: &str) -> Json {
    assert!(
        !line.contains('\n') && !line.contains('\r'),
        "line is not one line: {line:?}"
    );
    let mut p = Parser {
        s: line.as_bytes(),
        i: 0,
    };
    let v = p.value();
    p.ws();
    assert_eq!(
        p.i,
        line.len(),
        "trailing text after the JSON value: {line:?}"
    );
    assert!(matches!(v, Json::Obj(_)), "an event is a JSON object");
    v
}

#[test]
fn the_test_parser_is_strict() {
    let v = parse_json(r#"{"a":"x\"\\\n\u00e9\ud83d\ude00","b":[1,null,true],"c":{}}"#);
    assert_eq!(v.get("a").str(), "x\"\\\n\u{e9}\u{1f600}");
    assert_eq!(
        v.get("b"),
        &Json::Arr(vec![Json::Num(1), Json::Null, Json::Bool(true)])
    );
    assert!(std::panic::catch_unwind(|| parse_json("{\"a\":\"x\ty\"}")).is_err());
    assert!(std::panic::catch_unwind(|| parse_json("{\"a\":1} x")).is_err());
    assert!(std::panic::catch_unwind(|| parse_json("{\"a\":\"\\q\"}")).is_err());
}

// ---------------------------------------------------------------------------------------------
// Fixtures: a root directory, free ports and a child process that cannot leak.
// ---------------------------------------------------------------------------------------------

static COUNTER: AtomicUsize = AtomicUsize::new(0);

struct Dir(PathBuf);

impl Dir {
    /// A directory in the system temp directory, with `name` inside it as the root, holding `boot.bin`.
    fn new(name: &str) -> Self {
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let d = std::env::temp_dir().join(format!("pxeserve-bin-{}-{n}", std::process::id()));
        fs::create_dir_all(d.join(name)).unwrap();
        fs::write(d.join(name).join("boot.bin"), b"x").unwrap();
        Self(d)
    }
    fn root(&self, name: &str) -> String {
        self.0.join(name).display().to_string()
    }
    /// Write a config file beside the root and return its path.
    fn config(&self, text: &str) -> String {
        let path = self.0.join("pxeserve.conf");
        fs::write(&path, text).unwrap();
        path.display().to_string()
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct Ports {
    dhcp: u16,
    client: u16,
    tftp: u16,
    proxy: u16,
    http: u16,
}

impl Ports {
    /// Distinct free ports, found by holding all of them at once and then releasing them.
    fn free() -> Self {
        Self::held().0
    }

    /// The same ports, still bound. A test that needs a port to be taken keeps these sockets:
    /// releasing a port and binding it again races with the tests running beside it.
    fn held() -> (Self, Vec<UdpSocket>, TcpListener) {
        let udp: Vec<UdpSocket> = (0..4)
            .map(|_| UdpSocket::bind("127.0.0.1:0").unwrap())
            .collect();
        let tcp = TcpListener::bind("127.0.0.1:0").unwrap();
        let p = |i: usize| udp[i].local_addr().unwrap().port();
        let ports = Self {
            dhcp: p(0),
            client: p(1),
            tftp: p(2),
            proxy: p(3),
            http: tcp.local_addr().unwrap().port(),
        };
        (ports, udp, tcp)
    }
    fn args(&self) -> Vec<String> {
        let list = [
            ("--dhcp-port", self.dhcp),
            ("--dhcp-client-port", self.client),
            ("--tftp-port", self.tftp),
            ("--proxy-port", self.proxy),
            ("--http-port", self.http),
        ];
        list.iter()
            .flat_map(|(f, p)| [(*f).to_owned(), p.to_string()])
            .collect()
    }
}

struct Proc {
    child: Child,
    lines: Receiver<String>,
}

impl Drop for Proc {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Proc {
    fn spawn(args: &[String], env: &[(&str, &str)]) -> Self {
        let mut cmd = Command::new(BIN);
        cmd.args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        cmd.env_remove("PXESERVE_STOP_FILE");
        for (k, v) in env {
            cmd.env(k, v);
        }
        let mut child = cmd.spawn().expect("spawn pxeserve");
        let out = child.stdout.take().unwrap();
        let (tx, lines) = mpsc::channel();
        thread::spawn(move || {
            for line in BufReader::new(out).lines() {
                let Ok(line) = line else { break };
                if tx.send(line).is_err() {
                    break;
                }
            }
        });
        Self { child, lines }
    }

    fn next_event(&self) -> Json {
        let line = self
            .lines
            .recv_timeout(WAIT)
            .expect("a line on standard output");
        parse_json(&line)
    }

    fn quit(&mut self) {
        let stdin = self.child.stdin.as_mut().unwrap();
        stdin.write_all(b"quit\n").unwrap();
        stdin.flush().unwrap();
    }

    fn finish(mut self) -> (i32, Vec<Json>, String) {
        drop(self.child.stdin.take());
        let deadline = Instant::now() + WAIT;
        let status = loop {
            if let Some(s) = self.child.try_wait().unwrap() {
                break s;
            }
            assert!(Instant::now() < deadline, "pxeserve did not exit");
            thread::sleep(Duration::from_millis(20));
        };
        let mut err = String::new();
        self.child
            .stderr
            .take()
            .unwrap()
            .read_to_string(&mut err)
            .unwrap();
        let mut rest = Vec::new();
        while let Ok(line) = self.lines.recv_timeout(Duration::from_millis(500)) {
            rest.push(parse_json(&line));
        }
        (status.code().expect("exit code"), rest, err)
    }
}

/// Run to completion with stdin closed; for invocations that must exit by themselves.
fn run_to_exit(args: &[String], env: &[(&str, &str)]) -> (i32, Vec<Json>, String) {
    let mut p = Proc::spawn(args, env);
    drop(p.child.stdin.take());
    p.finish()
}

fn base(dir: &Dir, ports: &Ports) -> Vec<String> {
    let mut a: Vec<String> = ["--bind", "127.0.0.1", "--root"]
        .map(str::to_owned)
        .to_vec();
    a.push(dir.root("root"));
    a.extend(ports.args());
    a
}

fn with(mut args: Vec<String>, extra: &[&str]) -> Vec<String> {
    args.extend(extra.iter().map(|s| (*s).to_owned()));
    args
}

/// How many sets of ports a test tries before it reports the refusal.
const PORT_ATTEMPTS: usize = 5;

/// Whether `event` is the refusal of a port that something else holds. [`Ports::free`] releases its
/// ports before the server binds them, so a test running beside this one can take one in between.
fn port_was_taken(event: &Json) -> bool {
    event.get("event").str() == "error"
        && event.get("kind").str() == "bind"
        && event
            .get("message")
            .str()
            .contains("another program already uses this port")
}

/// Start a server that is meant to run, and return it with its first line. `setup` chooses the
/// ports and builds the arguments; it is called again if one of them was taken before the server
/// bound it. Any other first line, and the last attempt's, goes back to the test to judge.
fn start_with(
    mut setup: impl FnMut() -> (Ports, Vec<String>),
    env: &[(&str, &str)],
) -> (Ports, Proc, Json) {
    let mut attempt = 1;
    loop {
        let (ports, args) = setup();
        let p = Proc::spawn(&args, env);
        let first = p.next_event();
        if attempt == PORT_ATTEMPTS || !port_was_taken(&first) {
            return (ports, p, first);
        }
        attempt += 1;
    }
}

/// [`start_with`] for the usual loopback server: [`base`] on free ports, then `extra`.
fn start(dir: &Dir, extra: &[&str], env: &[(&str, &str)]) -> (Ports, Proc, Json) {
    start_with(
        || {
            let ports = Ports::free();
            let args = with(base(dir, &ports), extra);
            (ports, args)
        },
        env,
    )
}

// ---------------------------------------------------------------------------------------------
// --print-config
// ---------------------------------------------------------------------------------------------

#[test]
fn print_config_prints_one_json_line_and_opens_no_socket() {
    let dir = Dir::new("root");
    // Hold every port: a server that bound anything would fail with exit 3.
    let (ports, _udp, _tcp) = Ports::held();
    let args = with(
        base(&dir, &ports),
        &[
            "--arch",
            "7=boot.bin",
            "--limit",
            "max_tftp_transfers=3",
            "--print-config",
        ],
    );
    let (code, events, _err) = run_to_exit(&args, &[]);
    assert_eq!(code, 0);
    assert_eq!(events.len(), 1, "exactly one line: {events:?}");
    let e = &events[0];
    assert_eq!(e.get("event").str(), "config");
    assert_eq!(e.get("mode").str(), "proxydhcp");
    assert_eq!(e.get("binds").strings(), ["127.0.0.1"]);
    assert_eq!(e.get("ports").get("dhcp").num(), u64::from(ports.dhcp));
    assert_eq!(e.get("ports").get("http").num(), u64::from(ports.http));
    assert_eq!(e.get("arch").get("7").str(), "boot.bin");
    assert_eq!(e.get("limits").get("max_tftp_transfers").str(), "3");
    assert_eq!(e.get("log_file"), &Json::Null);
    assert_eq!(e.get("switch"), &Json::Null);
    assert!(e.get("root").str().ends_with("root"));
}

#[test]
fn print_config_lists_the_dhcpv6_port_broadcast_listen_and_relays() {
    let dir = Dir::new("root");
    let ports = Ports::free();

    let args = with(base(&dir, &ports), &["--print-config"]);
    let (code, events, err) = run_to_exit(&args, &[]);
    assert_eq!(code, 0, "{err}");
    let e = &events[0];
    assert_eq!(e.get("ports").get("dhcp6").num(), 547);
    assert_eq!(e.get("broadcast_listen"), &Json::Bool(false));
    assert_eq!(e.get("relays"), &Json::Arr(Vec::new()));

    // The relays of the file are listed; a --relay flag replaces that list.
    let file = dir.config("relay = 10.0.0.1\nrelay = 10.0.0.2\n[ports]\ndhcp6 = 1547\n");
    let args = with(
        base(&dir, &ports),
        &["--config", &file, "--broadcast-listen", "--print-config"],
    );
    let (code, events, err) = run_to_exit(&args, &[]);
    assert_eq!(code, 0, "{err}");
    let e = &events[0];
    assert_eq!(e.get("ports").get("dhcp6").num(), 1547);
    assert_eq!(e.get("broadcast_listen"), &Json::Bool(true));
    assert_eq!(e.get("relays").strings(), ["10.0.0.1", "10.0.0.2"]);

    let args = with(
        base(&dir, &ports),
        &["--config", &file, "--relay", "10.0.1.1", "--print-config"],
    );
    let (code, events, err) = run_to_exit(&args, &[]);
    assert_eq!(code, 0, "{err}");
    assert_eq!(events[0].get("relays").strings(), ["10.0.1.1"]);
}

#[test]
fn print_config_lists_the_boot_server_and_bootp_settings() {
    let dir = Dir::new("root");
    let ports = Ports::free();

    let args = with(base(&dir, &ports), &["--print-config"]);
    let (code, events, err) = run_to_exit(&args, &[]);
    assert_eq!(code, 0, "{err}");
    let e = &events[0];
    assert_eq!(e.get("boot_server").keys(), [] as [&str; 0]);
    assert_eq!(e.get("bootp_file"), &Json::Null);
    assert_eq!(e.get("bootp_addresses"), &Json::Bool(false));

    let args = with(
        base(&dir, &ports),
        &[
            "--arch",
            "7=elsewhere.efi",
            "--boot-server",
            "7=192.0.2.9",
            "--bootp-file",
            "boot.bin",
            "--bootp-addresses",
            "--mode",
            "dhcp",
            "--switch",
            "lab",
            "--i-am-the-only-dhcp-server",
            "no-other-dhcp-server-on-this-switch",
            "--relay",
            "fd00::1",
            "--print-config",
        ],
    );
    let (code, events, err) = run_to_exit(&args, &[]);
    assert_eq!(code, 0, "{err}");
    let e = &events[0];
    assert_eq!(e.get("boot_server").get("7").str(), "192.0.2.9");
    assert_eq!(e.get("bootp_file").str(), "boot.bin");
    assert_eq!(e.get("bootp_addresses"), &Json::Bool(true));
    assert_eq!(e.get("relays").strings(), ["fd00::1"]);
}

#[test]
fn print_config_lists_the_diagnostic_switches() {
    let dir = Dir::new("root");
    let ports = Ports::free();

    let args = with(base(&dir, &ports), &["--print-config"]);
    let (code, events, err) = run_to_exit(&args, &[]);
    assert_eq!(code, 0, "{err}");
    assert_eq!(events[0].get("log_packets"), &Json::Bool(false));
    assert_eq!(events[0].get("pxe_vendor_option"), &Json::Bool(false));

    let args = with(
        base(&dir, &ports),
        &[
            "--log-packets",
            "--pxe-vendor-option",
            "--mode",
            "dhcp",
            "--switch",
            "lab",
            "--i-am-the-only-dhcp-server",
            "no-other-dhcp-server-on-this-switch",
            "--print-config",
        ],
    );
    let (code, events, err) = run_to_exit(&args, &[]);
    assert_eq!(code, 0, "{err}");
    assert_eq!(events[0].get("log_packets"), &Json::Bool(true));
    assert_eq!(events[0].get("pxe_vendor_option"), &Json::Bool(true));

    // The vendor option needs full DHCP; a proxy has nothing to add.
    let args = with(
        base(&dir, &ports),
        &["--pxe-vendor-option", "--print-config"],
    );
    let (code, _, _) = run_to_exit(&args, &[]);
    assert_eq!(code, 2);
}

/// The contract names every key of the `config` line (`docs/hyperward-contract.md`), and the
/// two diagnostic flags and their file keys appear in the user guide.
#[test]
fn the_documents_name_every_print_config_key_and_the_diagnostic_switches() {
    let contract = include_str!("../../../docs/hyperward-contract.md");
    let running = include_str!("../../../docs/running.md");
    let dir = Dir::new("root");
    let ports = Ports::free();
    let args = with(base(&dir, &ports), &["--print-config"]);
    let (code, events, err) = run_to_exit(&args, &[]);
    assert_eq!(code, 0, "{err}");
    for key in events[0].keys() {
        assert!(
            contract.contains(&format!("\"{key}\"")) || contract.contains(&format!("`{key}`")),
            "the contract does not name the config key `{key}`"
        );
    }
    for name in [
        "log-packets",
        "pxe-vendor-option",
        "log_packets",
        "pxe_vendor_option",
    ] {
        assert!(running.contains(name), "docs/running.md lacks {name}");
        assert!(contract.contains(name), "the contract lacks {name}");
    }
}

#[test]
fn print_config_rejects_what_a_run_would_reject() {
    let dir = Dir::new("root");
    let ports = Ports::free();
    let args = with(
        base(&dir, &ports),
        &["--arch", "7=missing.bin", "--print-config"],
    );
    let (code, events, err) = run_to_exit(&args, &[]);
    assert_eq!(code, 2);
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].get("event").str(), "error");
    assert_eq!(events[0].get("kind").str(), "config");
    assert_eq!(events[0].get("exit").num(), 2);
    assert!(
        events[0].get("message").str().contains("arch.7"),
        "{events:?}"
    );
    assert!(err.contains("arch.7"));
}

#[test]
fn hostile_text_in_the_output_cannot_break_the_line() {
    // The switch name is free text and is echoed back; the root and log paths are echoed too.
    let hostile = "a\"b\\c\n{\"event\":\"stopped\"}\td\u{1b}[31m\u{e9}\u{1f600}\u{2028}";
    let mut dir_name = String::from("ro ot's \u{e9}\u{4e2d}");
    if cfg!(unix) {
        dir_name.push_str("\"q\\z");
    }
    let dir = Dir::new(&dir_name);
    let ports = Ports::free();
    let mut args: Vec<String> = ["--bind", "127.0.0.1", "--root"]
        .map(str::to_owned)
        .to_vec();
    args.push(dir.root(&dir_name));
    args.extend(ports.args());
    let log = dir.0.join("lo g.log").display().to_string();
    args.extend(["--switch", hostile, "--log-file", &log, "--print-config"].map(str::to_owned));
    let (code, events, _err) = run_to_exit(&args, &[]);
    assert_eq!(code, 0);
    assert_eq!(
        events.len(),
        1,
        "a forged second line would show up here: {events:?}"
    );
    let e = &events[0];
    assert_eq!(e.get("event").str(), "config");
    assert_eq!(e.get("switch").str(), hostile);
    // The root is canonicalised, so compare the tail; it must survive the round trip intact.
    assert!(
        e.get("root").str().ends_with(&dir_name),
        "{:?}",
        e.get("root")
    );
    assert!(e.get("log_file").str().ends_with("lo g.log"));
}

#[test]
fn hostile_stop_file_path_is_escaped_in_the_ready_line() {
    let dir = Dir::new("root");
    let stop = dir.0.join("st\"op\\file\u{e9}").display().to_string();
    let (_, mut p, ready) = start(&dir, &["--quiet"], &[("PXESERVE_STOP_FILE", &stop)]);
    assert_eq!(ready.get("event").str(), "ready");
    assert_eq!(ready.get("stop_file").str(), stop);
    p.quit();
    let _ = p.finish();
}

// ---------------------------------------------------------------------------------------------
// Running: ready, stopped, stop methods
// ---------------------------------------------------------------------------------------------

#[test]
fn ready_then_quit_gives_ready_and_stopped_and_exit_zero() {
    let dir = Dir::new("root");
    let (ports, mut p, ready) = start(&dir, &["--arch", "0=boot.bin"], &[]);
    let pid = u64::from(p.child.id());
    assert_eq!(ready.keys()[0], "event", "the event key comes first");
    for key in [
        "mode",
        "binds",
        "ports",
        "bound",
        "root",
        "pid",
        "log_file",
        "stop_file",
    ] {
        assert!(ready.keys().contains(&key), "missing `{key}`");
    }
    assert_eq!(ready.get("event").str(), "ready");
    assert_eq!(ready.get("mode").str(), "proxydhcp");
    assert_eq!(ready.get("binds").strings(), ["127.0.0.1"]);
    assert_eq!(ready.get("pid").num(), pid);
    let rp = ready.get("ports");
    assert_eq!(rp.get("dhcp").num(), u64::from(ports.dhcp));
    assert_eq!(rp.get("dhcp_client").num(), u64::from(ports.client));
    assert_eq!(rp.get("tftp").num(), u64::from(ports.tftp));
    assert_eq!(rp.get("proxy").num(), u64::from(ports.proxy));
    assert_eq!(rp.get("http").num(), u64::from(ports.http));
    assert_eq!(
        ready.get("bound").get("tftp").strings(),
        [format!("127.0.0.1:{}", ports.tftp)]
    );
    // Nothing of these two kinds is bound: an IPv4 bind, and no --broadcast-listen.
    assert_eq!(rp.get("dhcp6"), &Json::Null);
    assert_eq!(ready.get("bound").get("dhcp6"), &Json::Arr(Vec::new()));
    assert_eq!(
        ready.get("bound").get("dhcp_broadcast"),
        &Json::Arr(Vec::new())
    );
    // Ready means ready: the TCP port accepts a connection now.
    drop(std::net::TcpStream::connect(("127.0.0.1", ports.http)).expect("http port is listening"));
    p.quit();
    let stopped = p.next_event();
    assert_eq!(stopped.get("event").str(), "stopped");
    assert_eq!(stopped.get("reason").str(), "stdin");
    assert_eq!(stopped.get("pid").num(), pid);
    assert_eq!(stopped.get("exit").num(), 0);
    assert_eq!(stopped.get("detached").num(), 0);
    let (code, rest, err) = p.finish();
    assert_eq!(code, 0);
    assert!(rest.is_empty(), "nothing else on standard output: {rest:?}");
    assert!(
        err.contains("mode: ProxyDHCP"),
        "the plan goes to standard error: {err}"
    );
}

#[test]
fn ready_reports_the_dhcpv6_socket() {
    if UdpSocket::bind("[::1]:0").is_err() {
        eprintln!("SKIP: cannot bind [::1] on this host; DHCPv6 ready line not checked");
        return;
    }
    let dir = Dir::new("root");
    let mut dhcp6 = 0;
    let (_, mut p, ready) = start_with(
        || {
            let mut ports = Ports::free();
            dhcp6 = {
                let udp: Vec<UdpSocket> = (0..2)
                    .map(|_| UdpSocket::bind("[::1]:0").unwrap())
                    .collect();
                let tcp = TcpListener::bind("[::1]:0").unwrap();
                ports.tftp = udp[0].local_addr().unwrap().port();
                ports.http = tcp.local_addr().unwrap().port();
                udp[1].local_addr().unwrap().port()
            };
            let file = dir.config(&format!("[ports]\ndhcp6 = {dhcp6}\n"));
            let mut args: Vec<String> = ["--bind", "::1", "--quiet", "--config", &file, "--root"]
                .map(str::to_owned)
                .to_vec();
            args.push(dir.root("root"));
            args.extend(ports.args());
            (ports, args)
        },
        &[],
    );
    assert_eq!(ready.get("event").str(), "ready");
    assert_eq!(ready.get("ports").get("dhcp6").num(), u64::from(dhcp6));
    assert_eq!(
        ready.get("bound").get("dhcp6").strings(),
        [format!("[::1]:{dhcp6}")]
    );
    p.quit();
    let _ = p.finish();
}

#[test]
fn ready_reports_the_broadcast_socket_where_there_is_one() {
    let dir = Dir::new("root");
    let (ports, mut p, ready) = start(&dir, &["--broadcast-listen", "--quiet"], &[]);
    assert_eq!(ready.get("event").str(), "ready");
    let expected = if cfg!(target_os = "linux") {
        vec![format!("255.255.255.255:{}", ports.dhcp)]
    } else {
        Vec::new()
    };
    assert_eq!(ready.get("bound").get("dhcp_broadcast").strings(), expected);
    p.quit();
    let _ = p.finish();
}

#[test]
fn stop_file_stops_cleanly_and_is_the_reported_reason() {
    let dir = Dir::new("root");
    let stop = dir.0.join("stop-now");
    let stop_text = stop.display().to_string();
    let (_, p, ready) = start(&dir, &["--quiet"], &[("PXESERVE_STOP_FILE", &stop_text)]);
    assert_eq!(ready.get("stop_file").str(), stop_text);
    fs::write(&stop, b"").unwrap();
    let stopped = p.next_event();
    assert_eq!(stopped.get("event").str(), "stopped");
    assert_eq!(stopped.get("reason").str(), "stop_file");
    let (code, rest, err) = p.finish();
    assert_eq!(code, 0);
    assert_eq!(rest, Vec::<Json>::new());
    assert!(
        err.is_empty(),
        "--quiet leaves standard error empty on a clean run: {err}"
    );
}

#[test]
fn a_stop_aborts_a_transfer_in_flight_tells_its_client_and_leaves_the_log_complete() {
    let dir = Dir::new("root");
    fs::write(dir.0.join("root").join("big.bin"), vec![7u8; 5000]).unwrap();
    let log_path = dir.0.join("server.log");
    let stop = dir.0.join("stop-now");
    let stop_text = stop.display().to_string();
    let (ports, p, ready) = start(
        &dir,
        &["--quiet", "--log-file", &log_path.display().to_string()],
        &[("PXESERVE_STOP_FILE", &stop_text)],
    );
    assert_eq!(ready.get("event").str(), "ready");
    // A client that asks for the file and never acknowledges, so the transfer stays open.
    let client = UdpSocket::bind("127.0.0.1:0").unwrap();
    let mut request = vec![0u8, 1];
    request.extend_from_slice(b"big.bin");
    request.push(0);
    request.extend_from_slice(b"octet");
    request.push(0);
    client.send_to(&request, ("127.0.0.1", ports.tftp)).unwrap();
    let mut buf = [0u8; 2048];
    let end = Instant::now() + WAIT;
    loop {
        assert!(Instant::now() < end, "no DATA from the server");
        if let Ok((n, _)) = recv_within(&client, &mut buf, Duration::from_millis(200)) {
            assert_eq!(
                &buf[..2],
                &[0, 3],
                "first answer is DATA, got {:?}",
                &buf[..n]
            );
            break;
        }
    }
    let asked = Instant::now();
    fs::write(&stop, b"").unwrap();
    let stopped = p.next_event();
    assert_eq!(stopped.get("event").str(), "stopped");
    assert_eq!(stopped.get("reason").str(), "stop_file");
    assert_eq!(stopped.get("detached").num(), 0);
    assert!(stopped.get("joined").num() >= 3, "{stopped:?}");
    assert!(
        asked.elapsed() < Duration::from_secs(4),
        "a transfer held the shutdown for {:?}",
        asked.elapsed()
    );
    // The client was told: an ERROR datagram (opcode 5) is waiting for it.
    let mut told = false;
    while let Ok((n, _)) = recv_within(&client, &mut buf, Duration::from_millis(200)) {
        if n >= 2 && buf[..2] == [0, 5] {
            told = true;
            break;
        }
    }
    assert!(told, "the aborted client got no ERROR");
    let (code, rest, _err) = p.finish();
    assert_eq!(code, 0);
    assert!(rest.is_empty(), "{rest:?}");
    // The decision line written during shutdown reached the file before the process ended.
    let log = fs::read_to_string(&log_path).unwrap();
    assert!(
        log.contains("proto=tftp") && log.contains("cancelled: server shutting down"),
        "{log}"
    );
}

#[test]
fn end_of_file_on_stdin_does_not_stop_the_server() {
    let dir = Dir::new("root");
    let (ports, mut p, ready) = start(&dir, &["--quiet"], &[]);
    assert_eq!(ready.get("event").str(), "ready");
    drop(p.child.stdin.take());
    thread::sleep(Duration::from_millis(800));
    assert!(
        p.child.try_wait().unwrap().is_none(),
        "still serving after stdin closed"
    );
    assert!(p.lines.try_recv().is_err(), "no stopped line yet");
    // The server is still answering on its TCP port.
    drop(std::net::TcpStream::connect(("127.0.0.1", ports.http)).expect("still listening"));
}

#[test]
fn a_second_quit_exits_at_once_with_code_one_and_no_stopped_line() {
    let dir = Dir::new("root");
    let (_, mut p, ready) = start(&dir, &["--quiet"], &[]);
    assert_eq!(ready.get("event").str(), "ready");
    let stdin = p.child.stdin.as_mut().unwrap();
    // Both lines at once: the watcher reads them back to back, so the second arrives before the
    // main loop has finished the clean shutdown or even woken up.
    stdin.write_all(b"quit\nquit\n").unwrap();
    stdin.flush().unwrap();
    let (code, rest, _err) = p.finish();
    // Either the forced exit won the race (code 1, no stopped line) or the clean path finished
    // first (code 0, one stopped line); anything else is a bug.
    match code {
        1 => assert!(rest.is_empty(), "{rest:?}"),
        0 => assert_eq!(rest.len(), 1),
        other => panic!("unexpected exit code {other}"),
    }
}

#[test]
fn a_second_quit_does_force_the_exit_code_one_in_practice() {
    // The test above tolerates both outcomes because the two lines race the clean shutdown. This
    // one fails if the forced path never wins: with the second request ignored, every run would
    // end cleanly with code 0. A forced exit leaves no `stopped` line.
    let mut forced = false;
    for _ in 0..8 {
        let dir = Dir::new("root");
        let (_, mut p, ready) = start(&dir, &["--quiet"], &[]);
        assert_eq!(ready.get("event").str(), "ready");
        let stdin = p.child.stdin.as_mut().unwrap();
        stdin
            .write_all(
                b"quit
quit
",
            )
            .unwrap();
        stdin.flush().unwrap();
        let (code, rest, _err) = p.finish();
        assert!(code == 0 || code == 1, "exit code {code}");
        if code == 1 {
            assert!(
                rest.is_empty(),
                "a forced exit prints no stopped line: {rest:?}"
            );
            forced = true;
            break;
        }
    }
    assert!(forced, "eight double-quit runs and none was forced out");
}

// ---------------------------------------------------------------------------------------------
// Exit codes
// ---------------------------------------------------------------------------------------------

fn only_error(events: &[Json], kind: &str, code: u64) {
    assert_eq!(
        events.len(),
        1,
        "exactly one line on standard output: {events:?}"
    );
    assert_eq!(events[0].get("event").str(), "error");
    assert_eq!(events[0].get("kind").str(), kind);
    assert_eq!(events[0].get("exit").num(), code);
    assert_ne!(events[0].get("message").str(), "");
}

#[test]
fn usage_errors_exit_two() {
    for args in [
        vec!["--no-such-flag"],
        vec!["positional"],
        vec!["--root"],
        vec!["--print-config", "--print-config"],
        vec!["--quiet=yes"],
    ] {
        let args: Vec<String> = args.into_iter().map(str::to_owned).collect();
        let (code, events, err) = run_to_exit(&args, &[]);
        assert_eq!(code, 2, "{args:?}");
        only_error(&events, "usage", 2);
        assert!(err.starts_with("pxeserve: "), "{err}");
    }
}

#[test]
fn configuration_errors_exit_two() {
    let dir = Dir::new("root");
    let ports = Ports::free();
    // No --bind at all: nothing is bound unless named.
    let (code, events, _) = run_to_exit(&["--root".to_owned(), dir.root("root")], &[]);
    assert_eq!(code, 2);
    only_error(&events, "config", 2);
    // A root that does not exist.
    let args = ["--bind", "127.0.0.1", "--root", "D:/no/such/pxeserve/root"].map(str::to_owned);
    let (code, events, _) = run_to_exit(&args, &[]);
    assert_eq!(code, 2);
    only_error(&events, "config", 2);
    // Full DHCP without the acknowledgement: the guard.
    let args = with(
        base(&dir, &ports),
        &["--mode", "dhcp", "--switch", "pxelab"],
    );
    let (code, events, err) = run_to_exit(&args, &[]);
    assert_eq!(code, 2);
    only_error(&events, "config", 2);
    assert!(err.contains("i-am-the-only-dhcp-server"), "{err}");
}

#[test]
fn a_stale_stop_file_exits_two_before_binding() {
    let dir = Dir::new("root");
    let ports = Ports::free();
    let stop = dir.0.join("already-there");
    fs::write(&stop, b"").unwrap();
    let (code, events, _) = run_to_exit(
        &base(&dir, &ports),
        &[("PXESERVE_STOP_FILE", &stop.display().to_string())],
    );
    assert_eq!(code, 2);
    only_error(&events, "stop_file", 2);
}

#[test]
fn a_log_file_inside_the_root_exits_two() {
    let dir = Dir::new("root");
    let ports = Ports::free();
    let inside = dir.0.join("root").join("x.log").display().to_string();
    let (code, events, _) = run_to_exit(&with(base(&dir, &ports), &["--log-file", &inside]), &[]);
    assert_eq!(code, 2);
    only_error(&events, "config", 2);
}

#[test]
fn a_port_in_use_exits_three_with_one_error_line() {
    let dir = Dir::new("root");
    // The DHCP port stays taken on the same address so the first bind fails.
    let (ports, _squatters, _) = Ports::held();
    let (code, events, err) = run_to_exit(&base(&dir, &ports), &[]);
    assert_eq!(code, 3, "stderr: {err}");
    only_error(&events, "bind", 3);
    let message = events[0].get("message").str();
    assert!(
        message.contains(&ports.dhcp.to_string()),
        "names the port: {message}"
    );
    assert!(message.contains("DHCP"), "names the service: {message}");
}

#[test]
fn a_tcp_port_in_use_exits_three() {
    let dir = Dir::new("root");
    // Release the UDP ports and keep the TCP one, so the TCP bind is what fails. A released port
    // can be taken before the server binds it, so a refusal of a UDP port is tried again.
    let mut attempt = 1;
    let (code, events) = loop {
        let (ports, udp, _squatter) = Ports::held();
        drop(udp);
        let (code, events, _) = run_to_exit(&base(&dir, &ports), &[]);
        let udp_taken = events
            .iter()
            .any(|e| port_was_taken(e) && e.get("message").str().contains(" on UDP "));
        if attempt == PORT_ATTEMPTS || !udp_taken {
            break (code, events);
        }
        attempt += 1;
    };
    assert_eq!(code, 3);
    only_error(&events, "bind", 3);
    assert!(events[0].get("message").str().contains("TCP"));
}

#[test]
fn help_exits_zero_and_is_the_one_non_json_output() {
    let out = Command::new(BIN).arg("--help").output().unwrap();
    assert_eq!(out.status.code(), Some(0));
    let text = String::from_utf8(out.stdout).unwrap();
    assert!(
        text.contains("--print-config") && text.contains("--quiet"),
        "{text}"
    );
    assert!(text.contains("exit codes"), "{text}");
}

#[test]
fn full_dhcp_mode_is_reported_and_warns_on_standard_error() {
    let dir = Dir::new("root");
    let ports = Ports::free();
    let args = with(
        base(&dir, &ports),
        &[
            "--mode",
            "dhcp",
            "--switch",
            "pxelab",
            "--i-am-the-only-dhcp-server",
            "no-other-dhcp-server-on-this-switch",
            "--print-config",
        ],
    );
    let (code, events, err) = run_to_exit(&args, &[]);
    assert_eq!(code, 0);
    assert_eq!(events[0].get("mode").str(), "dhcp");
    assert_eq!(events[0].get("switch").str(), "pxelab");
    assert!(err.contains("FULL DHCP MODE"), "{err}");
}

#[test]
fn the_log_size_limit_reaches_the_log_file() {
    let dir = Dir::new("root");
    let log = dir.0.join("pxe.log");
    // Already past one MiB: the first line written must rotate it.
    fs::write(&log, vec![b'\n'; (1 << 20) + 1]).unwrap();
    let log_text = log.display().to_string();
    let (ports, mut p, ready) = start(
        &dir,
        &[
            "--log-file",
            &log_text,
            "--limit",
            "max_log_mib=1",
            "--quiet",
        ],
        &[],
    );
    assert_eq!(ready.get("event").str(), "ready");
    let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
    let old = dir.0.join("pxe.log.1");
    let end = Instant::now() + WAIT;
    while !old.exists() {
        assert!(Instant::now() < end, "the log was never rotated");
        sock.send_to(&[0, 4, 0, 0], ("127.0.0.1", ports.tftp))
            .unwrap();
        thread::sleep(Duration::from_millis(20));
    }
    p.quit();
    let (code, _, _) = p.finish();
    assert_eq!(code, 0);
    assert!(fs::metadata(&log).unwrap().len() < 1 << 20);
}

#[test]
fn a_closed_standard_error_pipe_does_not_stop_the_server() {
    let dir = Dir::new("root");
    let ports = Ports::free();
    let mut p = Proc::spawn(&base(&dir, &ports), &[]);
    assert_eq!(p.next_event().get("event").str(), "ready");
    drop(p.child.stderr.take());
    let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
    // Each datagram gets a decision line, which is echoed to standard error.
    for _ in 0..5 {
        sock.send_to(b"junk", ("127.0.0.1", ports.dhcp)).unwrap();
        thread::sleep(Duration::from_millis(300));
    }
    assert!(p.child.try_wait().unwrap().is_none(), "the server exited");
    p.quit();
    let status = p.child.wait().unwrap();
    assert_eq!(status.code(), Some(0));
}
