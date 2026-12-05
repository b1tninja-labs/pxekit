//! `boot.hostile.noio`: the sans-I/O crates contain no socket, file, clock, thread, process, environment or
//! randomness API, no async runtime and no `unsafe`.
//!
//! Every crate under `crates/` is scanned except `pxeserve`, the only crate PLAN.md allows to touch the
//! network, the file system or a clock. A new crate is therefore sans-I/O until it is named in [`IO_CRATES`].
//!
//! The sibling crates `dhcpkit`, `tftpkit` and `httpkit` (path dependencies outside this repository) are not scanned
//! here: each owns its own scan (`tftpkit/crates/tftpkit/tests/noio.rs`; `dhcpkit` is codec-only and takes no
//! I/O dependency; `httpkit` is std-only with no dependencies, but its scan is its row `hostile.noio`, still open
//! there, so the HTTP core has had no scan since `switch2`). Their sans-I/O claim is theirs; only the glue crates in `crates/` are checked from this repository.
//!
//! The scan is token aware: comments, string literals (plain, byte, C and raw) and character literals are
//! blanked first, then `use` trees are expanded into full paths, so a name in a comment or a string is not a
//! finding and a name inside a `macro_rules!` body, a `use` group or an `as` alias is. Data types that live
//! in `std::net` (addresses) and `std::time::Duration` are allowed: they hold values and open nothing.
//! `core::net` is not touched at all. Exceptions live in `lint_allow.txt`, one reason per entry.

use std::fs;
use std::path::{Path, PathBuf};

/// Crates that may do I/O. Everything else under `crates/` is scanned.
const IO_CRATES: &[&str] = &["pxeserve"];

/// `std::net` items that are plain data.
const NET_DATA: &[&str] = &[
    "IpAddr",
    "Ipv4Addr",
    "Ipv6Addr",
    "SocketAddr",
    "SocketAddrV4",
    "SocketAddrV6",
    "AddrParseError",
    "Ipv6MulticastScope",
];

/// `std::time` items that are plain data (everything else reads or waits on a clock).
const TIME_DATA: &[&str] = &["Duration", "TryFromFloatSecsError"];

/// Crates whose first path segment is an I/O, clock, randomness or runtime API.
const BANNED_CRATES: &[(&str, &str)] = &[
    ("rand", "random"),
    ("rand_core", "random"),
    ("getrandom", "random"),
    ("fastrand", "random"),
    ("tokio", "runtime"),
    ("async_std", "runtime"),
    ("smol", "runtime"),
    ("mio", "net"),
    ("socket2", "net"),
    ("libc", "net"),
    ("windows_sys", "net"),
    ("winapi", "net"),
];

#[derive(Debug, Clone, PartialEq, Eq)]
struct Finding {
    line: usize,
    rule: &'static str,
    what: String,
}

/// Replace comments, string literals and character literals by spaces, keeping newlines.
fn strip(src: &str) -> Vec<char> {
    let c: Vec<char> = src.chars().collect();
    let mut out = c.clone();
    let blank = |out: &mut Vec<char>, from: usize, to: usize| {
        for ch in &mut out[from..to.min(c.len())] {
            if *ch != '\n' {
                *ch = ' ';
            }
        }
    };
    let ident = |ch: char| ch.is_alphanumeric() || ch == '_';
    let mut i = 0;
    while i < c.len() {
        let at = c[i];
        let prev_ident = i > 0 && ident(c[i - 1]);
        if at == '/' && c.get(i + 1) == Some(&'/') {
            let mut j = i;
            while j < c.len() && c[j] != '\n' {
                j += 1;
            }
            blank(&mut out, i, j);
            i = j;
        } else if at == '/' && c.get(i + 1) == Some(&'*') {
            let (mut depth, mut j) = (1, i + 2);
            while j < c.len() && depth > 0 {
                if c[j] == '/' && c.get(j + 1) == Some(&'*') {
                    depth += 1;
                    j += 2;
                } else if c[j] == '*' && c.get(j + 1) == Some(&'/') {
                    depth -= 1;
                    j += 2;
                } else {
                    j += 1;
                }
            }
            blank(&mut out, i, j);
            i = j;
        } else if !prev_ident && matches!(at, 'r' | 'b' | 'c') && raw_start(&c, i).is_some() {
            let (hashes, open) = raw_start(&c, i).unwrap_or((0, i));
            // The body ends at a quote followed by `hashes` hashes.
            let mut j = open + 1;
            while j < c.len() {
                if c[j] == '"' && (1..=hashes).all(|k| c.get(j + k) == Some(&'#')) {
                    j += 1 + hashes;
                    break;
                }
                j += 1;
            }
            blank(&mut out, i, j);
            i = j;
        } else if at == '"' {
            let mut j = i + 1;
            while j < c.len() && c[j] != '"' {
                j += if c[j] == '\\' { 2 } else { 1 };
            }
            blank(&mut out, i, j + 1);
            i = j + 1;
        } else if at == '\'' {
            // A character literal (`'x'`, `'\n'`, `'"'`) or a lifetime (`'a`, `'static`).
            if c.get(i + 1) == Some(&'\\') {
                let mut j = i + 2;
                while j < c.len() && c[j] != '\'' {
                    j += 1;
                }
                blank(&mut out, i, j + 1);
                i = j + 1;
            } else if c.get(i + 2) == Some(&'\'') {
                blank(&mut out, i, i + 3);
                i += 3;
            } else {
                i += 1;
            }
        } else {
            i += 1;
        }
    }
    out
}

/// If a raw string literal starts at `i` (`r"`, `r#"`, `br"`, `cr#"`), return its hash count and the
/// index of the opening quote.
fn raw_start(c: &[char], i: usize) -> Option<(usize, usize)> {
    let mut j = i;
    if matches!(c[j], 'b' | 'c') {
        j += 1;
    }
    if c.get(j) != Some(&'r') {
        return None;
    }
    j += 1;
    let mut hashes = 0;
    while c.get(j) == Some(&'#') {
        hashes += 1;
        j += 1;
    }
    (c.get(j) == Some(&'"')).then_some((hashes, j))
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Tok {
    Ident(String),
    Sym(char),
}

fn tokenize(code: &[char]) -> Vec<(Tok, usize)> {
    let mut toks = Vec::new();
    let (mut i, mut line) = (0, 1);
    while i < code.len() {
        let ch = code[i];
        if ch == '\n' {
            line += 1;
            i += 1;
        } else if ch.is_alphabetic() || ch == '_' {
            let start = i;
            while i < code.len() && (code[i].is_alphanumeric() || code[i] == '_') {
                i += 1;
            }
            let mut name: String = code[start..i].iter().collect();
            // A raw identifier `r#fs` is the identifier `fs`.
            if name == "r" && code.get(i) == Some(&'#') {
                i += 1;
                let s = i;
                while i < code.len() && (code[i].is_alphanumeric() || code[i] == '_') {
                    i += 1;
                }
                name = code[s..i].iter().collect();
            }
            toks.push((Tok::Ident(name), line));
        } else if ch.is_ascii_digit() {
            while i < code.len() && (code[i].is_alphanumeric() || code[i] == '_' || code[i] == '.')
            {
                i += 1;
            }
        } else {
            if !ch.is_whitespace() {
                toks.push((Tok::Sym(ch), line));
            }
            i += 1;
        }
    }
    toks
}

struct Cursor<'a> {
    toks: &'a [(Tok, usize)],
    pos: usize,
}

impl Cursor<'_> {
    fn peek(&self) -> Option<&Tok> {
        self.toks.get(self.pos).map(|t| &t.0)
    }
    fn is_sym(&self, ch: char) -> bool {
        self.peek() == Some(&Tok::Sym(ch))
    }
    fn is_path_sep(&self) -> bool {
        self.is_sym(':') && self.toks.get(self.pos + 1).map(|t| &t.0) == Some(&Tok::Sym(':'))
    }
    fn skip_path_sep(&mut self) {
        self.pos += 2;
    }
    fn line(&self) -> usize {
        self.toks.get(self.pos).map_or(0, |t| t.1)
    }
}

/// Expand one `use` tree into full paths. `*` is kept as a final segment, `self` is dropped.
fn use_tree(cur: &mut Cursor, prefix: &mut Vec<String>, out: &mut Vec<(Vec<String>, usize)>) {
    let depth = prefix.len();
    if cur.is_path_sep() {
        cur.skip_path_sep();
    }
    loop {
        match cur.peek().cloned() {
            Some(Tok::Sym('{')) => {
                cur.pos += 1;
                loop {
                    use_tree(cur, prefix, out);
                    if cur.is_sym(',') {
                        cur.pos += 1;
                    } else {
                        break;
                    }
                }
                if cur.is_sym('}') {
                    cur.pos += 1;
                }
                break;
            }
            Some(Tok::Sym('*')) => {
                let line = cur.line();
                cur.pos += 1;
                let mut p = prefix.clone();
                p.push("*".to_owned());
                out.push((p, line));
                break;
            }
            Some(Tok::Ident(name)) => {
                let line = cur.line();
                cur.pos += 1;
                if name != "self" {
                    prefix.push(name);
                }
                if cur.is_path_sep() {
                    cur.skip_path_sep();
                    continue;
                }
                if cur.peek() == Some(&Tok::Ident("as".to_owned())) {
                    cur.pos += 2;
                }
                out.push((prefix.clone(), line));
                break;
            }
            _ => break,
        }
    }
    prefix.truncate(depth);
}

fn classify(path: &[String]) -> Option<&'static str> {
    let first = path.first()?.as_str();
    if let Some((_, rule)) = BANNED_CRATES.iter().find(|(name, _)| *name == first) {
        return Some(rule);
    }
    if first != "std" {
        return None;
    }
    let item = |i: usize| path.get(i).map(String::as_str);
    match item(1)? {
        "fs" => Some("fs"),
        "thread" => Some("thread"),
        "process" => Some("process"),
        "env" => Some("env"),
        "net" => (!item(2).is_some_and(|n| NET_DATA.contains(&n))).then_some("net"),
        "time" => (!item(2).is_some_and(|n| TIME_DATA.contains(&n))).then_some("time"),
        _ => None,
    }
}

/// Scan one source text. Pure: no file access.
fn scan_source(src: &str) -> Vec<Finding> {
    let toks = tokenize(&strip(src));
    let mut cur = Cursor {
        toks: &toks,
        pos: 0,
    };
    let mut paths: Vec<(Vec<String>, usize)> = Vec::new();
    let mut out = Vec::new();
    while let Some(tok) = cur.peek().cloned() {
        let line = cur.line();
        match tok {
            Tok::Ident(w) if w == "unsafe" => {
                out.push(Finding {
                    line,
                    rule: "unsafe",
                    what: "unsafe".to_owned(),
                });
                cur.pos += 1;
            }
            Tok::Ident(w) if w == "use" => {
                cur.pos += 1;
                use_tree(&mut cur, &mut Vec::new(), &mut paths);
            }
            Tok::Ident(w) => {
                // `extern crate rand;` names a crate; a bare path reads `a::b::c`.
                cur.pos += 1;
                let mut p = vec![w];
                while cur.is_path_sep() {
                    cur.skip_path_sep();
                    if let Some(Tok::Ident(n)) = cur.peek().cloned() {
                        p.push(n);
                        cur.pos += 1;
                    } else {
                        break;
                    }
                }
                paths.push((p, line));
            }
            Tok::Sym(_) => cur.pos += 1,
        }
    }
    for (p, line) in paths {
        if let Some(rule) = classify(&p) {
            out.push(Finding {
                line,
                rule,
                what: p.join("::"),
            });
        }
    }
    out.sort_by_key(|f| f.line);
    out
}

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let mut entries: Vec<_> = fs::read_dir(dir)
        .unwrap_or_else(|e| panic!("{}: {e}", dir.display()))
        .map(|e| e.expect("directory entry").path())
        .collect();
    entries.sort();
    for p in entries {
        if p.is_dir() {
            rust_files(&p, out);
        } else if p.extension().is_some_and(|e| e == "rs") {
            out.push(p);
        }
    }
}

struct Allow {
    path: String,
    rule: String,
    used: bool,
}

fn load_allowlist() -> Vec<Allow> {
    let text =
        fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/lint_allow.txt"))
            .expect("tests/lint_allow.txt");
    text.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(|l| {
            let parts: Vec<&str> = l.splitn(3, '|').map(str::trim).collect();
            assert!(
                parts.len() == 3 && parts.iter().all(|p| !p.is_empty()),
                "allowlist entry needs `path | rule | reason`: {l}"
            );
            Allow {
                path: parts[0].to_owned(),
                rule: parts[1].to_owned(),
                used: false,
            }
        })
        .collect()
}

/// The workspace scan: every finding not covered by the allowlist, as printable lines.
fn scan_workspace(root: &Path, allow: &mut [Allow]) -> Vec<String> {
    let mut crates: Vec<_> = fs::read_dir(root.join("crates"))
        .expect("crates/")
        .map(|e| e.expect("entry").path())
        .filter(|p| p.join("src").is_dir())
        .filter(|p| !IO_CRATES.contains(&p.file_name().and_then(|n| n.to_str()).unwrap_or("")))
        .collect();
    crates.sort();
    assert!(
        crates.len() >= 4,
        "found too few crates to scan: {crates:?}"
    );
    let mut violations = Vec::new();
    for krate in crates {
        let mut files = Vec::new();
        rust_files(&krate.join("src"), &mut files);
        for file in files {
            let bytes = fs::read(&file).expect("read source");
            let text = String::from_utf8_lossy(&bytes);
            let rel = file
                .strip_prefix(root.join("crates"))
                .expect("under crates/")
                .to_string_lossy()
                .replace('\\', "/");
            let rel = format!("crates/{rel}");
            for f in scan_source(&text) {
                if let Some(a) = allow.iter_mut().find(|a| a.path == rel && a.rule == f.rule) {
                    a.used = true;
                } else {
                    violations.push(format!("{rel}:{}: {} ({})", f.line, f.what, f.rule));
                }
            }
        }
    }
    violations
}

#[test]
fn sans_io_crates_do_no_io() {
    let mut allow = load_allowlist();
    let violations = scan_workspace(&workspace_root(), &mut allow);
    assert!(
        violations.is_empty(),
        "sans-I/O crates must not use I/O, clock, randomness or unsafe (boot.hostile.noio):\n{}",
        violations.join("\n")
    );
    let stale: Vec<_> = allow
        .iter()
        .filter(|a| !a.used)
        .map(|a| format!("{} | {}", a.path, a.rule))
        .collect();
    assert!(stale.is_empty(), "stale allowlist entries: {stale:?}");
}

// ---- the scanner itself, on invented snippets ----

fn rules(src: &str) -> Vec<&'static str> {
    scan_source(src).into_iter().map(|f| f.rule).collect()
}

#[test]
fn each_banned_family_is_found() {
    let cases: &[(&str, &str)] = &[
        ("fn f() { let _ = std::net::UdpSocket::bind(a); }", "net"),
        ("use std::net::TcpStream;", "net"),
        ("use std::net::{Ipv4Addr, ToSocketAddrs};", "net"),
        ("use std::net;", "net"),
        ("use std::net::*;", "net"),
        ("fn f() { std::fs::read(p); }", "fs"),
        ("use std::fs::File;", "fs"),
        ("use std::fs as filesystem;", "fs"),
        ("use std::{fs, io};", "fs"),
        ("use std::time::{Duration, Instant};", "time"),
        ("fn f() { std::time::SystemTime::now(); }", "time"),
        ("use std::time;", "time"),
        ("use std::thread::sleep;", "thread"),
        ("fn f() { std::process::exit(1) }", "process"),
        ("fn f() { std::env::var(k); }", "env"),
        ("use rand::Rng;", "random"),
        ("fn f() { getrandom::getrandom(&mut b); }", "random"),
        ("use tokio::net::UdpSocket;", "runtime"),
        ("fn f() { let _ = ::std::fs::read(p); }", "fs"),
        ("unsafe fn f() {}", "unsafe"),
        ("fn f() { unsafe { g() } }", "unsafe"),
    ];
    for (src, rule) in cases {
        assert!(rules(src).contains(rule), "missed {rule} in {src:?}");
    }
}

#[test]
fn data_types_and_core_are_allowed() {
    let ok = "use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4};\n\
              use std::time::Duration;\n\
              use core::net::IpAddr;\n\
              use std::io::{Read, Write};\n\
              use std::collections::HashMap;\n\
              #![forbid(unsafe_code)]\n\
              fn f(_: std::net::Ipv4Addr, _: std::time::Duration) { let my_unsafe_fn = 1; }";
    assert_eq!(scan_source(ok), vec![], "false positive");
}

#[test]
fn comments_and_literals_hide_nothing_and_flag_nothing() {
    // Nothing here is code that touches I/O.
    let quiet = r###"
        // std::fs::read and unsafe in a line comment
        /* std::net::UdpSocket /* nested unsafe */ still comment std::thread */
        /// doc: std::process::exit
        const A: &str = "std::fs::read(\"x\") unsafe";
        const B: &str = r#"std::time::Instant::now() "quoted" unsafe"#;
        const C: &[u8] = br##"std::env::var "# still inside"##;
        const D: char = '"';
        #[doc = "std::net::TcpStream"]
        fn f<'a>(x: &'a str) -> &'a str { println!("{}", "tokio::spawn"); x }
    "###;
    assert_eq!(
        scan_source(quiet),
        vec![],
        "text in comments or literals flagged"
    );
}

#[test]
fn a_literal_or_comment_does_not_swallow_the_code_after_it() {
    // Each line ends in a real violation that must still be seen.
    let cases = [
        "let s = \"/*\"; std::fs::read(p);",
        "let s = \"//\"; std::fs::read(p);",
        "// \" an unmatched quote in a comment\nstd::fs::read(p);",
        "let c = '\"'; std::fs::read(p);",
        "let c = '\\''; std::fs::read(p);",
        "let r = r#\"a \" b\"#; std::fs::read(p);",
        "let r = r\"a\\\"; std::fs::read(p);",
        "/* a */ std::fs::read(p); /* b */",
        "fn f<'a>(x: &'a str) { std::fs::read(x); }",
    ];
    for src in cases {
        assert_eq!(rules(src), vec!["fs"], "lost the violation in {src:?}");
    }
}

#[test]
fn a_violation_inside_a_macro_body_is_found() {
    let src = "macro_rules! now {\n    () => {\n        std::time::Instant::now()\n    };\n}\n\
               macro_rules! u { ($e:expr) => { unsafe { $e } }; }";
    let f = scan_source(src);
    assert_eq!(
        f.iter().map(|f| (f.line, f.rule)).collect::<Vec<_>>(),
        vec![(3, "time"), (6, "unsafe")]
    );
}

#[test]
fn findings_carry_line_numbers() {
    let f = scan_source("\n\n// c\nuse std::fs::File;\n");
    assert_eq!(f.len(), 1);
    assert_eq!((f[0].line, f[0].rule), (4, "fs"));
}
