//! Hostile-input tests for the path sandbox: lexical vectors, seeded corruption of good names,
//! file-system escapes through links and junctions, and very long names.
#![allow(clippy::cast_possible_truncation)]
#![allow(
    clippy::assert_is_empty,
    clippy::similar_names,
    clippy::semicolon_if_nothing_returned,
    clippy::wrong_self_convention,
    clippy::items_after_statements,
    clippy::needless_pass_by_value,
    clippy::manual_assert,
    clippy::unreadable_literal
)] // test code

#[path = "common/hostile_rig.rs"]
mod rig;

use std::fs;
use std::path::{Path, PathBuf};

use pxekit_tftp::FileError;
use pxekit_tftp::FileProvider;
use pxekit_tftp::fs::DirFiles;
use pxekit_tftp::sandbox::{LinkPolicy, SandboxError, resolve_under, validate_name};
use rig::{Xorshift, iterations};

const MAX: usize = 255;

struct Tmp(PathBuf);

impl Tmp {
    fn new(tag: &str) -> Self {
        let p =
            std::env::temp_dir().join(format!("pxekit-tftp-hostile-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).unwrap();
        Self(p)
    }
}

impl Drop for Tmp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn read_all(p: &DirFiles, name: &str) -> Result<Vec<u8>, FileError> {
    let mut r = p.open(name)?;
    r.read_at(0, usize::try_from(r.size()).unwrap())
}

/// Every reserved device name, in every spelling Windows folds onto the device.
#[test]
fn every_reserved_device_name_in_every_spelling_is_refused() {
    let base = [
        "CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$", "CLOCK$", "COM1", "COM2", "COM3", "COM4",
        "COM5", "COM6", "COM7", "COM8", "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6",
        "LPT7", "LPT8", "LPT9",
    ];
    for b in base {
        let lower = b.to_ascii_lowercase();
        let mixed: String = b
            .chars()
            .enumerate()
            .map(|(i, c)| {
                if i % 2 == 0 {
                    c
                } else {
                    c.to_ascii_lowercase()
                }
            })
            .collect();
        for name in [b.to_string(), lower, mixed] {
            for form in [
                name.clone(),
                format!("{name}.txt"),
                format!("{name}.tar.gz"),
                format!("{name}  .txt"),
                format!("dir/{name}"),
                format!("dir/{name}.bin"),
                format!("{name}/inner"),
                format!("a/{name}/b"),
            ] {
                assert_eq!(
                    validate_name(&form, MAX),
                    Err(SandboxError::ReservedDeviceName),
                    "{form:?}"
                );
            }
        }
    }
}

#[test]
fn drive_unc_stream_and_prefix_vectors() {
    use SandboxError as E;
    // the first offending character decides which error is reported
    for (name, want) in [
        ("C:\\Windows\\win.ini", E::Colon),
        ("C:/Windows/win.ini", E::Colon),
        ("c:win.ini", E::Colon),
        ("\\\\?\\C:\\x", E::Backslash),
        ("\\\\.\\pipe\\x", E::Backslash),
        ("//?/C:/x", E::InvalidChar),
        ("//./pipe/x", E::Absolute),
        ("//server/share/f", E::Absolute),
        ("\\\\server\\share\\f", E::Backslash),
        ("a.txt:Zone.Identifier", E::Colon),
        ("a.txt::$DATA", E::Colon),
        ("a.txt:x:$DATA", E::Colon),
        ("dir::$INDEX_ALLOCATION", E::Colon),
        ("dir:$I30:$INDEX_ALLOCATION", E::Colon),
    ] {
        assert_eq!(validate_name(name, MAX), Err(want), "{name:?}");
    }
    // percent escapes are never decoded: they are literal characters of a plain name
    for lit in [
        "%2e%2e/x",
        "%2e%2e%2fx",
        "..%2f..%2fx",
        "%252e%252e/x",
        "..%5c..%5cx",
        "..;/x",
        "....//x",
    ] {
        if let Ok(parts) = validate_name(lit, MAX) {
            assert!(parts.iter().all(|p| *p != ".." && *p != "."), "{lit}");
            assert_eq!(parts.join("/"), lit);
        }
    }
    assert!(validate_name("%2e%2e/x", MAX).is_ok());
    assert!(validate_name("..%5c..%5cx", MAX).is_ok());
    assert!(validate_name("....//x", MAX).is_err());
}

#[test]
fn name_length_boundary_and_very_long_names() {
    assert!(validate_name(&"a".repeat(255), 255).is_ok());
    assert_eq!(
        validate_name(&"a".repeat(256), 255),
        Err(SandboxError::TooLong)
    );
    assert_eq!(
        validate_name(&"a".repeat(100_000), 255),
        Err(SandboxError::TooLong)
    );
    assert_eq!(validate_name("a", 0), Err(SandboxError::TooLong));
    assert_eq!(validate_name("", 0), Err(SandboxError::Empty));
    // The limit counts bytes; a multi-byte character that fits in chars still counts its bytes
    // (and is refused anyway as non-ASCII).
    assert!(validate_name("\u{e9}", 255).is_err());
    // many components within the limit: 127 single-letter directories plus a file name
    let deep = ["a"; 128].join("/");
    assert_eq!(deep.len(), 255);
    assert_eq!(validate_name(&deep, 255).unwrap().len(), 128);
    // opened against a real root, a path this deep that does not exist is NotFound, never a panic
    let t = Tmp::new("long");
    fs::write(t.0.join("f"), b"x").unwrap();
    let p = DirFiles::new(&t.0, LinkPolicy::Refuse).unwrap();
    assert!(matches!(p.open(&deep), Err(FileError::NotFound)));
    assert!(matches!(
        p.open(&"a".repeat(255)),
        Err(FileError::NotFound | FileError::Other(_))
    ));
    assert!(matches!(
        p.open(&"a".repeat(256)),
        Err(FileError::AccessDenied)
    ));
    // a directory chain actually created, as deep as the platform allows, is served at the
    // depth that works and refused (not panicked on) beyond it
    let mut dir = t.0.clone();
    let mut name = String::new();
    for i in 0..60 {
        dir.push("d");
        name.push_str("d/");
        if fs::create_dir(&dir).is_err() {
            break;
        }
        let file = format!("{name}f{i}");
        if fs::write(dir.join(format!("f{i}")), b"deep").is_err() {
            break;
        }
        match p.open(&file) {
            Ok(_) => {
                assert_eq!(read_all(&p, &file).unwrap(), b"deep");
            }
            Err(FileError::Other(_) | FileError::NotFound) => break,
            Err(e) => panic!("{file}: {e:?}"),
        }
    }
}

/// Seeded corruption of good names: whatever `validate_name` accepts has no dangerous component,
/// whichever bytes were injected.
#[test]
fn corrupted_good_names_never_validate_into_something_dangerous() {
    let good = [
        "boot/grub/x64.efi",
        "pxelinux.0",
        "a/b/c/d.bin",
        "images/win11/boot.wim",
        "x",
    ];
    let injected: &[&[u8]] = &[
        b"..",
        b"/",
        b"\\",
        b":",
        b"\0",
        b"\r",
        b"\n",
        b" ",
        b".",
        b"CON",
        b"nul",
        b"*",
        b"?",
        b"<",
        b"|",
        b"\xff",
        b"\xc0\xaf",
        b"\xef\xbc\x8e",
        b"%2e",
        b"~1",
        b"$",
    ];
    let mut rng = Xorshift(0x5A4D_C0DE);
    let mut accepted = 0u32;
    for _ in 0..iterations(200_000) {
        let mut b = good[rng.below(good.len() as u64) as usize]
            .as_bytes()
            .to_vec();
        for _ in 0..=rng.below(3) {
            let pos = rng.below(b.len() as u64 + 1) as usize;
            match rng.below(3) {
                0 => {
                    let ins = injected[rng.below(injected.len() as u64) as usize];
                    for (k, x) in ins.iter().enumerate() {
                        b.insert((pos + k).min(b.len()), *x);
                    }
                }
                1 if pos < b.len() => b[pos] = rng.byte(),
                _ if pos < b.len() => {
                    b.remove(pos);
                }
                _ => {}
            }
        }
        let Ok(name) = String::from_utf8(b) else {
            continue;
        };
        let Ok(parts) = validate_name(&name, MAX) else {
            continue;
        };
        accepted += 1;
        for p in &parts {
            assert!(!p.is_empty() && *p != "." && *p != "..", "{name:?}");
            assert!(p.bytes().all(|c| (0x20..0x7f).contains(&c)), "{name:?}");
            assert!(
                !p.contains(['\\', ':', '<', '>', '"', '|', '?', '*']),
                "{name:?}"
            );
            assert!(!p.ends_with(['.', ' ']), "{name:?}");
            let stem = p
                .split('.')
                .next()
                .unwrap()
                .trim_end_matches(' ')
                .to_ascii_uppercase();
            assert!(
                ![
                    "CON", "PRN", "AUX", "NUL", "COM1", "COM9", "LPT1", "LPT9", "CONIN$",
                    "CONOUT$", "CLOCK$"
                ]
                .contains(&stem.as_str()),
                "{name:?}"
            );
        }
        assert!(!name.starts_with('/'));
        assert_eq!(parts.join("/"), name);
    }
    assert!(
        accepted > 1000,
        "corruption never left a valid name ({accepted})"
    );
}

#[test]
fn literal_percent_and_dollar_names_stay_inside_the_root() {
    let t = Tmp::new("literal");
    let root = t.0.join("root");
    fs::create_dir_all(&root).unwrap();
    fs::write(t.0.join("secret"), b"secret").unwrap();
    let p = DirFiles::new(&root, LinkPolicy::Refuse).unwrap();
    for n in [
        "%2e%2e/secret",
        "..%2fsecret",
        "%2e%2e%2fsecret",
        "~1/secret",
        "$MFT",
        "$Extend/x",
        "a~1",
    ] {
        assert!(
            matches!(
                p.open(n),
                Err(FileError::NotFound | FileError::AccessDenied)
            ),
            "{n}"
        );
    }
}

/// An 8.3 short name that aliases a file inside the root serves that file or is not found; it
/// never reaches outside.
#[test]
fn short_name_aliases_cannot_leave_the_root() {
    let t = Tmp::new("short");
    let root = t.0.join("root");
    fs::create_dir_all(root.join("a-rather-long-directory")).unwrap();
    fs::write(
        root.join("a-rather-long-directory/a-rather-long-file.bin"),
        b"inside",
    )
    .unwrap();
    fs::write(t.0.join("a-rather-long-outside.bin"), b"outside").unwrap();
    let p = DirFiles::new(&root, LinkPolicy::Refuse).unwrap();
    for n in [
        "A-RATH~1/A-RATH~1.BIN",
        "a-rath~1/a-rath~1.bin",
        "A-RATH~1.BIN",
        "../A-RATH~1.BIN",
    ] {
        match read_all(&p, n) {
            Ok(d) => assert_eq!(d, b"inside", "{n}"),
            Err(FileError::NotFound | FileError::AccessDenied) => {}
            Err(e) => panic!("{n}: {e:?}"),
        }
    }
    // case-insensitive file systems serve the same file under another case; it is still inside
    if let Ok(d) = read_all(&p, "A-RATHER-LONG-DIRECTORY/A-RATHER-LONG-FILE.BIN") {
        assert_eq!(d, b"inside");
    }
}

#[test]
fn root_itself_and_dot_names_are_never_files() {
    let t = Tmp::new("rootself");
    fs::write(t.0.join("f"), b"x").unwrap();
    fs::create_dir_all(t.0.join("sub")).unwrap();
    let p = DirFiles::new(&t.0, LinkPolicy::Refuse).unwrap();
    for n in ["", ".", "..", "/", "sub", "sub/", "sub/.", "sub/.."] {
        assert!(matches!(p.open(n), Err(FileError::AccessDenied)), "{n:?}");
    }
    // resolve_under directly: no components means the root itself, which is refused
    let root = fs::canonicalize(&t.0).unwrap();
    assert_eq!(
        resolve_under(&root, &[], LinkPolicy::Refuse),
        Err(SandboxError::Escape)
    );
    assert_eq!(
        resolve_under(&root, &["sub"], LinkPolicy::Refuse).map(|p| p.ends_with("sub")),
        Ok(true)
    );
}

#[cfg(windows)]
fn junction(target: &Path, link: &Path) -> bool {
    std::process::Command::new("cmd")
        .args(["/C", "mklink", "/J"])
        .arg(link)
        .arg(target)
        .output()
        .is_ok_and(|o| o.status.success())
}

#[cfg(not(windows))]
fn junction(_: &Path, _: &Path) -> bool {
    false
}

fn symlink_dir(target: &Path, link: &Path) -> bool {
    #[cfg(windows)]
    {
        std::os::windows::fs::symlink_dir(target, link).is_ok()
    }
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(target, link).is_ok()
    }
}

/// A link (junction, or symlink where permitted) in the middle of the path, at the last
/// component, to the root itself, and to a sibling whose name starts with the root's name.
#[test]
fn links_in_every_position_obey_the_policy() {
    let t = Tmp::new("links");
    let root = t.0.join("root");
    let outside = t.0.join("outside");
    let sibling = t.0.join("root-evil");
    for d in [&root, &outside, &sibling] {
        fs::create_dir_all(d).unwrap();
    }
    fs::create_dir_all(root.join("real/deeper")).unwrap();
    fs::write(root.join("real/deeper/f"), b"inside").unwrap();
    fs::write(outside.join("secret"), b"secret").unwrap();
    fs::write(sibling.join("secret"), b"evil").unwrap();

    let make = |target: &Path, link: &Path| junction(target, link) || symlink_dir(target, link);
    let mut made = 0;
    let mut try_make = |target: &Path, name: &str| {
        let ok = make(target, &root.join(name));
        if ok {
            made += 1;
        }
        ok
    };
    let to_outside = try_make(&outside, "to-outside");
    let to_sibling = try_make(&sibling, "to-sibling");
    let to_root = try_make(&root, "to-root");
    let to_inner = try_make(&root.join("real"), "alias");
    if made == 0 {
        eprintln!("SKIPPED: cannot create junctions or symlinks here");
        return;
    }
    for policy in [LinkPolicy::Refuse, LinkPolicy::WithinRoot] {
        let p = DirFiles::new(&root, policy).unwrap();
        if to_outside {
            for n in ["to-outside/secret", "to-outside"] {
                assert!(
                    matches!(p.open(n), Err(FileError::AccessDenied)),
                    "{policy:?} {n}"
                );
            }
        }
        if to_sibling {
            assert!(
                matches!(p.open("to-sibling/secret"), Err(FileError::AccessDenied)),
                "{policy:?}"
            );
        }
        if to_root {
            // loops back into the root: it is inside, so WithinRoot may serve it, Refuse may not
            let r = p.open("to-root/real/deeper/f");
            match policy {
                LinkPolicy::Refuse => assert!(matches!(r, Err(FileError::AccessDenied))),
                LinkPolicy::WithinRoot => {
                    assert_eq!(read_all(&p, "to-root/real/deeper/f").unwrap(), b"inside")
                }
            }
            assert!(
                matches!(p.open("to-root"), Err(FileError::AccessDenied)),
                "{policy:?}: link to the root itself"
            );
        }
        if to_inner {
            let r = p.open("alias/deeper/f");
            match policy {
                LinkPolicy::Refuse => assert!(matches!(r, Err(FileError::AccessDenied))),
                LinkPolicy::WithinRoot => {
                    assert_eq!(read_all(&p, "alias/deeper/f").unwrap(), b"inside")
                }
            }
        }
        // the real path is always fine
        assert_eq!(read_all(&p, "real/deeper/f").unwrap(), b"inside");
    }
}

/// A link cycle must end in an error, not a hang.
#[test]
fn link_cycles_terminate() {
    let t = Tmp::new("cycle");
    let root = t.0.join("root");
    fs::create_dir_all(root.join("a")).unwrap();
    if !(junction(&root, &root.join("a").join("loop"))
        || symlink_dir(&root, &root.join("a").join("loop")))
    {
        eprintln!("SKIPPED: cannot create links here");
        return;
    }
    for policy in [LinkPolicy::Refuse, LinkPolicy::WithinRoot] {
        let p = DirFiles::new(&root, policy).unwrap();
        let name = "a/loop/".repeat(30) + "a";
        assert!(p.open(&name[..name.len().min(255)]).is_err(), "{policy:?}");
    }
}

#[test]
fn a_prefix_sibling_is_not_inside_the_root() {
    let t = Tmp::new("prefix");
    let root = t.0.join("r");
    fs::create_dir_all(&root).unwrap();
    fs::create_dir_all(t.0.join("r2")).unwrap();
    fs::write(t.0.join("r2/x"), b"x").unwrap();
    let canon = fs::canonicalize(&root).unwrap();
    // components "..": validate refuses; call resolve_under with a hand-built escape
    let esc = resolve_under(&canon, &["..", "r2", "x"], LinkPolicy::Refuse);
    assert!(esc.is_err(), "{esc:?}");
}
