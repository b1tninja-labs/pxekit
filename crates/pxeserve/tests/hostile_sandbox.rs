//! Hostile-input tests for the file-system half of the path sandbox: escapes through links and
//! junctions, link cycles, prefix siblings, short-name aliases and deep directory chains.
//! Moved from `pxekit-tftp`, which is sans-I/O and keeps only the lexical tests.
#![allow(
    clippy::assert_is_empty,
    clippy::similar_names,
    clippy::semicolon_if_nothing_returned,
    clippy::items_after_statements,
    clippy::manual_assert
)] // test code

use std::fs;
use std::path::{Path, PathBuf};

use pxekit_tftp::sandbox::SandboxError;
use pxekit_tftp::{FileError, FileProvider};
use pxeserve::files::{DirFiles, LinkPolicy, resolve_under};

struct Tmp(PathBuf);

impl Tmp {
    fn new(tag: &str) -> Self {
        let p = std::env::temp_dir().join(format!("pxeserve-hostile-{tag}-{}", std::process::id()));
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

/// Very long and very deep names, opened against a real root: never a panic.
#[test]
fn very_long_and_deep_names_against_a_real_root() {
    let deep = ["a"; 128].join("/");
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
