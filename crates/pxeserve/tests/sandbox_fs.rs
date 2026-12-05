//! File-system escape checks for the path sandbox: `DirFiles` serves inside the root and refuses
//! the rest, symlinks and junctions, with both link policies. Moved from `pxekit-tftp`'s
//! `sandbox_sweep.rs`, which keeps the lexical sweep.
#![allow(clippy::assert_is_empty)] // test code

use std::fs;
use std::path::{Path, PathBuf};

use pxekit_tftp::{FileError, FileProvider};
use pxeserve::files::{DirFiles, LinkPolicy};

struct Tmp(PathBuf);

impl Tmp {
    fn new(tag: &str) -> Self {
        let p = std::env::temp_dir().join(format!("pxeserve-fs-{tag}-{}", std::process::id()));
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

#[test]
fn dir_files_serves_inside_root_and_refuses_the_rest() {
    let t = Tmp::new("serve");
    let root = t.0.join("root");
    fs::create_dir_all(root.join("boot")).unwrap();
    fs::write(root.join("boot/a.bin"), b"hello").unwrap();
    fs::write(t.0.join("secret.txt"), b"secret").unwrap();
    // a sibling whose name starts with the root's name: prefix confusion must not matter
    fs::create_dir_all(t.0.join("root2")).unwrap();
    fs::write(t.0.join("root2/x"), b"x").unwrap();
    let p = DirFiles::new(&root, LinkPolicy::Refuse).unwrap();

    assert_eq!(read_all(&p, "boot/a.bin").unwrap(), b"hello");
    assert!(matches!(p.open("boot/missing"), Err(FileError::NotFound)));
    assert!(matches!(p.open("nodir/x"), Err(FileError::NotFound)));
    assert!(
        matches!(p.open("boot"), Err(FileError::AccessDenied)),
        "directories are not files"
    );
    for bad in [
        "../secret.txt",
        "../root2/x",
        "boot/../../secret.txt",
        "/etc/passwd",
        "boot\\a.bin",
    ] {
        assert!(matches!(p.open(bad), Err(FileError::AccessDenied)), "{bad}");
    }
}

fn try_symlink_dir(target: &Path, link: &Path) -> bool {
    #[cfg(windows)]
    {
        std::os::windows::fs::symlink_dir(target, link).is_ok()
    }
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(target, link).is_ok()
    }
}

fn try_symlink_file(target: &Path, link: &Path) -> bool {
    #[cfg(windows)]
    {
        std::os::windows::fs::symlink_file(target, link).is_ok()
    }
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(target, link).is_ok()
    }
}

#[cfg(windows)]
fn try_junction(target: &Path, link: &Path) -> bool {
    std::process::Command::new("cmd")
        .args(["/C", "mklink", "/J"])
        .arg(link)
        .arg(target)
        .output()
        .is_ok_and(|o| o.status.success())
}

#[cfg(not(windows))]
fn try_junction(_: &Path, _: &Path) -> bool {
    false
}

#[test]
fn symlink_escape_is_refused() {
    let t = Tmp::new("symlink");
    let root = t.0.join("root");
    let outside = t.0.join("outside");
    fs::create_dir_all(&root).unwrap();
    fs::create_dir_all(&outside).unwrap();
    fs::write(outside.join("secret.txt"), b"secret").unwrap();
    fs::write(root.join("ok.txt"), b"ok").unwrap();

    let dir_ok = try_symlink_dir(&outside, &root.join("dirlink"));
    let file_ok = try_symlink_file(&outside.join("secret.txt"), &root.join("filelink"));
    let inner_ok = try_symlink_file(&root.join("ok.txt"), &root.join("inner"));
    if !(dir_ok || file_ok) {
        eprintln!("SKIPPED: cannot create symlinks here (privilege)");
        return;
    }
    for policy in [LinkPolicy::Refuse, LinkPolicy::WithinRoot] {
        let p = DirFiles::new(&root, policy).unwrap();
        if dir_ok {
            assert!(
                matches!(p.open("dirlink/secret.txt"), Err(FileError::AccessDenied)),
                "{policy:?}"
            );
        }
        if file_ok {
            assert!(
                matches!(p.open("filelink"), Err(FileError::AccessDenied)),
                "{policy:?}"
            );
        }
    }
    if inner_ok {
        let strict = DirFiles::new(&root, LinkPolicy::Refuse).unwrap();
        assert!(matches!(strict.open("inner"), Err(FileError::AccessDenied)));
        let lax = DirFiles::new(&root, LinkPolicy::WithinRoot).unwrap();
        assert_eq!(read_all(&lax, "inner").unwrap(), b"ok");
    }
}

#[test]
fn junction_escape_is_refused() {
    let t = Tmp::new("junction");
    let root = t.0.join("root");
    let outside = t.0.join("outside");
    fs::create_dir_all(&root).unwrap();
    fs::create_dir_all(&outside).unwrap();
    fs::write(outside.join("secret.txt"), b"secret").unwrap();
    if !try_junction(&outside, &root.join("junc")) {
        eprintln!("SKIPPED: junctions are Windows only");
        return;
    }
    for policy in [LinkPolicy::Refuse, LinkPolicy::WithinRoot] {
        let p = DirFiles::new(&root, policy).unwrap();
        assert!(
            matches!(p.open("junc/secret.txt"), Err(FileError::AccessDenied)),
            "{policy:?}"
        );
    }
}

#[test]
fn in_root_junction_follows_link_policy() {
    let t = Tmp::new("junction-in");
    let root = t.0.join("root");
    fs::create_dir_all(root.join("real")).unwrap();
    fs::write(root.join("real/f.bin"), b"data").unwrap();
    if !try_junction(&root.join("real"), &root.join("alias")) {
        eprintln!("SKIPPED: junctions are Windows only");
        return;
    }
    let strict = DirFiles::new(&root, LinkPolicy::Refuse).unwrap();
    assert!(matches!(
        strict.open("alias/f.bin"),
        Err(FileError::AccessDenied)
    ));
    let lax = DirFiles::new(&root, LinkPolicy::WithinRoot).unwrap();
    assert_eq!(read_all(&lax, "alias/f.bin").unwrap(), b"data");
}
