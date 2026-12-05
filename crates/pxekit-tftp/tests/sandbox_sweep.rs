//! Hostile-input sweep for the path sandbox, and file-system escape checks.
#![allow(
    clippy::cast_possible_truncation,
    clippy::assert_is_empty,
    clippy::field_reassign_with_default,
    clippy::too_many_lines,
    clippy::unnecessary_wraps
)] // test code: seeded generators and fixtures cast and assign freely

mod common;

use std::fs;
use std::path::{Path, PathBuf};

use common::{SplitMix64, fuzz_iterations};
use pxekit_tftp::FileError;
use pxekit_tftp::FileProvider;
use pxekit_tftp::fs::DirFiles;
use pxekit_tftp::sandbox::{LinkPolicy, SandboxError, validate_name};

const MAX: usize = 255;

#[test]
fn accepted_names() {
    for ok in [
        "pxelinux.0",
        "boot/grub/x64.efi",
        "a",
        "A-b_c.d/e+f,g=h@i",
        "bootx64.efi",
        "con-sole", // not a device name
        "console.txt",
        "COM10",
        "COM0",
        "lpt",
        "x.y.z",
        ".hidden",
        "dir/.hidden",
        "a b/c d",
        "$boot",
        "~tmp",
    ] {
        assert!(validate_name(ok, MAX).is_ok(), "{ok:?} should be accepted");
    }
}

#[test]
fn hostile_names_are_refused() {
    use SandboxError as E;
    let long = "a".repeat(256);
    let long_path = "a/".repeat(200);
    let table: Vec<(&str, E)> = vec![
        ("", E::Empty),
        ("..", E::ParentDir),
        ("../x", E::ParentDir),
        ("x/..", E::ParentDir),
        ("x/../y", E::ParentDir),
        ("a/b/../../../etc/passwd", E::ParentDir),
        ("./x", E::CurrentDir),
        ("x/./y", E::CurrentDir),
        (".", E::CurrentDir),
        ("/etc/passwd", E::Absolute),
        ("/", E::Absolute),
        ("//server/share", E::Absolute),
        ("\\x", E::Backslash),
        ("a\\b", E::Backslash),
        ("..\\x", E::Backslash),
        ("\\\\server\\share", E::Backslash),
        ("C:", E::Colon),
        ("C:/x", E::Colon),
        ("c:x", E::Colon),
        ("x:y", E::Colon),
        ("file.txt:stream", E::Colon),
        ("file::$DATA", E::Colon),
        ("a\0b", E::Nul),
        ("\0", E::Nul),
        ("a\nb", E::ControlChar),
        ("a\tb", E::ControlChar),
        ("a\x7fb", E::ControlChar),
        ("a\x1bb", E::ControlChar),
        ("a//b", E::EmptyComponent),
        ("a/", E::EmptyComponent),
        ("CON", E::ReservedDeviceName),
        ("con", E::ReservedDeviceName),
        ("Nul", E::ReservedDeviceName),
        ("aux.txt", E::ReservedDeviceName),
        ("dir/PRN", E::ReservedDeviceName),
        ("dir/prn.tar.gz", E::ReservedDeviceName),
        ("COM1", E::ReservedDeviceName),
        ("com9.bin", E::ReservedDeviceName),
        ("LPT1", E::ReservedDeviceName),
        ("lpt9", E::ReservedDeviceName),
        ("CONIN$", E::ReservedDeviceName),
        ("CONOUT$", E::ReservedDeviceName),
        ("CON .txt", E::ReservedDeviceName),
        ("a<b", E::InvalidChar),
        ("a>b", E::InvalidChar),
        ("a|b", E::InvalidChar),
        ("a?b", E::InvalidChar),
        ("a*b", E::InvalidChar),
        ("a\"b", E::InvalidChar),
        ("caf\u{e9}", E::InvalidChar),
        ("\u{ff0e}\u{ff0e}/x", E::InvalidChar), // fullwidth dots
        ("\u{202e}gpj.exe", E::InvalidChar),
        ("x\u{200b}", E::InvalidChar),
        ("a.", E::TrailingDotOrSpace),
        ("a ", E::TrailingDotOrSpace),
        ("dir./x", E::TrailingDotOrSpace),
        ("dir /x", E::TrailingDotOrSpace),
        ("...", E::TrailingDotOrSpace),
        ("..../x", E::TrailingDotOrSpace),
        (long.as_str(), E::TooLong),
        (long_path.as_str(), E::TooLong),
    ];
    for (name, want) in table {
        assert_eq!(validate_name(name, MAX), Err(want.clone()), "{name:?}");
    }
    // limit is on total bytes and is configurable
    assert!(validate_name(&"a".repeat(255), 255).is_ok());
    assert!(validate_name("abcd", 3).is_err());
}

/// Property: build names from dangerous fragments; whatever is accepted must, when joined
/// under a root and lexically normalised, stay strictly inside it and contain none of the
/// forbidden characters.
#[test]
fn random_fragment_names_never_escape_lexically() {
    const FRAGS: &[&str] = &[
        "..", ".", "/", "//", "\\", ":", "a", "b", "CON", "nul", "com1", ".txt", " ", "%2e%2e",
        "%2f", "\0", "\u{202e}", "~", "$", "..;", "...", "x.", "C:", "/..", "../", "\n", "é",
        "a.b", "-", "boot", "NUL.", "con.", "*", "?",
    ];
    let mut rng = SplitMix64(0x5A4D);
    let mut accepted = 0u64;
    for _ in 0..fuzz_iterations(100_000) {
        let n = 1 + rng.below(6) as usize;
        let name: String = (0..n)
            .map(|_| FRAGS[rng.below(FRAGS.len() as u64) as usize])
            .collect();
        let Ok(parts) = validate_name(&name, MAX) else {
            continue;
        };
        accepted += 1;
        assert!(!parts.is_empty());
        let mut depth = 0i64;
        for p in &parts {
            assert!(!p.is_empty() && *p != "." && *p != "..", "{name:?}");
            assert!(!p.contains(['\\', ':', '\0', '\n']), "{name:?}");
            assert!(p.is_ascii(), "{name:?}");
            assert!(!p.ends_with('.') && !p.ends_with(' '), "{name:?}");
            depth += 1;
        }
        assert!(depth >= 1);
        let joined = Path::new("root").join(parts.iter().collect::<PathBuf>());
        assert!(joined.starts_with("root") && joined.components().count() == 1 + parts.len());
        assert!(!name.starts_with('/'));
    }
    assert!(accepted > 0, "sweep never produced an acceptable name");
}

struct Tmp(PathBuf);

impl Tmp {
    fn new(tag: &str) -> Self {
        let p = std::env::temp_dir().join(format!("pxekit-tftp-{tag}-{}", std::process::id()));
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
