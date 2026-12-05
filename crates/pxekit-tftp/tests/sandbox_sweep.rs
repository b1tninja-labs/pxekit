//! Hostile-input sweep for the lexical path policy. The file-system escape checks live in
//! `pxeserve/tests/sandbox_fs.rs`.
#![allow(
    clippy::cast_possible_truncation,
    clippy::assert_is_empty,
    clippy::field_reassign_with_default,
    clippy::too_many_lines,
    clippy::unnecessary_wraps
)] // test code: seeded generators and fixtures cast and assign freely

mod common;

use std::path::{Path, PathBuf};

use common::{SplitMix64, fuzz_iterations};
use pxekit_tftp::sandbox::{SandboxError, validate_name};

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
