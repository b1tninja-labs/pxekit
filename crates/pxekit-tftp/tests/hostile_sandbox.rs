//! Hostile-input tests for the lexical path policy: reserved names, drive/UNC/stream vectors,
//! seeded corruption of good names, and very long names. The tests that need a real file system
//! (links, junctions, cycles, canonicalisation) live in `pxeserve/tests/hostile_sandbox.rs`.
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

use pxekit_tftp::sandbox::{SandboxError, validate_name};
use rig::{Xorshift, iterations};

const MAX: usize = 255;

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
