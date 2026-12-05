//! Path sandbox: turn an untrusted TFTP file name into a path under a root, or refuse.
//!
//! This server hands files to the network, so the name is hostile input. The check has two
//! layers: [`validate_name`] is a pure lexical check (no I/O, used by the session before any
//! file is touched) and [`resolve_under`] walks the real file system, refusing symbolic links
//! and Windows reparse points (junctions, mount points) and confirming the canonical result
//! is still under the canonical root.
//!
//! Residual risk: between the check and `open` another process can swap a directory for a
//! link (time-of-check/time-of-use). The root must not be writable by untrusted users.

use std::fmt;
use std::path::{Path, PathBuf};

/// Why a name or path was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SandboxError {
    /// Empty name.
    Empty,
    /// Longer than the limit.
    TooLong,
    /// Starts with `/`.
    Absolute,
    /// Contains `\`.
    Backslash,
    /// Contains `:` (drive letter, alternate data stream).
    Colon,
    /// Contains NUL.
    Nul,
    /// Contains a control character.
    ControlChar,
    /// Contains a `..` component.
    ParentDir,
    /// Contains a `.` component.
    CurrentDir,
    /// Empty component (`a//b`, trailing `/`).
    EmptyComponent,
    /// Windows reserved device name (CON, NUL, COM1, ...).
    ReservedDeviceName,
    /// A character Windows does not allow in names, or non-ASCII.
    InvalidChar,
    /// Component ends in `.` or space (Windows strips these, aliasing other names).
    TrailingDotOrSpace,
    /// A path element is a symbolic link or reparse point, or resolves outside the root.
    Escape,
    /// Does not exist.
    NotFound,
    /// Other I/O failure.
    Io,
}

impl fmt::Display for SandboxError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Empty => "empty name",
            Self::TooLong => "name too long",
            Self::Absolute => "absolute path",
            Self::Backslash => "backslash in name",
            Self::Colon => "colon in name",
            Self::Nul => "NUL in name",
            Self::ControlChar => "control character in name",
            Self::ParentDir => "parent directory component",
            Self::CurrentDir => "current directory component",
            Self::EmptyComponent => "empty path component",
            Self::ReservedDeviceName => "reserved device name",
            Self::InvalidChar => "invalid character in name",
            Self::TrailingDotOrSpace => "component ends in dot or space",
            Self::Escape => "path escapes the root",
            Self::NotFound => "not found",
            Self::Io => "i/o error",
        })
    }
}

impl std::error::Error for SandboxError {}

const RESERVED: &[&str] = &[
    "CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$", "CLOCK$", "COM1", "COM2", "COM3", "COM4",
    "COM5", "COM6", "COM7", "COM8", "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7",
    "LPT8", "LPT9",
];

fn is_reserved(component: &str) -> bool {
    // Windows treats "CON.txt" and "con . txt"-style stems as the device too.
    let stem = component
        .split('.')
        .next()
        .unwrap_or("")
        .trim_end_matches(' ');
    RESERVED.iter().any(|r| stem.eq_ignore_ascii_case(r))
}

/// Lexically validate a requested name and split it into components.
///
/// Accepted: printable ASCII, `/`-separated relative names whose components are not `.`, `..`,
/// empty, Windows device names, or ending in dot/space, and which avoid `\ : < > " | ? *`.
///
/// # Errors
/// The first problem found, as a [`SandboxError`].
pub fn validate_name(name: &str, max_len: usize) -> Result<Vec<&str>, SandboxError> {
    if name.is_empty() {
        return Err(SandboxError::Empty);
    }
    if name.len() > max_len {
        return Err(SandboxError::TooLong);
    }
    for c in name.chars() {
        match c {
            '\0' => return Err(SandboxError::Nul),
            '\\' => return Err(SandboxError::Backslash),
            ':' => return Err(SandboxError::Colon),
            c if c.is_control() => return Err(SandboxError::ControlChar),
            '<' | '>' | '"' | '|' | '?' | '*' => return Err(SandboxError::InvalidChar),
            c if !c.is_ascii() => return Err(SandboxError::InvalidChar),
            _ => {}
        }
    }
    if name.starts_with('/') {
        return Err(SandboxError::Absolute);
    }
    let parts: Vec<&str> = name.split('/').collect();
    for p in &parts {
        match *p {
            "" => return Err(SandboxError::EmptyComponent),
            "." => return Err(SandboxError::CurrentDir),
            ".." => return Err(SandboxError::ParentDir),
            _ => {}
        }
        if p.ends_with('.') || p.ends_with(' ') {
            return Err(SandboxError::TrailingDotOrSpace);
        }
        if is_reserved(p) {
            return Err(SandboxError::ReservedDeviceName);
        }
    }
    Ok(parts)
}

/// How to treat links found while resolving.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum LinkPolicy {
    /// Refuse any symlink or reparse point on the path.
    #[default]
    Refuse,
    /// Follow links, but only if the canonical target is still under the root.
    WithinRoot,
}

#[cfg(windows)]
fn is_reparse(md: &std::fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
    md.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
}

#[cfg(not(windows))]
fn is_reparse(_md: &std::fs::Metadata) -> bool {
    false
}

/// Resolve validated `components` under the already canonical `root`.
///
/// # Errors
/// [`SandboxError::Escape`] for links (per `policy`) or a canonical result outside `root`,
/// [`SandboxError::NotFound`] if a component is missing, [`SandboxError::Io`] otherwise.
pub fn resolve_under(
    root: &Path,
    components: &[&str],
    policy: LinkPolicy,
) -> Result<PathBuf, SandboxError> {
    let mut cur = root.to_path_buf();
    for c in components {
        cur.push(c);
        match std::fs::symlink_metadata(&cur) {
            Ok(md) => {
                if policy == LinkPolicy::Refuse && (md.file_type().is_symlink() || is_reparse(&md))
                {
                    return Err(SandboxError::Escape);
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Err(SandboxError::NotFound);
            }
            Err(_) => return Err(SandboxError::Io),
        }
    }
    let canon = std::fs::canonicalize(&cur).map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            SandboxError::NotFound
        } else {
            SandboxError::Io
        }
    })?;
    if canon.starts_with(root) && canon != root {
        Ok(canon)
    } else {
        Err(SandboxError::Escape)
    }
}
