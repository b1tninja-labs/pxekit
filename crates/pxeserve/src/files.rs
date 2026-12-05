//! The file system behind the file protocols: a directory-backed [`FileProvider`] and the link-aware
//! resolver that keeps every name under the root (`srv.sandbox`).
//!
//! `pxekit-tftp` stays sans-I/O: it owns the lexical name policy ([`validate_name`]) and the
//! [`FileProvider`] trait. Everything that touches the disk is here, because PLAN.md says only
//! `pxeserve` does.
//!
//! Residual risk: between the check and `open` another process can swap a directory for a link
//! (time-of-check/time-of-use). The root must not be writable by untrusted users.

use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

use pxekit_tftp::sandbox::{SandboxError, validate_name};
use pxekit_tftp::{FileError, FileProvider, FileReader};

/// Serves regular files from beneath a root directory.
#[derive(Debug, Clone)]
pub struct DirFiles {
    root: PathBuf,
    policy: LinkPolicy,
    max_name_len: usize,
}

impl DirFiles {
    /// Serve from `root` (canonicalized now; it must exist).
    ///
    /// # Errors
    /// If `root` cannot be canonicalized.
    pub fn new(root: &Path, policy: LinkPolicy) -> std::io::Result<Self> {
        Ok(Self {
            root: std::fs::canonicalize(root)?,
            policy,
            max_name_len: 255,
        })
    }
}

struct DirReader {
    file: File,
    size: u64,
}

impl FileReader for DirReader {
    fn size(&self) -> u64 {
        self.size
    }

    fn read_at(&mut self, offset: u64, len: usize) -> Result<Vec<u8>, FileError> {
        let io = |_| FileError::Other("read failed".into());
        self.file.seek(SeekFrom::Start(offset)).map_err(io)?;
        let mut buf = vec![0u8; len];
        let mut got = 0;
        while got < len {
            let n = self.file.read(&mut buf[got..]).map_err(io)?;
            if n == 0 {
                break;
            }
            got += n;
        }
        buf.truncate(got);
        Ok(buf)
    }
}

impl FileProvider for DirFiles {
    fn open(&self, name: &str) -> Result<Box<dyn FileReader>, FileError> {
        let comps = validate_name(name, self.max_name_len).map_err(|_| FileError::AccessDenied)?;
        let path = resolve_under(&self.root, &comps, self.policy).map_err(|e| match e {
            SandboxError::NotFound => FileError::NotFound,
            SandboxError::Io => FileError::Other("i/o error".into()),
            _ => FileError::AccessDenied,
        })?;
        let file = File::open(&path).map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                FileError::NotFound
            } else {
                FileError::AccessDenied
            }
        })?;
        let md = file.metadata().map_err(|_| FileError::AccessDenied)?;
        if !md.is_file() {
            return Err(FileError::AccessDenied);
        }
        Ok(Box::new(DirReader {
            file,
            size: md.len(),
        }))
    }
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
