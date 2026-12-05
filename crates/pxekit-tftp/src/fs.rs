//! File provider backed by a directory, using the [`sandbox`](crate::sandbox).

use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

use crate::provider::{FileError, FileProvider, FileReader};
use crate::sandbox::{LinkPolicy, SandboxError, resolve_under, validate_name};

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
