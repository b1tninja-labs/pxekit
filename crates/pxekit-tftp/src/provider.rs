//! File access behind a trait, so the state machines never touch the file system.

use std::collections::HashMap;

/// Why a file could not be opened or read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FileError {
    /// No such file (ERROR 1).
    NotFound,
    /// Refused by policy or permissions (ERROR 2).
    AccessDenied,
    /// Anything else (ERROR 0), with a message safe to show the peer.
    Other(String),
}

/// An open file.
pub trait FileReader {
    /// Size in bytes.
    fn size(&self) -> u64;
    /// Read up to `len` bytes at `offset`; fewer only at end of file.
    ///
    /// # Errors
    /// Any read failure.
    fn read_at(&mut self, offset: u64, len: usize) -> Result<Vec<u8>, FileError>;
}

/// Opens files by sandbox-validated, `/`-separated relative name.
pub trait FileProvider {
    /// Open `name`.
    ///
    /// # Errors
    /// [`FileError`].
    fn open(&self, name: &str) -> Result<Box<dyn FileReader>, FileError>;
}

/// In-memory provider, for tests and for serving small generated files.
#[derive(Debug, Clone, Default)]
pub struct MemoryFiles {
    files: HashMap<String, Vec<u8>>,
}

impl MemoryFiles {
    /// Empty set.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Add or replace a file.
    pub fn insert(&mut self, name: &str, data: Vec<u8>) {
        self.files.insert(name.to_owned(), data);
    }
}

struct MemoryReader(Vec<u8>);

impl FileReader for MemoryReader {
    fn size(&self) -> u64 {
        self.0.len() as u64
    }

    fn read_at(&mut self, offset: u64, len: usize) -> Result<Vec<u8>, FileError> {
        let start = usize::try_from(offset)
            .unwrap_or(usize::MAX)
            .min(self.0.len());
        let end = start.saturating_add(len).min(self.0.len());
        Ok(self.0[start..end].to_vec())
    }
}

impl FileProvider for MemoryFiles {
    fn open(&self, name: &str) -> Result<Box<dyn FileReader>, FileError> {
        self.files
            .get(name)
            .map(|d| Box::new(MemoryReader(d.clone())) as Box<dyn FileReader>)
            .ok_or(FileError::NotFound)
    }
}
