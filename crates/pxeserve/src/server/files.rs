//! File access for the two file protocols: both go through the one sandboxed provider of
//! [`crate::files`] (`srv.sandbox`), so a name that escapes the root is refused the same way
//! whichever protocol carried it.

use std::cell::RefCell;
use std::io;

use pxekit_http::{FileProvider as HttpProvider, SafePath};

use crate::files::DirFiles;
use pxekit_tftp::{FileError, FileProvider, FileReader};

/// The HTTP view of the sandboxed directory: URL segments joined into a relative name and
/// opened by [`DirFiles`], which re-checks the name and refuses links that leave the root.
///
/// Each connection owns one, and keeps the last file open between the length query and the
/// body reads.
pub(super) struct HttpFiles {
    dir: DirFiles,
    open: RefCell<Option<(String, Box<dyn FileReader>)>>,
}

impl HttpFiles {
    pub(super) fn new(dir: DirFiles) -> Self {
        Self {
            dir,
            open: RefCell::new(None),
        }
    }

    fn open_cached(&self, name: &str) -> Result<u64, FileError> {
        let mut slot = self.open.borrow_mut();
        if let Some((cached, reader)) = slot.as_ref() {
            if cached == name {
                return Ok(reader.size());
            }
        }
        let reader = self.dir.open(name)?;
        let size = reader.size();
        *slot = Some((name.to_owned(), reader));
        Ok(size)
    }
}

fn name_of(path: &SafePath) -> String {
    path.segments().join("/")
}

fn io_error(e: &FileError) -> io::Error {
    match e {
        FileError::NotFound => io::Error::from(io::ErrorKind::NotFound),
        FileError::AccessDenied => io::Error::from(io::ErrorKind::PermissionDenied),
        FileError::Other(m) => io::Error::other(m.clone()),
    }
}

impl HttpProvider for HttpFiles {
    fn file_len(&self, path: &SafePath) -> io::Result<Option<u64>> {
        match self.open_cached(&name_of(path)) {
            Ok(size) => Ok(Some(size)),
            // A refusal by the sandbox looks like absence to the client: 404, not a hint.
            Err(FileError::NotFound | FileError::AccessDenied) => Ok(None),
            Err(e) => Err(io_error(&e)),
        }
    }

    fn read_at(&self, path: &SafePath, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        let name = name_of(path);
        self.open_cached(&name).map_err(|e| io_error(&e))?;
        let mut slot = self.open.borrow_mut();
        let Some((_, reader)) = slot.as_mut() else {
            return Err(io::Error::from(io::ErrorKind::NotFound));
        };
        let data = reader
            .read_at(offset, buf.len())
            .map_err(|e| io_error(&e))?;
        let n = data.len().min(buf.len());
        buf[..n].copy_from_slice(&data[..n]);
        Ok(n)
    }
}
