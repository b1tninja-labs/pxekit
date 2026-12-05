//! The file system behind the file protocols, from `tftpkit` (feature `dirfs`): the directory-backed
//! [`DirFiles`] provider and the link-aware resolver that keeps every name under the root (`srv.sandbox`).
//!
//! The code lives in one place, `tftpkit::fs` and `tftpkit::sandbox`, with its disk tests
//! (`tftpkit/crates/tftpkit/tests/sandbox_fs.rs` and `hostile_sandbox_fs.rs`). `pxeserve` is the only crate here
//! that enables the feature, so it remains the only crate that touches the disk.
//!
//! Residual risk: between the check and `open` another process can swap a directory for a link
//! (time-of-check/time-of-use). The root must not be writable by untrusted users.

pub use tftpkit::fs::DirFiles;
pub use tftpkit::sandbox::{LinkPolicy, resolve_under};
