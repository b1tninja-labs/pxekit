//! Minimal sans-I/O HTTP/1.1 server core for UEFI HTTP Boot.
//!
//! Nothing here touches a socket, a clock or a file system. A [`Session`] is fed the bytes a
//! connection received and yields the bytes to send; files come from a [`FileProvider`]. See the
//! crate `README.md` for the behaviours, limits and what is unverified.

pub mod bootfile;
pub mod content_type;
pub mod provider;
pub mod range;
pub mod request;
pub mod response;
pub mod sandbox;
pub mod session;

pub use bootfile::{BootHost, BootUrlError, boot_url, dhcpv4_option67, dhcpv6_option59};
pub use content_type::{ContentTypePolicy, content_type_for};
pub use provider::{FileProvider, MemoryFiles};
pub use range::{RangeOutcome, evaluate_range};
pub use request::{Authority, Host, Limits, Method, ParseError, Request, Version, parse_head};
pub use response::{ResponseError, Status, encode_head};
pub use sandbox::{PathError, SafePath, sanitize_path};
pub use session::{Config, Session};
