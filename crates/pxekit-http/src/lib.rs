//! The UEFI HTTP Boot layer over [`httpkit`], the sibling crate that holds the generic HTTP/1.1 core.
//!
//! What stays here is what is about booting: the boot-URL composer ([`bootfile`], the `DHCPv4` option 67 and
//! `DHCPv6` option 59 length rules) and the opt-in UEFI [`content_type`] labels. Everything else, the request
//! head parser, responses, `Range`, the path sandbox and the [`Session`] state machine, is `httpkit`; the names
//! are re-exported here so a caller that wrote `pxekit_http::Session` keeps compiling. Nothing here touches a
//! socket, a clock or a file system. See the crate `README.md` for the UEFI notes and what is unverified.

pub mod bootfile;
pub mod content_type;

pub use bootfile::{BootHost, BootUrlError, boot_url, dhcpv4_option67, dhcpv6_option59};
pub use content_type::{ContentTypePolicy, content_type_for, uefi_content_type};
pub use httpkit::{
    Authority, CloseReason, CloseStage, Config, ContentTypeFn, Deadline, DeadlineKind,
    FileProvider, Host, Limits, MemoryFiles, Method, ParseError, PathError, RangeOutcome, Request,
    ResponseError, SafePath, Session, Status, Timeouts, Version, encode_head, evaluate_range,
    format_http_date, octet_stream, parse_head, sanitize_path,
};
