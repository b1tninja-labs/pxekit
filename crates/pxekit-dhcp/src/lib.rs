//! Sans-I/O `DHCPv4` and `DHCPv6` for network booting.
//!
//! Nothing in this crate touches a socket or a clock. Callers hand received
//! bytes (plus the peer address and a monotonic "now") to a server state
//! machine and send whatever datagrams come back. See the crate README for
//! the RFCs relied on and for the items that could not be verified against a
//! primary source.

pub mod error {
    //! Re-exported from `dhcpkit`.
    pub use dhcpkit::error::{ConfigError, DecodeError, EncodeError};
}
pub mod classify;
pub mod pxe;
pub mod uri;
pub mod user_class;
pub mod v4;
pub mod v6;

pub use dhcpkit::error::{ConfigError, DecodeError, EncodeError};
