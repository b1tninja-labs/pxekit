//! `DHCPv6` (RFC 9915, which obsoletes RFC 8415) codec subset and a stateless
//! network-boot server (RFC 5970).

mod arch_ext;
mod server;
pub mod vendor_class;

pub use arch_ext::MessageArchExt;
pub use dhcpkit::v6::duid::{Duid, DuidView, MessageDuid};
pub use dhcpkit::v6::relay;
pub use dhcpkit::v6::{
    IaAddr, IaNa, Message, MessageType, Opt, StatusCode, code, parse_bootfile_params,
};
pub use server::{Datagram, Server, ServerConfig, V6BootTable};
