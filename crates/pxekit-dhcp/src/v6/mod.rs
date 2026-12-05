//! `DHCPv6` (RFC 9915, which obsoletes RFC 8415) codec subset and a stateless
//! network-boot server (RFC 5970).

mod message;
mod server;

pub use message::{
    IaAddr, IaNa, Message, MessageType, Opt, StatusCode, code, parse_bootfile_params,
};
pub use server::{Datagram, Server, ServerConfig, V6BootTable};
