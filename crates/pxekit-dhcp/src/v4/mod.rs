//! `DHCPv4`: message codec, options and the boot-info server state machine.

mod lease;
mod message;
pub(crate) mod options;
mod server;

pub use message::{FIXED_LEN, HEADER_LEN, MAGIC_COOKIE, MIN_PACKET, Message, MessageType, Op};
pub use options::{Options, code};
pub use server::{
    ArchRule, BootTable, Datagram, IpxeScript, MAX_CLIENT_ID, MenuConfig, Mode, PROXY_PORT,
    PoolConfig, ProxyConfig, Received, Server, ServerConfig,
};
