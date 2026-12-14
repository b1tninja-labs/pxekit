//! `DHCPv4`: message codec, options and the boot-info server state machine.

mod boot_options;
mod server;

pub use boot_options::BootOptions;
pub use dhcpkit::v4::{
    FIXED_LEN, HEADER_LEN, MAGIC_COOKIE, MIN_PACKET, Message, MessageType, Op, Options, code,
};
pub use server::{
    ArchRule, BootTable, BootpConfig, Datagram, IpxeScript, MAX_CLIENT_ID, MenuConfig, Mode,
    NameInfo, PROXY_PORT, PoolConfig, ProxyConfig, Received, Server, ServerConfig,
};
