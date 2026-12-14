//! Typed readings of the options a boot exchange needs (RFC 2132).
//!
//! The codec (`dhcpkit`) keeps every option as raw bytes. [`BootOptions`] reads the ones a boot
//! server looks at, and each accessor applies the length RFC 2132 prints for its option. A value of
//! the wrong length reads as `None`, the same as an absent option; the raw bytes stay available
//! through [`Options::get`].
//!
//! Text options lose trailing NULs: "the receiver of such options MUST be prepared to delete
//! trailing nulls if they exist" (RFC 2132 section 2).

use std::net::Ipv4Addr;

use super::{Options, code};

/// The smallest maximum message size a client may state (RFC 2132 section 9.10).
const MIN_MESSAGE_SIZE: u16 = 576;

/// Typed accessors over [`Options`] for the options a boot exchange needs.
pub trait BootOptions {
    /// Subnet mask, option 1 (section 3.3): exactly 4 octets.
    fn subnet_mask(&self) -> Option<Ipv4Addr>;
    /// Routers, option 3 (section 3.5), most preferred first: a non-zero multiple of 4 octets.
    fn routers(&self) -> Option<Vec<Ipv4Addr>>;
    /// Domain name servers, option 6 (section 3.8), most preferred first: a non-zero multiple of
    /// 4 octets.
    fn dns_servers(&self) -> Option<Vec<Ipv4Addr>>;
    /// Requested IP address, option 50 (section 9.1): exactly 4 octets.
    fn requested_address(&self) -> Option<Ipv4Addr>;
    /// Address lease time in seconds, option 51 (section 9.2): exactly 4 octets.
    fn lease_time(&self) -> Option<u32>;
    /// Server identifier, option 54 (section 9.7): exactly 4 octets.
    fn server_identifier(&self) -> Option<Ipv4Addr>;
    /// The option codes of the parameter request list, option 55 (section 9.8): at least 1 octet.
    fn parameter_request_list(&self) -> Option<&[u8]>;
    /// Maximum DHCP message size, option 57 (section 9.10): exactly 2 octets and at least the
    /// minimum legal value, 576.
    fn maximum_message_size(&self) -> Option<u16>;
    /// Vendor class identifier, option 60 (section 9.13): at least 1 octet, uninterpreted.
    fn vendor_class_identifier(&self) -> Option<&[u8]>;
    /// Client identifier, option 61 (section 9.14): at least 2 octets, opaque.
    fn client_identifier(&self) -> Option<&[u8]>;
    /// TFTP server name, option 66 (section 9.4): at least 1 octet once trailing NULs are gone.
    fn tftp_server_name(&self) -> Option<&[u8]>;
    /// Bootfile name, option 67 (section 9.5): at least 1 octet once trailing NULs are gone.
    fn bootfile_name(&self) -> Option<&[u8]>;
}

fn addresses(v: Option<&[u8]>) -> Option<Vec<Ipv4Addr>> {
    let v = v?;
    if v.is_empty() || v.len() % 4 != 0 {
        return None;
    }
    Some(
        v.chunks_exact(4)
            .map(|c| Ipv4Addr::new(c[0], c[1], c[2], c[3]))
            .collect(),
    )
}

fn at_least(v: Option<&[u8]>, min: usize) -> Option<&[u8]> {
    v.filter(|v| v.len() >= min)
}

fn text(v: Option<&[u8]>) -> Option<&[u8]> {
    let mut v = v?;
    while let [head @ .., 0] = v {
        v = head;
    }
    (!v.is_empty()).then_some(v)
}

impl BootOptions for Options {
    fn subnet_mask(&self) -> Option<Ipv4Addr> {
        self.get_ipv4(code::SUBNET_MASK)
    }

    fn routers(&self) -> Option<Vec<Ipv4Addr>> {
        addresses(self.get(code::ROUTER))
    }

    fn dns_servers(&self) -> Option<Vec<Ipv4Addr>> {
        addresses(self.get(code::DNS))
    }

    fn requested_address(&self) -> Option<Ipv4Addr> {
        self.get_ipv4(code::REQUESTED_IP)
    }

    fn lease_time(&self) -> Option<u32> {
        self.get_u32(code::LEASE_TIME)
    }

    fn server_identifier(&self) -> Option<Ipv4Addr> {
        self.get_ipv4(code::SERVER_ID)
    }

    fn parameter_request_list(&self) -> Option<&[u8]> {
        at_least(self.get(code::PARAM_REQUEST_LIST), 1)
    }

    fn maximum_message_size(&self) -> Option<u16> {
        self.get_u16(code::MAX_MESSAGE_SIZE)
            .filter(|v| *v >= MIN_MESSAGE_SIZE)
    }

    fn vendor_class_identifier(&self) -> Option<&[u8]> {
        at_least(self.get(code::VENDOR_CLASS), 1)
    }

    fn client_identifier(&self) -> Option<&[u8]> {
        at_least(self.get(code::CLIENT_ID), 2)
    }

    fn tftp_server_name(&self) -> Option<&[u8]> {
        text(self.get(code::TFTP_SERVER_NAME))
    }

    fn bootfile_name(&self) -> Option<&[u8]> {
        text(self.get(code::BOOTFILE_NAME))
    }
}
