//! DHCPv6 message and the option parsers `crates/pxekit-dhcp/tests/hostile_v6.rs` drives.
#![no_main]

use libfuzzer_sys::fuzz_target;
use pxekit_dhcp::v6::{IaAddr, IaNa, Message, StatusCode, parse_bootfile_params};

fuzz_target!(|data: &[u8]| {
    let _ = Message::decode(data);
    let _ = IaNa::decode(data);
    let _ = IaAddr::decode(data);
    let _ = StatusCode::decode(data);
    let _ = parse_bootfile_params(data);
});
