//! DHCPv4 datagram payload, the entry point `crates/pxekit-dhcp/tests/hostile_v4.rs` drives.
#![no_main]

use libfuzzer_sys::fuzz_target;
use pxekit_dhcp::v4::Message;

fuzz_target!(|data: &[u8]| {
    // Any input is an error or a message; neither may panic or size an allocation from the input.
    let _ = Message::decode(data);
});
