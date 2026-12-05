//! TFTP packet, the entry point `crates/tftpkit/tests/hostile_codec.rs` drives.
#![no_main]

use libfuzzer_sys::fuzz_target;
use tftpkit::packet::Packet;

fuzz_target!(|data: &[u8]| {
    let _ = Packet::decode(data);
});
