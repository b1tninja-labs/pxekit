//! TFTP packet, the entry point `crates/pxekit-tftp/tests/hostile_codec.rs` drives.
#![no_main]

use libfuzzer_sys::fuzz_target;
use pxekit_tftp::packet::Packet;

fuzz_target!(|data: &[u8]| {
    let _ = Packet::decode(data);
});
