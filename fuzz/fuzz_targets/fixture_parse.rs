//! The packet-exchange fixture text format, the entry point `crates/pxekit-fixtures/tests/format.rs` drives.
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = pxekit_fixtures::parse(data);
});
