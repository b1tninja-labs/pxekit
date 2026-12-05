//! HTTP request head, the entry point `crates/pxekit-http/tests/fuzz.rs` drives, with default limits.
#![no_main]

use libfuzzer_sys::fuzz_target;
use pxekit_http::{Limits, parse_head};

fuzz_target!(|data: &[u8]| {
    let _ = parse_head(data, &Limits::default());
});
