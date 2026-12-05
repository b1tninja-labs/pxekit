//! HTTP request head, the entry point `../httpkit/crates/httpkit/tests/fuzz.rs` drives, with default limits.
#![no_main]

use libfuzzer_sys::fuzz_target;
use httpkit::{Limits, parse_head};

fuzz_target!(|data: &[u8]| {
    let _ = parse_head(data, &Limits::default());
});
