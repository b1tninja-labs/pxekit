//! PXE vendor-encapsulated options (option 43) and the architecture list, as `hostile_pxe.rs` drives them.
#![no_main]

use libfuzzer_sys::fuzz_target;
use pxekit_dhcp::pxe::{PxeVendorOptions, parse_arch_list};

fuzz_target!(|data: &[u8]| {
    let _ = PxeVendorOptions::decode(data);
    let _ = parse_arch_list(data);
});
