//! Sans-I/O PXE and network-boot toolkit (DHCP/ProxyDHCP, TFTP, UEFI HTTP Boot) with a lab server for testing Hyper-V network booting

/// The name of this crate, as Cargo knows it.
#[must_use]
pub const fn name() -> &'static str {
    env!("CARGO_PKG_NAME")
}

#[cfg(test)]
mod tests {
    #[test]
    fn name_is_the_package_name() {
        assert_eq!(super::name(), "pxekit");
    }
}
