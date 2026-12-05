# pxekit

Sans-I/O PXE and network-boot toolkit (DHCP/ProxyDHCP, TFTP, UEFI HTTP Boot) with a lab server for testing Hyper-V network booting

Status: scaffold. Nothing here is implemented beyond `name()`.

## Use

    cargo add pxekit    # after the first publish; the name is not yet reserved
    cargo run

## Develop

    cargo fmt --check
    cargo clippy --all-targets -- -D warnings
    cargo test
    cargo doc --no-deps

Minimum supported Rust version: 1.85 (see `docs/msrv.md`). Contributing: `CONTRIBUTING.md`.
