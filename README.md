# pxekit

Sans-I/O PXE and network-boot toolkit (DHCP/ProxyDHCP, TFTP, UEFI HTTP Boot) with a lab server for testing Hyper-V network booting

Status: the DHCPv4 and DHCPv6 boot layers (`crates/pxekit-dhcp`), the UEFI HTTP Boot layer (`crates/pxekit-http`), the fixture format (`crates/pxekit-fixtures`) and the lab server `pxeserve` (`crates/pxeserve`) are built and tested on loopback. `pxeserve` has served one real BIOS PXE client under QEMU (iPXE, `docs/research/qemu-capture-notes.md`). In lab runs on Hyper-V (2026-12-15) a Generation 1 guest (BIOS PXE) and a Generation 2 guest (UEFI PXE over IPv4, Secure Boot off) booted the test programs from it; **UEFI HTTP Boot and IPv6 have not booted on Hyper-V** (`docs/hyperv-runbook.md`). The `pxekit` crate itself is still an empty facade (`name()` only). Nothing is published to crates.io. `ROADMAP.md` lists what is done and what is open.

## Use

The workspace depends on three sibling repositories by relative path, so clone all four into one parent directory:

    git clone https://github.com/b1tninja-labs/pxekit.git
    git clone https://github.com/b1tninja-labs/dhcpkit.git
    git clone https://github.com/b1tninja-labs/tftpkit.git
    git clone https://github.com/b1tninja-labs/httpkit.git
    cd pxekit
    cargo build
    cargo test
    cargo run -p pxeserve -- --help

A first run, serving a directory as ProxyDHCP (see `docs/running.md` for the flags, the config file and the firewall):

    cargo run -p pxeserve -- --bind 192.168.77.1 --root path/to/root --arch 0=undionly.kpxe --arch 7=snponly.efi

The boot files are not shipped (`docs/assets.md`). `cargo add pxekit` does not work: nothing is published and the name is not reserved.

## Develop

    cargo fmt --check
    cargo clippy --all-targets -- -D warnings
    cargo test
    cargo doc --no-deps

TFTP, the generic DHCP codecs and the generic HTTP/1.1 core live in [tftpkit](https://github.com/b1tninja-labs/tftpkit), [dhcpkit](https://github.com/b1tninja-labs/dhcpkit) and [httpkit](https://github.com/b1tninja-labs/httpkit), checked out beside this directory (`docs/layout.md`). Without them nothing builds.

Minimum supported Rust version: 1.85 (see `docs/msrv.md`). Contributing: `CONTRIBUTING.md`.

## Plan

- `PLAN.md`: scope, boundaries and what is deliberately not built (no TLS in v1, no kernel parsing, no iSCSI or NBP execution).
- `ROADMAP.md`: the obligation matrix (`Status | Obligation | Anchor | Test`), milestones M0 to M5 and the owner decisions.
- `docs/sources.md` and `docs/rfc-map.md`: every source with its status, and the RFC spine with status checked.
- `docs/running.md`, `docs/hyperv-runbook.md`, `docs/hyperward-contract.md`: running `pxeserve`, the lab procedure (only partly exercised on a host) and the interface for a calling program.
- `docs/plan.md`: how this project is sequenced against the author's other projects.
