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

Sibling checkouts: TFTP and the generic DHCP codecs are the path dependencies `../tftpkit` and `../dhcpkit` (beside this directory); see `docs/layout.md`. Without them nothing builds.

Minimum supported Rust version: 1.85 (see `docs/msrv.md`). Contributing: `CONTRIBUTING.md`.

## Plan

- `PLAN.md`: scope, boundaries and what is deliberately not built (no TLS in v1, no kernel parsing, no iSCSI or NBP execution).
- `ROADMAP.md`: the obligation matrix (`Status | Obligation | Anchor | Test`), milestones M0 to M5 and the owner decisions.
- `docs/sources.md` and `docs/rfc-map.md`: every source with its status, and the RFC spine with status checked.
- `docs/plan.md`: portfolio position (not yet registered in `PORTFOLIO.md`).
