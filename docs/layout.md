# Crate layout

A Cargo workspace. The root `Cargo.toml` holds shared package metadata and the lint table; each
member lives in `crates/<name>/` and inherits both with `workspace = true`. Add a crate by adding a
directory under `crates/`.

## Sibling crates

TFTP and the generic half of DHCP are not in this workspace. They are path dependencies on sibling repositories that
must be checked out beside this one:

| Dependency | Path (from a crate here) | Used by | Holds |
|---|---|---|---|
| `dhcpkit` | `../../../dhcpkit/crates/dhcpkit` | `pxekit-dhcp` | DHCPv4 message and options codec, lease pool, DHCPv6 message codec, error types |
| `tftpkit` (feature `dirfs`) | `../../../tftpkit/crates/tftpkit` | `pxeserve`, `pxekit-fixtures` (dev) | TFTP codec, server and client sessions, `validate_name`, `DirFiles`, `resolve_under` |

With this repository at `D:\code\pxekit` the siblings are `D:\code\dhcpkit` and `D:\code\tftpkit`. A checkout of
`pxekit` alone does not build, and CI that checks out only this repository breaks. A git worktree somewhere else needs
the two siblings reachable at the same relative place (`mklink /J` junctions beside the worktree). Their lints are
their own: this workspace's `[workspace.lints]` do not apply to them, and `cargo clippy` here does not lint them.
`pxekit-dhcp` keeps the PXE layer and the boot servers and re-exports the `dhcpkit` paths it used to define. `fuzz/` is
its own workspace and names `tftpkit` as `../../tftpkit/crates/tftpkit`.

- Library code lives under `src/`; keep `lib.rs` to module declarations and re-exports.
- Integration tests live in `tests/` and use only the public API. Unit tests sit beside the code in
  `#[cfg(test)]` modules.
- Lints are configured in the manifest (`[lints]`), not with `#![...]` attributes scattered in files.
