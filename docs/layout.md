# Crate layout

A Cargo workspace. The root `Cargo.toml` holds shared package metadata and the lint table; each
member lives in `crates/<name>/` and inherits both with `workspace = true`. Add a crate by adding a
directory under `crates/`.

## Sibling crates

TFTP, the generic half of DHCP and the generic HTTP/1.1 core are not in this workspace. They are path dependencies on sibling repositories that
must be checked out beside this one:

| Dependency | Path (from a crate here) | Used by | Holds |
|---|---|---|---|
| `dhcpkit` | `../../../dhcpkit/crates/dhcpkit` | `pxekit-dhcp` | DHCPv4 message and options codec, lease pool, DHCPv6 message codec, error types |
| `tftpkit` (feature `dirfs`) | `../../../tftpkit/crates/tftpkit` | `pxeserve`, `pxekit-fixtures` (dev) | TFTP codec, server and client sessions, `validate_name`, `DirFiles`, `resolve_under` |
| `httpkit` | `../../../httpkit/crates/httpkit` | `pxekit-http` (and through its re-exports `pxeserve`) | HTTP/1.1 request head parser, `Status` and `encode_head`, `Range`, `SafePath` and `sanitize_path`, `FileProvider`, `Session` and `Config` |

With this repository at `<parent>/pxekit` the siblings are `<parent>/dhcpkit`, `<parent>/tftpkit` and `<parent>/httpkit`
([dhcpkit](https://github.com/b1tninja-labs/dhcpkit), [tftpkit](https://github.com/b1tninja-labs/tftpkit), [httpkit](https://github.com/b1tninja-labs/httpkit), all public). A checkout of
`pxekit` alone does not build, and CI that checks out only this repository breaks, so `.github/workflows/ci.yml` checks out `b1tninja-labs/dhcpkit`, `tftpkit` and `httpkit` beside `pxekit`, and a clone from GitHub needs the same layout (`git clone` all four into one parent directory). A git worktree somewhere else needs
the three siblings reachable at the same relative place (for example `mklink /J` junctions or symlinks beside the worktree). Their lints are
their own: this workspace's `[workspace.lints]` do not apply to them, and `cargo clippy` here does not lint them.
`pxekit-dhcp` keeps the PXE layer and the boot servers and re-exports the `dhcpkit` paths it used to define. `pxekit-http` keeps only what is
about UEFI HTTP Boot (`bootfile`, `content_type`) and re-exports the `httpkit` names (`Session`, `Config`,
`parse_head`, `sanitize_path`, ...), so `pxeserve` still says `pxekit_http::Session`. `fuzz/` is its own workspace and
names `tftpkit` as `../../tftpkit/crates/tftpkit` and `httpkit` as `../../httpkit/crates/httpkit`.

- Library code lives under `src/`; keep `lib.rs` to module declarations and re-exports.
- Integration tests live in `tests/` and use only the public API. Unit tests sit beside the code in
  `#[cfg(test)]` modules.
- Lints are configured in the manifest (`[lints]`), not with `#![...]` attributes scattered in files.
