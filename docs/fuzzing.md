# Fuzzing and the sans-I/O lint

Two parts of `boot.hostile.fuzz` and `boot.hostile.noio` live outside the protocol crates.

## The sans-I/O lint

`crates/pxekit/tests/lint.rs` scans `src/` of every crate under `crates/` except `pxeserve` (the list is
`IO_CRATES`; a new crate is scanned until it is named there). It fails on `std::fs`, `std::thread`,
`std::process`, `std::env`, `std::time` other than `Duration`, `std::net` other than the address types, the
crates `rand`, `getrandom`, `tokio` and a few like them, and `unsafe`. Comments, string, byte, C and raw string
literals and character literals are blanked first; `use` trees are expanded, so `use std::{fs, io}` and
`use std::fs as f` are caught, and a violation inside a `macro_rules!` body is caught. The scanner has its own
tests on invented snippets. `crates/pxekit/tests/lint_allow.txt` lists exceptions with a reason each; an entry
that no longer matches fails the test.

The `std::net` address types (`Ipv4Addr`, `SocketAddr` and friends) are data and are allowed: the cores use them
to carry addresses and open nothing.

Allowlisted today, all `std::fs` unless noted (the former `pxekit-tftp` entries for `DirFiles` and `resolve_under`
are gone: both moved to `pxeserve/src/files.rs` and then, with the `switch` branch, to `tftpkit` (`fs`, `sandbox`, feature `dirfs`), which `pxeserve` enables; it is still the one crate PLAN.md lets touch the file system):

- `crates/pxekit-fixtures/src/bin/pcap2fixture.rs` (`fs`, `env`, `process`): a developer command-line tool, not
  library code.

## The `cargo fuzz` target set

`fuzz/` is a separate package with its own empty `[workspace]` table, so the main workspace, `cargo test` and CI
never build it. It depends on `libfuzzer-sys`, which `cargo fuzz` requires for the `fuzz_target!` macro and the
libFuzzer link; that is the only external dependency and it appears only there.

| Target | Entry point |
|---|---|
| `dhcp4_message` | `pxekit_dhcp::v4::Message::decode` |
| `dhcp6_message` | `v6::Message::decode`, `IaNa::decode`, `IaAddr::decode`, `StatusCode::decode`, `parse_bootfile_params` |
| `pxe_option43` | `pxe::PxeVendorOptions::decode`, `pxe::parse_arch_list` |
| `tftp_packet` | `tftpkit::packet::Packet::decode` (path dependency `../../tftpkit/crates/tftpkit`) |
| `http_request_head` | `httpkit::parse_head` with `Limits::default()` (path dependency `../../httpkit/crates/httpkit`; the `pxekit_http` re-export is the same function) |
| `fixture_parse` | `pxekit_fixtures::parse` |

These are the entry points the `hostile_*.rs` and `fuzz.rs` tests of each crate call (for `http_request_head` that is `httpkit`'s `tests/fuzz.rs`, whose seeded loops read `HTTPKIT_FUZZ_ITERATIONS`). Each target only asserts
that the call returns; the invariants the hostile tests add (re-encode round trips, bounded allocation) are not
repeated.

Status: **unverified**. `cargo check --offline --manifest-path fuzz/Cargo.toml` type-checks all six targets
against the real signatures using the already-cached `libfuzzer-sys`. Nothing was linked or run, `cargo-fuzz` is
not installed, and no seed corpus exists. To run one: `cargo install cargo-fuzz`, then `cargo +nightly fuzz run
tftp_packet` from the repository root.
