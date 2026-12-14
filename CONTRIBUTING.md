# Contributing to pxekit

1. Install Rust with `rustup`; `rust-toolchain.toml` selects the stable channel and the components.
2. Make a change with a test that fails without it.
3. Run the four commands in `AGENTS.md`. CI runs the same ones (with `RUSTDOCFLAGS=-D warnings` for the docs) and also `cargo test` on Rust 1.85. Check out [dhcpkit](https://github.com/b1tninja-labs/dhcpkit), [tftpkit](https://github.com/b1tninja-labs/tftpkit) and [httpkit](https://github.com/b1tninja-labs/httpkit) beside this repository first (see `docs/layout.md`); CI does the same.
4. Keep commits small, with a message that says why. Open a pull request against `main`.

Compatibility: the workspace builds on Rust 1.85 and newer. A change that needs a newer compiler is a
breaking decision recorded in `docs/msrv.md`, not a drive-by.
