# Portfolio position

Note for readers of the public repository: `PORTFOLIO.md`, `projecthub`, `hyperward` and the `D:\code` workspace named below are the author's own planning files and projects; the first is not published here.

This file has the shape `projecthub shells generate` gives generated projects, written by hand because `pxekit` is **not
yet registered** in `D:\code\PORTFOLIO.md`. When it is registered, regenerate this file from the portfolio plan and
discard this one. Two documents govern this project and they govern different things: the obligation table in
[../ROADMAP.md](../ROADMAP.md) governs protocol work - which rows exist, and what evidence closes one - and this file
governs sequencing, which is which wave this project sits in, what has to exist before it can ship behaviour, and what
must not be started while it is unfinished. `PORTFOLIO.md` at the workspace root is the authority on both.

## Position

**Tier: not assigned. Wave: not assigned.** Registration in `PORTFOLIO.md` has not happened and this branch does not edit
the workspace root repository. The practical position is that of a lab tool for `hyperward`: it exists so Hyper-V
network booting can be tested, which makes `hyperward` the first consumer.

## Depends on

- **[dhcpkit](https://github.com/b1tninja-labs/dhcpkit), [tftpkit](https://github.com/b1tninja-labs/tftpkit) and [httpkit](https://github.com/b1tninja-labs/httpkit)**, sibling repositories checked out beside this one, as path dependencies since the `switch` and `switch2` branches (`docs/layout.md`). The path dependency is the answer to `tftpkit` decision D4; both are `publish = false`, so a version dependency waits for their publication. A checkout of `pxekit` alone does not build. Since the `switch2` branch the generic HTTP/1.1 core is the sibling `httpkit` (path dependency of `pxekit-http`); `pxekit-http` keeps only the UEFI layer.
- The remaining protocol crates are sans-I/O.
- **Intel PXE Specification 2.1 as text** (`ROADMAP.md` row `src.intel-pxe`, owner decision D6). The rows that need PXE
  sub-option codes and the ProxyDHCP exchange (`pxe.opt43.*`, `pxe.proxy.*`) are `[ok]` on the text of a third-party
  mirror; `src.intel-pxe` stays open for Intel's own copy.
- **A packet capture from a Hyper-V host** (`hv.fixtures`, owner decision D7). Generation 1 and Generation 2 PXE
  exchanges are in `fixtures/hyperv/`; an HTTP Boot one is missing, so `hv.fixtures`, `hv.arch-observed` and
  `hv.gen2.http` stay `[open]`.

## Consumed by

- **hyperward** - the Hyper-V automation project that wants a boot server for its network-boot tests. It owns boot-order
  control and VM lifecycle.

## Sequencing rules

- At most two projects in the portfolio carry real effort at once; check `PORTFOLIO.md` before starting `pxeserve`.
- Do not start M5 (`pxeserve`) before M1 to M3 rows it drives are `[ok]`: a server over unbuilt cores is a shell. (`pxeserve` has since been built; `ROADMAP.md` has the row states.)
- No row is closed on a source marked web-read in `docs/sources.md`; re-read it raw first (`src.recheck`).

Protocol facts come from `docs/rfc-map.md` and the RFC Editor record, never from memory. This file positions the work; it
is not a source for anything a row cites.
