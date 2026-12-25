# pxeserve

The lab network-boot server of the pxekit workspace: it drives the sans-I/O cores (`pxekit-dhcp`, the sibling crate `tftpkit`, `pxekit-http`) with `std::net` sockets and threads, and ships simulated BIOS PXE, UEFI PXE and UEFI HTTP Boot clients for tests that need no network. It exists so that `hyperward` can test Hyper-V network booting; it is not a production boot server. On Hyper-V, lab runs of 2026-12-15 booted a Generation 1 (BIOS PXE) and a Generation 2 (UEFI PXE, Secure Boot off) guest from it; UEFI HTTP Boot and IPv6 have not booted there. Build it from the workspace with the sibling repositories checked out (see the top-level `README.md`): `cargo build -p pxeserve --release`.

    pxeserve --bind 192.168.77.1 --root D:\lab\root --arch 0=undionly.kpxe --arch 7=snponly.efi

Defaults to ProxyDHCP. Nothing is bound unless named with `--bind`. Full DHCP needs `--mode dhcp`, `--switch NAME` and the acknowledgement flag.

- `--print-config` validates and prints the configuration as one JSON line without opening a socket.
- Standard output carries JSON lines only: `ready` once everything is bound, `stopped` after a clean shutdown, `error` before a non-zero exit. Human text goes to standard error (`--quiet` silences the routine part).
- Exit codes: 0 clean, 1 forced exit, 2 usage or configuration error, 3 a socket could not be bound.
- Stop it with `quit` on standard input or by creating the file named by `PXESERVE_STOP_FILE`. There is no Ctrl-C handler (no signal API in `std`, `unsafe` is forbidden).

Documents, at the repository root: `docs/running.md` (flags, config file, firewall, stopping), `docs/hyperward-contract.md` (the interface for a calling program), `docs/hyperv-runbook.md` (the lab procedure for Generation 1 and Generation 2 guests; only parts of it have been exercised on a real host), `docs/simclient.md` (the simulated clients).
