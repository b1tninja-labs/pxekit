# pxekit plan

Written 2026-12-05. `pxekit` is a toolkit for network booting: sans-I/O protocol cores for DHCPv4 (with the PXE options
and ProxyDHCP), DHCPv6 boot options, TFTP and the HTTP/1.1 subset UEFI HTTP Boot needs, plus a lab server, `pxeserve`,
so the `hyperward` project can test Hyper-V network booting: Generation 1 guests (legacy network adapter, BIOS PXE) and
Generation 2 guests (UEFI PXE and UEFI HTTP Boot). `ROADMAP.md` holds the rows, `docs/sources.md` the sources,
`docs/rfc-map.md` the RFC spine, `docs/plan.md` the portfolio position.

## Scope

- **DHCPv4** (`pxekit-dhcp`): the BOOTP-format message, the options area, overload, long options, the server side of the
  exchange, relay addressing as data, and the PXE layer: option 43 vendor encapsulation with its sub-options, option 60
  class identifier (`PXEClient:Arch:...`, `HTTPClient:...`), options 93, 94 and 97, the request for 128 to 135, and
  ProxyDHCP including the boot-server exchange on port 4011.
- **DHCPv6** (`pxekit-dhcp`): the message and option framing, relay nesting, DUIDs, and the network-boot options
  (boot file URL, parameters, client architecture, network interface identifier), against the current RFC.
- **TFTP** (`tftpkit`, a sibling repository since the `switch` branch; formerly `pxekit-tftp`): read transfers per RFC 1350 with the option extensions (negotiation, block size, timeout,
  transfer size, window size). Read-only server side.
- **HTTP** (`httpkit`, a sibling repository since the `switch2` branch, with `pxekit-http` as the UEFI layer over it): the HTTP/1.1 subset a UEFI HTTP Boot client uses: GET and HEAD, Content-Length, single byte
  range, persistent connections, URI target mapping. HTTP only. `pxekit-http` keeps the boot-URL composer and the opt-in UEFI `Content-Type` labels.
- **Lab server** (`pxeserve`): a thin binary that drives the cores with sockets and a clock. Its simulated boot clients
  run the whole exchange over loopback sockets, so end-to-end tests run in CI without Hyper-V. A simulated transport that
  drives the same cores without a network, with a fake clock, is not built (`srv.transport`).
- **Hyper-V facts**: what a Generation 1 and a Generation 2 guest send, recorded as fixtures, and a documented way to
  put the network adapter first in the boot order. The WMI calls themselves live in `hyperward`.

## Boundaries

- The protocol crates are sans-I/O: bytes in, bytes and decisions out, no sockets, files, clocks or randomness
  (`boot.hostile.noio`). Only `pxeserve` touches the network and the file system.
- `pxekit` is for a lab. It is not a production boot server, a DHCP service for a real network, or a deployment system.
  The server binds only what it is told to, defaults to ProxyDHCP, and refuses to start with nothing named
  (`srv.bind`, `srv.dhcp.guard`).
- `hyperward` owns the guest lifecycle (creating switches and VMs, boot order through WMI). `pxekit` documents the
  boot-order procedure and supplies the server; it does not drive Hyper-V.
- `bootkit` examines boot artifacts a caller holds; `pxekit` delivers bytes to a booting client and never reads what it
  delivers.

## What is deliberately not built

- **No TLS in v1.** UEFI HTTP Boot can use HTTPS; this server refuses it cleanly (`http.tls.refused`). A TLS stack is a
  large dependency and a certificate-trust problem (the guest firmware needs the CA enrolled) that the lab does not need.
- **No kernel, initrd or boot-image parsing.** Files are opaque bytes with a length. Linux images are `vmlinuxkit`'s,
  PE structure is `pekit`'s, boot entries are `bootkit`'s.
- **No iSCSI boot and no NBP execution.** iSCSI boot (the UEFI iSCSI chapter, and the DHCP iSCSI options) is out of
  scope, and nothing here runs, emulates or interprets a network boot program. The test boot programs of `hv.nbp` print a
  marker and halt.
- **No writes.** No TFTP WRQ, no HTTP PUT or POST, no file creation.
- **No DNS, NTP, SMB or NFS server.** HTTP boot URIs use IP literals in the lab.
- **No PXE boot menus beyond the encoded sub-options**, no iPXE scripting, no vendored third-party boot loader.
- **No Secure Boot policy.** Whether a guest's Secure Boot would accept the image is the guest's concern, recorded in
  the run notes of `hv.gen2.*`.
- **No multicast TFTP (MTFTP) and no DHCP lease database persistence** in v1.

## Layering

| Crate | Holds | Depends on |
|---|---|---|
| `pxekit-dhcp` | PXE, ProxyDHCP, HTTP-boot DHCP handling and the DHCPv4/DHCPv6 boot servers; re-exports the `dhcpkit` codec paths | external: `dhcpkit` |
| external: `tftpkit` | TFTP packets, options, transfer state machines, path sandbox, `DirFiles` (sibling repository `../tftpkit`; was `pxekit-tftp`) | nothing |
| external: `httpkit` | HTTP/1.1 request head, responses, range, target mapping, path sandbox, `Session` (sibling repository `../httpkit`; was most of `pxekit-http`) | nothing |
| `pxekit-http` | UEFI HTTP Boot layer: boot-URL composer (option 67, option 59), UEFI `Content-Type` labels; re-exports the `httpkit` names | external: `httpkit` |
| `pxekit` | facade and the workspace lint test | none (the lint scans `crates/`) |
| `pxeserve` | sockets, clock, config, logging, simulated boot clients; enables `tftpkit`'s `dirfs` file provider | `pxekit-dhcp`, `tftpkit`, `pxekit-http` (and through it `httpkit`), `pxekit-fixtures` |

The crate names are owner decision D1 in `ROADMAP.md`. `pxekit-tftp` and the codec half of `pxekit-dhcp` were extracted to the sibling repositories `tftpkit` and `dhcpkit` (path dependencies, `docs/layout.md`); `httpkit` was extracted the same way on the `switch2` branch, leaving `pxekit-http` as the UEFI layer.

## Hostile input

The server listens on a lab network but is reachable by every guest on it. Every parser takes bytes from the guest and
must return an error or a shorter reading, never panic, never size an allocation from an unchecked field, and never
reply with more than a bounded multiple of the request. File names from TFTP and HTTP go through one sandbox
(`srv.sandbox`). Rows `boot.hostile.*`, `http.*`, `srv.sandbox` and `srv.limits` carry this.

## Name

`pxekit` is not yet checked for crates.io or PyPI (the scaffold says so); `publish = false` stays. It is not registered in the
workspace's `PORTFOLIO.md`, which is not part of this repository; see `docs/plan.md`.

## Ladder

M0 find and read the sources, say plainly which are not in the corpus, write `docs/sources.md`, `docs/rfc-map.md` and
`ROADMAP.md`. M1 DHCPv4 and TFTP cores. M2 PXE and ProxyDHCP, window size, Hyper-V fixtures. M3 HTTP Boot and the
HTTP server. M4 DHCPv6. M5 `pxeserve` and the Hyper-V end-to-end rows. The order inside a milestone follows the sources
the rows depend on: rows that wait for the Intel PXE specification or for captures come last.
