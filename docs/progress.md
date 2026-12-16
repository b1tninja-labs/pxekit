# pxekit progress log

**Local paths.** Paths that begin `D:\` in this file are on the author's machine and are not part of this repository. They are kept as a record of what was read.

A dated running log. Newest entry first; add an entry, do not rewrite an old one. `ROADMAP.md` holds the status of every
row, `docs/sweeps/` the evidence behind the hostile-input rows, this file what happened and in what order.

## 2026-12-16: `tftplog`: `--log-packets` logs the client's TFTP datagrams

`--log-packets` logged DHCP both ways but, for TFTP, only the server's OACK and DATA, so the real Hyper-V fixtures hold
RECONSTRUCTED RRQs. Now every inbound TFTP datagram is a `kind=packet proto=tftp dir=in` line in the existing format (hex
last, at most 2048 bytes, sanitised summary): the RRQ that starts a transfer (summary `rrq mode=octet opts=k=v,... file=NAME`),
each ACK, ERROR (`error code=N message=...`) and any datagram that does not decode (`malformed opcode=N (reason)`).
- Volume: per transfer the first 8 ACKs from the peer are logged, the rest counted, and at transfer end one line with an empty
  `hex=` reports `ack suppressed N more (first 8 logged, last block=B)`; other inbound datagrams are capped at 64 the same way.
- Without the flag nothing is written or built (the summary is only formatted when capture is on); the log is unchanged.
- A request turned away before a transfer has its line beside its decision line as before, not twice.
- Fixtures and ROADMAP rows are not touched: the next real Hyper-V run will record true RRQs to replace the reconstructed ones
  (`docs/fixtures.md`).
- Tests: `crates/pxeserve/tests/tftp_inbound_log.rs` (hex of the logged inbound lines equals the datagrams sent: RRQ with
  tsize/blksize/windowsize, ACKs, abort ERROR, second RRQ; the ACK cap; malformed and hostile-name lines; flag off writes no
  `kind=packet` line). Broken once (ACK cap 8 to 1000, ERROR summary text changed): two tests failed; reverted.

## 2026-12-15: `gen1fix`: the first real Hyper-V runs become fixtures and tests

Run 5 (Generation 1, legacy adapter, ROM "Hyper-V PXE Network Boot 09.14.2011", `pxeserve` without option 43): the guest
DECLINEd every ACK, ack-to-decline gaps 8, 16, 32 s. Run 6 (same guest, `--log-packets --pxe-vendor-option`): the guest took
192.168.77.100, probed `pxekit-nbp-bios.bin` with a size-only request, aborted (error 0 "TFTP Aborted"), asked again with
blksize 1456, was served the 121-byte image, and the console showed `PXEKIT-NBP-BIOS-OK`. Run 7 (Generation 2, synthetic
adapter, UEFI PXE over IPv4, Secure Boot off, option 43 on): firmware class `PXEClient:Arch:00007:UNDI:003000`; first request
`tsize` + `blksize 1456` + `windowsize 4`, client error 8 "User aborted the transfer", second request `blksize 1456` +
`windowsize 4`, `pxekit-nbp-uefi.efi` (1536 bytes, two blocks) served, console `PXEKIT-NBP-UEFI-OK`. The run folders are
outside the repository (`D:\temp\pxe-runs\pxelab-run5` to `run7`).

- Fixtures: `fixtures/hyperv/gen1-legacy-pxe.fixture` and `fixtures/hyperv/gen2-pxe.fixture`, provenance `real`, made from
  the `kind=packet` hex of the server log (no pcap exists). Host build and firmware versions are recorded as unknown; the
  TFTP requests and the clients' ERRORs were not logged, so the files hold only the server's TFTP replies, and the server's
  TFTP source port is written 0 because it was not logged.
- Tests: `crates/pxekit-fixtures/tests/hyperv_gen1.rs` and `hyperv_gen2.rs` (options the guests sent; the DHCP core in full
  mode with `with_pxe_vendor_option(true)` answers the real DISCOVER and REQUEST with the real OFFER and ACK byte for byte;
  with the option off the same exchange differs only by option 43, which is the run-5 failure mode for Generation 1), and
  `crates/pxeserve/tests/hyperv_tftp.rs` (reconstructed requests, answered by the `tftpkit`-backed server exactly as in the
  logs, including `windowsize 4` being negotiated). Each was broken once in a scratch edit and failed: option 43 never added
  (the "on" test), option 43 always added (the "off" tests), `max_windowsize` capped to 1 (the Gen 2 TFTP test), the
  `peer sent error` log text changed (both TFTP tests), and one byte of option 93 changed in the Gen 2 fixture (the three
  tests that read it); every edit was reverted.
- Rows: `hv.gen1.legacy` and `hv.gen2.pxe` are `[ok]` (count 69 of 83); the end-to-end runs are not reproducible in CI.
  `hv.fixtures`, `hv.arch-observed`, `tftp.firmware-quirks`, `srv.simclient` stay `[open]` with notes: Generation 2 HTTP Boot
  was not run, there is no pcap, the requests were not logged, retransmit timing was not observed. `hv.gen2.http` stays open.
- Observed and not claimed in a row: Generation 2 sent max message size 1472 in the DISCOVER and 65280 in the REQUEST, Generation
  1 sent 1260 in both; neither sends option 61 or 77. Whether Generation 2 needs option 43 is untested (run 7 had it on). The
  `--pxe-vendor-option` default stays off.
- D13 (below): the real ROMs accepted a broadcast OFFER and ACK when they had set the broadcast flag.

## 2026-12-15: `dhcpdiag`: `--log-packets` and `--pxe-vendor-option`

Two diagnostics for the first real Hyper-V Generation 1 run (legacy adapter, ROM "Hyper-V PXE Network Boot 09.14.2011"),
which gets the OFFER and ACK from full DHCP and then sends DECLINE, the gap between ACK and DECLINE doubling (8, 16, 32 s).
Both are off by default and a default run is unchanged.

- `--log-packets` (file key `log_packets`, `--print-config` key `log_packets`): the existing `HexCapture::On` of the log,
  which `main` had hard-wired to Off, is now reachable. Every DHCPv4 and DHCPv6 request that reaches the responder and every
  reply sent adds a `kind=packet` line with the whole datagram as lowercase hex and a decoded summary: for a request the
  op, message type, whole `flags` field, the broadcast bit, `giaddr`, `ciaddr` and the option codes; for a reply the type,
  the destination it really went to, `flags`, `yiaddr`, `siaddr`, `giaddr` and the option codes. Datagrams dropped before
  decoding keep their old capture beside the `dropped` line. The format is in `docs/hyperward-contract.md`.
- `--pxe-vendor-option` (file key `pxe_vendor_option`, `--print-config` key `pxe_vendor_option`): in full DHCP, the OFFER and
  ACK of a `PXEClient` that is given a boot file carry option 43 = `06 01 08 FF` (`PXE_DISCOVERY_CONTROL`, value 8 "use the
  boot file", `PXE_END`). The values are Intel PXE 2.1 Table 2-1 as recorded in `docs/research/intel-pxe-spec-notes.md`
  section 4 and are the `discovery::USE_BOOTFILE` constant and `PxeVendorOptions` encoder that a ProxyDHCP offer already
  uses. Never for `HTTPClient`; refused with `--mode proxydhcp` (a proxy offer always has it). The core gained
  `Server::with_pxe_vendor_option`, so `ServerConfig` is unchanged.
- Whether option 43 makes the Hyper-V ROM stop sending DECLINE is not known: nothing was run on Hyper-V. The flag exists to
  find out, and `--log-packets` to show what the ROM sent and what the server answered.
- Tests: `crates/pxekit-dhcp/tests/pxe_vendor_option.rs`, `crates/pxeserve/tests/diag_flags.rs` (the binary on loopback,
  replies read from the wire and from the log's hex), the summaries in `server/dhcp.rs`, flag and key parsing in `cli.rs`
  and `config.rs`, and `cli_binary.rs` for `--print-config` and the document check. Each feature was broken once and a
  test failed (see the commit message).

## 2026-12-14: `targetmap`: dot segments are refused, and the row now says so

Decision, no server code changed. `http.target.map` said dot segments are removed by the RFC 3986 5.2.4 algorithm; the
server refuses them with 400. Refusing is conformant. RFC 3986 5.2.4 is a step of reference resolution (5.2), and 6.2.2.3
says `.` and `..` are for relative references and that normalisers `should` apply the algorithm; RFC 9110 4.2.3 says any
component `MAY` normalise, so nothing obliges a server to rewrite a target before serving it. RFC 9110 17.3 asks an
origin server to avoid mapping names such as `..` to the file system, and RFC 9112 3.2 advises against correcting a bad
target and serving it, since it may be crafted to bypass a filter. A lab server over a sandboxed directory gains nothing
from removing dot segments and a refusal cannot be walked around. The row is reworded to say what the code does.

New test `crates/pxeserve/tests/server_loopback.rs::http_dot_segments_are_refused_not_removed`: six targets that name
`/boot/payload.bin` only after removal (`..`, `.`, `%2e%2e`, `%2E`, `.%2e`) are 400; the plain path, `payload%2ebin`
(decoded once) and a query holding `/../` are 200; `#` is 400. Three breaks, each in a scratch copy of `httpkit` outside
the repository, each failed it: dot segments removed instead of refused, `#` allowed in a path, the query not split off.
The older `http_path_escapes_never_reach_the_file` still passed with the first break, because it accepts 404, so it could
not tell removal from refusal. `http.target.map` is `[ok]`: 65 of 83 rows. Built against `httpkit` `19b29b4`; loopback only.

## 2026-12-14: `http408`: a slow request head is answered 408

`httpkit` could already say 408; `pxeserve` never told its `Session` the time and closed a slow head with no response.
The session now keeps the idle and head limits (both `idle_timeout_secs`, its minimum-rate rule off) and the reply is
closed in stages, so such a connection can be held up to one second longer than before. `pxekit-http` re-exports the
time-limit types. `http.status` is `[ok]`, its wording corrected to 431 for an oversize header section: 64 of 83 rows.
Each break named in the row was made in a scratch copy and a test failed. One bound has no test: the single attempt at
writing the 408 to a client that is not reading. Built against `httpkit` `269b76e`. Tested on loopback only.

## 2026-12-14: `cliconf`: configuration for what the cores already did

`pxeserve` gained `bootp_file` and `bootp_addresses` (`--bootp-file`, `--bootp-addresses`), `[boot_server]`
(`--boot-server N=IP`), and IPv6 addresses in `relay`, which lets a listed DHCPv6 relay through. All are off by default.
TFTP rollover got no setting: a wrap-or-refuse key would answer D4 with a third choice, and D4 is the owner's.
Tested on loopback only.

## 2026-12-14: `recheck2`: `src.recheck` closed by a test over the record

`src.recheck` is `[ok]`: 65 of 83 rows, M0 2 of 3, 18 stubs left. The new `crates/pxekit/tests/sources_recheck.rs` has six
tests over the record of the raw re-read: every row of the re-read section of `docs/sources.md` has a date, a sha256 of
64 hex digits and key names; every source row and every RFC in the spine has a status marker; no document or Rust
comment calls a source web-read without naming the raw re-read; `assets.lock.json` gives every asset what it serves, a
licence, an allowed https host and no invented hash; the row is `[ok]` and the stub is gone. The tests cannot check
that an upstream page still hashes to the recorded value (network, and pages change between fetches), and the row says
so. Three stale lines in `docs/research/standards-and-corpus-gaps.md` that still said "Web-read only" and a garbled
sentence in `docs/sources.md` were corrected: the scan found them. Each test was broken once in the working tree and failed, then the file was restored: one sha256 cut by a digit; a State cell reduced to "Web-read only"; the status of RFC 951 replaced by text with no status word; a line "web-read only" added to `docs/plan.md`; the licence of the first asset emptied in `assets.lock.json`; the row set back to `[open]`. (The fifth test also failed once for real, on the garbled paragraph in `docs/sources.md`, before it was repaired.)

## 2026-12-14: `recheck`: web-read sources read raw

Docs only. Every source marked web-read was fetched again as raw text or JSON; dates, sha256 and key names are in
`docs/sources.md`, "Web-read sources re-read raw". No binary was downloaded and nothing was run on a host. Corrected:
`Set-VMBios` takes `LegacyNetworkAdapter`, not `LegacyNIC`; `AddBootSourceSettings` has a page and a signature now;
GitHub shows a digest for each release asset; the ipxe/shim licence and `COPYING.UBDL` were read; iPXE's option 77 bytes
were read from its source. `src.recheck` stays `[open]`: closing it needs its stub in `roadmap_stubs.rs` replaced and a
named test, which a docs-only change does not do, so the counts are unchanged. D9 is done (the older table below).

## 2026-12-13: `openrows`: the open rows that needed only code and tests

63 of the 83 rows are `[ok]`. Flipped: `dhcp4.options.core`, `dhcp4.bootp`, `dhcp4.relay`, `tftp.modes`,
`pxe.arch-table`, `boot.hostile.fuzz`, `dhcp6.relay`, `dhcp6.duid`, `dhcp6.oro`. Each behaviour was broken once in a
scratch copy of the repository and its siblings, and a test named in the row failed. The row text says what each flip
does not include: `pxeserve` has no configuration key for BOOTP or for a per-architecture boot server, and it still
drops DHCPv6 relay messages. `tftp.modes` now states what is built (netascii refused). `tftp.rollover` waits only for
D4. `simnet`, named above and below as what `srv.transport` waits for, is the sibling project `netlab`.

## 2026-12-13: public repository, documentation pass

The repository is public at `https://github.com/b1tninja-labs/pxekit`, beside `dhcpkit`, `tftpkit` and `httpkit`, so decision D9 in the older table below (no GitHub repository) no longer describes the tree. The READMEs and `docs/` were checked against the code and corrected. A fresh clone of the four repositories side by side built and passed `cargo test` (461 passed, 29 ignored), `cargo test` on 1.85, `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings` and `cargo doc --no-deps` on Windows. `ROADMAP.md` has 54 `[ok]` and 29 `[open]` rows.

## 2026-12-05: `recon3`: third ROADMAP truth pass

Branch `recon3` (from `main` at `3ede0aa`, after `limitsrows`, `pxerows`, `switch` and `switch2`). Every break below was done in a scratch copy outside the repository (the `httpkit` ones in a copy of `httpkit`), the named test was seen to fail, and the copy was never committed.

- **Flipped to `[ok]` (10):** `srv.limits`, `http.keepalive`, `pxe.classify`, `httpboot.arch`, `pxe.offer.compose`, `httpboot.uri`, `httpboot.options`, `dhcp4.clientid`, `dhcp6.bootfile-url`, `dhcp6.vendor-class`. Counts: 54 `[ok]`, 29 `[open]` of 83; the milestone table is M1 18 of 23, M2 13 of 19, M3 10 of 13, M4 5 of 10, M5 7 of 15; `roadmap_stubs.rs` has 29 `#[ignore]` stubs.
- **A gap the check found.** `limitsrows` reported the HTTP and TFTP time limits as tested. Breaking the HTTP total-transfer-time comparison (`drain` in `pxeserve/src/server/http.rs`) left every test green; only the TFTP one was tested. New test `http_response_that_outlasts_the_total_time_is_cut_even_while_the_client_reads` (24 MiB file, client reading 16 KiB every 10 ms, idle limit 10 s, total limit 250 ms) fails with that comparison times 1000.
- **Pointers dropped.** Two `httpkit` tests the `http.keepalive` cell could have named, `pipelined_requests_are_answered_in_order` and `pipelining_thousands_deep_is_answered_in_order_with_bounded_input`, passed under every break tried (close on error, close on `Connection: close`, the response-pending guard), so they are not named. Of the pipeline tests, `input_pipelined_behind_an_unread_response_is_bounded_by_the_cap` and `bytes_after_a_complete_request_are_the_next_request_or_nothing` are the ones the guard break fails.
- **Judgment calls recorded in the rows.** `pxe.classify`: the code has a fifth class, `Other`, which the row does not name. `httpboot.uri`: the row says IP-literal host; the code accepts a registered name and offers such a URL only while a name server is configured (`httpboot.options`), so the lab server alone offers only IP-literal URLs. `dhcp6.vendor-class`: the enterprise number stays a lab choice (the reply uses the client's), as the row says.
- **Left `[open]`.** `srv.shutdown`: no operating-system signal handler (D16, `std` has none and `unsafe` is forbidden); the row's partial note now lists the tests through the binary, including the two `limitsrows` added. `srv.transport` needs `simnet`.
- **`boot.hostile.noio`** keeps `[ok]`; its text now says exactly what `tests/lint.rs` scans (the `src/` of `pxekit`, `pxekit-dhcp`, `pxekit-fixtures` and `pxekit-http`, the last since `switch2` only the UEFI layer) and what it does not (`pxeserve`; `tftpkit` and `dhcpkit` with their own scans; `httpkit`, the HTTP/1.1 core, with none).
- **Tidied.** D16 sat above D15 in the owner-decision table; reordered, no text lost.

## 2026-12-05: `limitsrows`: time limits that fire, shutdown through the binary, and the clock seam

Branch `limitsrows` (from `main` at `cac9ad3`). No sibling crate and no `pxekit-dhcp` file was touched.

### Defect found and fixed

An HTTP connection that sent one byte of a request head every few seconds was never idle, because every byte counted as
progress and the head-size cap only stops at 8192 bytes: at the default 30 second idle limit that holds a connection slot
for about 68 hours, and 32 such connections (the default cap) refuse every other client. `pxeserve` now times each request
head from its first byte and closes the connection (`request head too slow`) when the head is still incomplete after
`idle_timeout_secs`. A head completed and answered resets the timer, so a keep-alive client that keeps asking is not cut.
Test: `http_slow_head_is_cut_although_every_byte_is_progress`, which failed on the unfixed source after 5 seconds of
trickling.

### Tests added and how each was broken once

| Test (`crates/pxeserve/tests/server_loopback.rs` unless noted) | Broken by | Result |
|---|---|---|
| `http_connection_idle_past_the_limit_is_closed_and_frees_its_slot` | idle comparison times 1000 | fails (connection never closed) |
| `http_slow_head_is_cut_although_every_byte_is_progress` | the head timer removed | fails |
| `http_keep_alive_client_that_keeps_asking_is_not_cut_by_the_head_limit` | the head timer never reset | fails |
| `http_head_over_the_size_limit_is_answered_431_and_closed` | the `max_head` assignment in `server.rs` removed | fails (many short lines, so only the whole-head cap refuses) |
| `tftp_transfer_with_no_traffic_past_the_idle_limit_is_aborted_and_logged` | TFTP idle comparison times 1000 | fails |
| `tftp_transfer_that_outlasts_the_total_time_is_aborted_even_while_the_client_acks` | total-time comparison times 1000 | fails |
| `crates/pxeserve/tests/cli_binary.rs::a_stop_aborts_a_transfer_in_flight_tells_its_client_and_leaves_the_log_complete` | the shutdown check in the transfer loop disabled | fails (`detached` is 1) |
| `crates/pxeserve/tests/cli_binary.rs::a_second_quit_does_force_the_exit_code_one_in_practice` | the forced exit on the second `quit` disabled | fails (the older test tolerates both outcomes and still passed) |

All limits are real durations on the real clock (150 to 300 ms); waits poll against a 20 second bound, so a slow machine
makes a test slower, not wrong. The concurrent-transfer cap, the HTTP connection cap, the per-peer rate limit and the
lease cap already had tests and are unchanged (`tftp_concurrent_transfer_cap_refuses_the_next_request`,
`http_connection_cap_refuses_past_the_limit`, `per_peer_rate_limit_drops_excess_datagrams`,
`full_dhcp.rs::max_leases_caps_the_pool_that_is_derived_from_it`).

### `srv.transport`: recommendation, nothing built

The row asks for a simulated transport that drives the cores with a fake clock. Not built, deliberately:

* The server's time is not read from one place. `tftp.rs` and `http.rs` use `Instant::now()` for deadlines and
  `set_read_timeout` on real sockets for pacing; a fake clock that only replaced `Instant` would still need every blocking
  read to be replaced by a simulated socket, which is a second transport, not a seam. That is the `simnet` plan
  (`D:\code\simnet`, plan only), and duplicating it here is what this task was told not to do.
* The one clock the crate does inject, `Clock` in `logging.rs` (`unix_millis`), serves the rate limiter and the log
  stamps and already has `ManualClock`; the limiter tests use it.
* The time limits do not need a fake clock to be tested: they are `Limits` values, and the tests above set them to tens of
  milliseconds on the real transport.

Recommendation: keep the row `[open]` until `simnet` exists; then give `Listener` and `Connection` a transport trait
(`recv_timeout`, `send`, `now`) with the std sockets as one implementation, and move the two duplicated deadline loops into
one function that both implementations drive. Until then the sans-I/O cores (`tftpkit::ServerSession`, `pxekit_http::Session`,
`pxekit_dhcp`) are already driven with explicit events and no clock, and the end-to-end simulated clients run on loopback.

### Rows

| Row | Now |
|---|---|
| `srv.limits` | Qualifies to flip: every clause (concurrent TFTP, HTTP connections, head size at server level, idle, total transfer time, leases) has a test that fails when the limit is broken |
| `http.keepalive` | Qualifies to flip: the idle timeout now fires under test (`http_connection_idle_past_the_limit_is_closed_and_frees_its_slot`, `http_keep_alive_client_that_keeps_asking_is_not_cut_by_the_head_limit`); the rest was already covered in `pxekit-http` |
| `srv.shutdown` | Qualifies to flip on the owner's reading that the missing OS signal handler is a decision (D16), not a defect: abort, join within the deadline, log flush and the second stop request are tested through the binary |
| `srv.transport` | Stays `[open]`; see the recommendation above |
| `boot.hostile.amplify` | Already `[ok]`; no change |

## 2026-12-05: `switch`: pxekit onto `tftpkit` and `dhcpkit`

Branch `switch` (from `main` at `085c63e`), the owner having approved the extraction. `crates/pxekit-tftp` is deleted and
`pxeserve` and `pxekit-fixtures` use the sibling crate `tftpkit` (path `../../../tftpkit/crates/tftpkit`, feature
`dirfs` for `pxeserve`). `pxekit-dhcp` depends on `dhcpkit` (`../../../dhcpkit/crates/dhcpkit`) for the error types, the
DHCPv4 message, options and `Leases` and the DHCPv6 message codec, and keeps the PXE layer and both servers; the old
public paths are re-exported and `v6::MessageArchExt` carries the `Arch`-typed accessors (steps 1 to 6 of
`dhcpkit/docs/migration.md`).

- **`pxeserve`.** `files.rs` is now a re-export of `tftpkit::fs::DirFiles` and `tftpkit::sandbox::{LinkPolicy,
  resolve_under}` (option A of the `tftpkit` migration: one copy of the security-critical code). Its two disk-test files
  `sandbox_fs.rs` and `hostile_sandbox.rs` are deleted because `tftpkit` holds the same tests as `sandbox_fs.rs` and
  `hostile_sandbox_fs.rs` (same function names, compared). The three `Malformed` event sites pass `was_error` from
  `tftpkit::packet::is_error_datagram`.
- **Tests.** `cargo test --workspace` went from 656 passed, 39 ignored to 475 passed, 39 ignored: the difference is
  the code that moved with its tests (the `pxekit-tftp` suite, the 35 `pxekit-dhcp` codec unit tests, the two `pxeserve`
  disk tests). The siblings, run from here with a scratch target directory: `tftpkit` plus `dhcpkit` 262 passed, 0 failed.
- **Pointers.** A script outside the repository reads every `[ok]` row of `ROADMAP.md`, extracts each `path::fn`
  pointer and checks the file exists and holds `fn`. Pointers that named tests which moved were rewritten to their new
  location (`../tftpkit/crates/tftpkit/tests/...`, `../dhcpkit/crates/dhcpkit/src/...`), none dropped. After the change:
  44 `[ok]` rows, 232 pointers, none broken.
- **Lint.** `crates/pxekit/tests/lint.rs` still scans every crate under `crates/` except `pxeserve`; the siblings own
  their own scans (`tftpkit` `tests/noio.rs`, `dhcpkit` `tests/lint.rs`) and the header says so.
- **Not done.** `pxekit-http` is untouched, `httpkit` being extracted elsewhere. The sibling crates keep their own lint
  tables; clippy here does not lint them. A path dependency on sibling repositories breaks any CI that checks out only
  `pxekit`.

## 2026-12-05: `switch2`: pxekit onto `httpkit`

Branch `switch2` (from `main` at `ba5ec21`), the same approach as `switch`. `pxekit-http` depends on the sibling crate
`httpkit` (path `../../../httpkit/crates/httpkit`; `httpkit/docs/migration.md` says `../../../httpkit`, which is the
workspace root, not the package) and keeps only what is about UEFI HTTP Boot: `bootfile` (`boot_url`, `dhcpv4_option67`,
`dhcpv6_option59`) and `content_type` (`ContentTypePolicy`, `content_type_for`, plus the new `uefi_content_type`, the hook
shaped for `httpkit::Config::content_types`). The modules `request`, `response`, `range`, `sandbox`, `session` and
`provider` are deleted; `lib.rs` re-exports the `httpkit` names, so `pxeserve` is unchanged (`HttpFiles` over `DirFiles`
stays in `pxeserve/src/server/files.rs`; `pxeserve` sets no `content_types`, so its bytes are as before).

- **Tests.** `cargo test` on `main` was 483 passed, 39 ignored; on `switch2` it is 394 passed, 39 ignored. The
  `pxekit-http` suite that moved with its code is in `httpkit` (parser, smuggling, session, range, response, sandbox, fuzz and
  the `hostile_*` files, same file and function names; `httpkit` runs them with its own count). Kept or added here:
  `boot_url.rs` (5 tests, including `boot_url_name_length_limit_is_inclusive`, moved from `hostile_sweep.rs`) and the new
  `content_type.rs` (2 tests; `content_type_policy` is the old `session.rs` test driven through `httpkit::Session` with
  `uefi_content_type`). `httpkit` suite, run from here with a scratch target directory: all green.
- **Behaviour difference.** `httpkit` answers an over-limit request line that is one endless run of token characters
  with `501`, not `414` (RFC 9112 section 3). Two moved tests expect that; `ROADMAP.md` row `http.status` says so.
- **Pointers.** `[ok]` rows that named `crates/pxekit-http/tests/...` tests now name `../httpkit/crates/httpkit/tests/...`
  with the same file and function names. The script outside the repository reports 44 `[ok]` rows, 232 pointers, none
  broken. No row was demoted, none flipped.
- **Not covered any more.** `boot.hostile.noio` stays `[ok]` for the crates under `crates/`, but the HTTP core is no longer
  scanned by `lint.rs` and `httpkit`'s own `hostile.noio` is `[open]`; the row says so.
- **Fuzz.** `fuzz/` names `httpkit` (`../../httpkit/crates/httpkit`) instead of `pxekit-http`; the target `http_request_head`
  calls `httpkit::parse_head`. Type-checked, not run (`docs/fuzzing.md`).
- **Not done.** A path dependency on a sibling repository breaks any CI that checks out only `pxekit`. `httpkit` has its own
  lint table; clippy here does not lint it. The seeded loops of the HTTP tests now read `HTTPKIT_FUZZ_ITERATIONS`.

## 2026-12-05: `ipxe77`, `v6iface` and `fsmove` merged; `fix3` truth pass

Merged into `main` after `recon2`: `ipxe77` (iPXE user class option 77 decoder and `ipxe_script` selection), `v6iface`
(IPv6 interface index; DHCPv6 joins `ff02::1:2`, link-local binds take it as scope id) and `fsmove` (`DirFiles` and
`resolve_under` moved from `pxekit-tftp` to `pxeserve/src/files.rs`, with their disk tests). `cargo test` on `main` at
`f913582`: 656 tests passing.

- **Broken pointers.** A script outside the repository read every `[ok]` row of `ROADMAP.md`, extracted each
  `crates/...rs::test` pointer and checked the file exists and holds `fn test`. Four pointers of `srv.sandbox` named
  tests that `fsmove` moved: `sandbox_sweep.rs::{junction_escape_is_refused, dir_files_serves_inside_root_and_refuses_the_rest}`
  now `crates/pxeserve/tests/sandbox_fs.rs`, and `hostile_sandbox.rs::{short_name_aliases_cannot_leave_the_root,
  links_in_every_position_obey_the_policy}` now `crates/pxeserve/tests/hostile_sandbox.rs`. No test was lost, so no row
  was demoted. The note on that row about the resolver and the allowlist breach was stale and was rewritten. A re-run of
  the script reports no broken pointer.
- **`boot.hostile.noio` flipped to `[ok]`.** `lint_allow.txt` holds only the `pcap2fixture` developer binary of
  `pxekit-fixtures`. `lint.rs` scans every crate under `crates/` except `pxeserve`, so `pxekit-tftp/src` is scanned
  with no entry. Broken once: `use std::fs;` as the first line of `crates/pxekit-http/src/lib.rs`, then of
  `crates/pxekit-tftp/src/lib.rs`; `sans_io_crates_do_no_io` failed naming `std::fs (fs)` each time; both reverted. Its
  `#[ignore]` stub in `roadmap_stubs.rs` became a comment.
- **Counts.** 44 of 83 rows `[ok]`, 39 `[open]`, 39 stubs; M1 is 17 of 23.
- **Stale text corrected.** In the recon2 entry below, the `boot.hostile.noio` row, D12, D14, D15 and the known-stale
  note about `docs/running.md` no longer describe the tree; each is marked in place. The recon2 entry otherwise stays as
  written.
- Not verified: the iPXE chainload and the multicast join against real firmware or a Hyper-V switch.

## 2026-12-05: second reconciliation (`recon2`)

### What merged, and the test count after it

Every branch below merged into `main` on 2026-12-05. Test counts are `cargo test -- --list` on `main` at `e5cee8c`
(`Merge branch 'sweep-http'`): 623 live tests and 54 `#[ignore]` stubs in `crates/pxekit/tests/roadmap_stubs.rs`.

| Branch | What it added |
|---|---|
| `scaffold` | The Rust workspace from the projecthub template (edition 2024, MSRV 1.85) |
| `plan` | `PLAN.md`, `docs/sources.md`, `docs/rfc-map.md`, the obligation matrix of 83 rows, all of them `[open]` |
| `research` | The Hyper-V network boot research note, the UEFI 2.11 chapters 24 and 29 notes, the Intel PXE 2.1 text read and its notes, the IANA registry notes |
| `tftp` | `pxekit-tftp`: sans-I/O codec, options (blksize, timeout, tsize, windowsize), server and client sessions, block-number rollover both ways, path sandbox, directory file provider |
| `dhcp` | `pxekit-dhcp`: DHCPv4 codec with overload and RFC 3396 long options, lease table, standard and ProxyDHCP servers (ports 67 and 4011), PXE option 43 and the option 60, 93, 94, 97 parsers, DHCPv6 codec and boot-options server |
| `http` | `pxekit-http`: sans-I/O HTTP/1.1 server core (GET, HEAD, one range, keep-alive, sandboxed targets, boot-URL builder) |
| `recon` | Audit of `pxekit-dhcp` and `pxekit-tftp` against the raw Intel and UEFI text and the IANA registry; 29 rows to `[ok]` |
| `assets` | The boot asset catalogue, `assets.lock.json` (nothing pinned, nothing downloaded) and the dry-run-by-default fetch script |
| `log`, `cfg` | `pxeserve` packet log (`srv.log`) and limits (`srv.limits`); configuration file and command line validated before any socket opens |
| `fixtures` | `pxekit-fixtures`: fixture format, parser and writer, `pcap2fixture`, three synthetic fixtures, the capture checklist and script (never run) |
| `xport` | `pxeserve` std-only transport: DHCP, ProxyDHCP, TFTP and HTTP over sockets and threads |
| `sweep-dhcp`, `sweep-tftp`, `sweep-http` | Hostile-input suites and mutation sweeps of the three protocol crates, `docs/sweeps/` |
| `simclient` | Simulated BIOS PXE, UEFI PXE and UEFI HTTP Boot clients in `pxeserve::simclient` |
| `lintfuzz` | The sans-I/O lint (`crates/pxekit/tests/lint.rs`) and the six `cargo fuzz` targets in `fuzz/` (type-checked only) |
| `dhcp6wire` | A stateless DHCPv6 boot-options responder in `pxeserve` for IPv6 bind addresses (`docs/dhcp6-wire.md`) |
| `runbook` | JSON `ready`, `stopped` and `error` lines, `--print-config`, `--quiet`, exit code 3 for a bind failure; `docs/running.md`, `docs/hyperv-runbook.md`, `docs/hyperward-contract.md` |
| `fulldhcp` | End-to-end tests of full DHCP mode and its log lines (`docs/sweeps/full-dhcp.md`) |

Live tests per crate on `main`:

| Crate | Live tests |
|---|---|
| `pxekit-dhcp` | 170 |
| `pxekit-tftp` | 145 |
| `pxekit-http` | 96 |
| `pxekit-fixtures` | 36 |
| `pxeserve` | 167 |
| `pxekit` (lint, smoke, name) | 9 |
| total | 623 |

`pxekit` also holds the 54 `#[ignore]` stubs. After this reconciliation 14 stubs are comments and 40 remain, one per
`[open]` row; the live count is unchanged because a stub never counted as live.

### Rows

43 of 83 rows are `[ok]` (29 before this entry, 14 flipped by it), 40 are `[open]`. Flipped: `http.request-line`,
`http.fields`, `http.get-head`, `http.length`, `http.tls.refused`, `boot.hostile.truncate`, `boot.hostile.alloc`,
`boot.hostile.amplify`, `srv.bind`, `srv.dhcp.guard`, `srv.ports`, `srv.sandbox`, `srv.config`, `srv.log`.

Left `[open]` although a crate exists, with the reason in the row after the word `partial`:

| Row | Why it is not `[ok]` |
|---|---|
| `http.range` | Single ranges, 206, 416 and `Accept-Ranges` are covered; several ranges get the whole file with 200, the D5 recommendation, and D5 is still the owner's |
| `http.keepalive` | The idle timeout is not in the clock-free crate and no test makes `pxeserve`'s `idle_timeout_secs` fire |
| `http.status` | 408 does not exist; the row says an oversize header section is 400 while the code answers 431 (RFC 6585 section 5) |
| `http.target.map` | Dot segments are refused with 400, not removed by the RFC 3986 algorithm |
| `httpboot.uri` | The URL builder also accepts a DNS name where the row asks for an IP literal |
| `httpboot.arch` | `Arch::is_http_boot` exists; there is no `HttpEfi` class (`pxe.classify` is not built) |
| `httpboot.options` | A DNS list exists in the profile; no domain option and no test |
| `dhcp4.options.codec` | A missing END is accepted on purpose (RFC 2132 section 8.4); the row says error |
| `dhcp4.clientid`, `dhcp4.bootp`, `dhcp4.relay`, `pxe.arch-table` | One half of each clause is missing, named in the row |
| `dhcp6.relay`, `dhcp6.duid`, `dhcp6.bootfile-url`, `dhcp6.exchange`, `dhcp6.oro` | Relay messages are refused, a DUID is opaque, no URI check, no IA_NA, no vendor-class trigger |
| `tftp.modes`, `tftp.rollover` | netascii is refused, not served; both rollover behaviours exist and D4 is the owner's |
| `srv.limits` | No test makes the idle timeout or the total transfer time fire |
| `srv.shutdown` | Stop request and stop file, no operating-system signal handler (no `unsafe`, no dependency) |
| `srv.transport`, `srv.simclient` | The real transport only; the simulated clients are built from the specifications, not from captured fixtures |
| `boot.hostile.noio` | (as of recon2) The lint passed only through two allowlist entries: tftp file code lived in a sans-I/O crate. Both moved in `fsmove` and the row is `[ok]`, see the 2026-12-05 entry above |
| `boot.hostile.fuzz` | The `cargo fuzz` targets are type-checked and have never run |

Not started, no code: `src.recheck`, `src.intel-pxe` (the text exists from a mirror; Intel's own copy was unreachable),
`dhcp4.options.core`, `pxe.classify`, `pxe.offer.compose`, `httpboot.*` beyond what is above, `dhcp6.vendor-class`,
`dhcp6.proxy`, `tftp.firmware-quirks`, `hv.*`.

### How the new `[ok]` rows were checked

For each flipped row the named tests were read against the whole clause, and the evidence that the behaviour was broken
once is either a mutant of `docs/sweeps/*.md` that a named test killed or one of the checks below. Each check changed one
expression in a copy of the workspace outside the repository (`D:\temp\claude\pxe-mut`, its own target directory), ran
only the named test with `--exact`, and restored the file. The tree under test is the one that was committed.

| Check | Row | One change | Named test | Result |
|---|---|---|---|---|
| M1 | `http.request-line` | `CONNECT` removed from the known methods | `pxekit-http` `parser::invalid_heads` | failed |
| M2 | `http.fields` | obs-fold refusal narrowed to a leading space only | `parser::invalid_heads` | failed |
| M3 | `http.get-head` | no `Allow` header on a 405 | `session::method_and_version_errors_have_allow_and_close` | failed |
| M4 | `http.length` | positive `Content-Length` threshold moved from 0 to 1 | `hostile_limits::a_bad_request_inside_a_pipeline_ends_it_and_the_rest_is_never_answered` | failed |
| M5 | `http.tls.refused` | the `https://` boot-URL refusal disabled | `pxeserve` `config::http_boot_urls_are_separate_and_checked` | failed |
| M7 | `boot.hostile.amplify` | TFTP stops refusing a broadcast source | `pxekit-tftp` `hostile_server::unusable_source_addresses_get_no_reply` | failed |
| M8 | `boot.hostile.alloc` | client identifier cap raised from 255 to 65535 | `pxekit-dhcp` `hostile_v4::oversize_client_identifier_is_refused` | failed |
| M9 | `srv.bind` | an empty bind list accepted | `pxeserve` `config::no_bind_refuses_to_start` | failed |
| M10 | `srv.dhcp.guard` | any acknowledgement text accepted | `config::full_dhcp_needs_mode_ack_and_switch` | failed |
| M11 | `srv.ports` | bind failure exits 2 instead of 3 | `cli_binary::a_port_in_use_exits_three_with_one_error_line` | failed |
| M12 | `srv.config` | the "boot file must exist" check disabled | `config::arch_entries_must_name_existing_files_inside_the_root` | failed |
| M13 | `srv.log` | a line feed in a client string no longer escaped | `logging::hostile_values_stay_on_one_line` | failed |
| M15 | `boot.hostile.amplify` | every HTTP error body grown by 400 bytes | `hostile_limits::error_responses_are_small_and_do_not_grow_with_the_request` | failed |
| N1 | `boot.hostile.truncate` | TFTP decoder indexes the first two bytes without a length check | `hostile_codec::every_prefix_of_every_seed_is_an_error_or_a_consistent_shorter_packet` | failed |
| N2 | `boot.hostile.truncate` | DHCPv4 header length check loosened by 100 | `hostile_v4::every_prefix_of_every_seed_is_an_error_or_a_shorter_reading` | failed |
| N3 | `boot.hostile.truncate` | DHCPv6 header length check removed | `hostile_v6::every_prefix_of_every_seed` | failed |
| N4 | `boot.hostile.truncate` | HTTP head accepted without its terminating blank line | `hostile_split::parse_head_on_every_prefix_never_panics_and_only_a_terminated_prefix_parses` | failed |
| N5 | `boot.hostile.alloc` | TFTP window byte budget replaced by 65535 | `hostile_server::memory_per_transfer_is_bounded_by_policy` | failed |
| N6 | `boot.hostile.alloc` | HTTP input cap raised by 1000 | `hostile_limits::a_big_feed_takes_only_the_cap_and_an_oversize_head_is_refused_once` | failed |
| N7 | `srv.sandbox` | the containment check on a resolved link target dropped (only "not the root itself" is left) | `sandbox_sweep::junction_escape_is_refused` | failed |
| N8 | `srv.sandbox` | `..` no longer refused by name | `sandbox_sweep::hostile_names_are_refused` | failed |
| N9 | `boot.hostile.amplify` | DHCPv6 client identifier cap raised to 65535 | `pxekit-dhcp` `hostile_amplify::v6_reply_to_every_size_of_client_id_is_bounded` | failed |

Two first attempts did not fail the test they were aimed at, and that is why the table reads as it does. A mutant that
turned a one-octet TFTP ACK into an ACK for block 0 survived `every_prefix_of_every_seed_is_an_error_or_a_consistent_shorter_packet`,
because that test accepts "a consistent shorter packet"; it was replaced by N1, which fails. A mutant that stopped
refusing `..` by name in `pxekit-tftp` survived the two `hostile_sandbox` tests I aimed it at, because the resolver also
checks the resolved path; N8 aims it at the test that pins the name check. Neither is a bug, but a reader should know the
name check and the resolved-path check each have a test that notices only one of them.

### Defects found by the sweeps (all fixed, each with a regression test that failed on the unfixed source)

| Sweep | Defect |
|---|---|
| `sweep-dhcp` | 1. Option 61 up to 64 KiB by RFC 3396 concatenation was stored twice per lease: a hostile pool of 65 536 leases is 8 GiB. Now ignored over 255 octets. |
| | 2. `giaddr` or `ciaddr` set to broadcast or multicast, or a port 4011 request from such a source, drew a reply to that group (amplification). Now no reply. |
| | 3. DHCPv6 echoed a Client Identifier of up to 65 503 octets and an `IA_NA` flood drew 175 KB from 65 KB. Now capped at 130 octets and 65 507 per reply. |
| | 4. DHCPv6 answered a multicast or unspecified source. Now ignored. |
| `sweep-tftp` | H1. A stray ERROR was answered with ERROR 5, so two sessions fed one spoofed ERROR bounced errors forever. H2. A reply went to a broadcast, multicast or unspecified source and to port 0. H3. A repeated option name was answered twice in the OACK. |
| `sweep-http` | 1. A refusal of a HEAD request carried a body. 2. A 404 for an HTTP/1.0 keep-alive request did not say `Connection: keep-alive`. 3. The status of an over-long request line depended on how the bytes arrived (414 against 431). |
| `fulldhcp` | 1. A real client's DISCOVER from 0.0.0.0 was dropped by `pxeserve`; every simulated client used 127.0.0.1 and could not see it. 2. Full-mode requests with no reply were logged as "no PXEClient or HTTPClient class identifier". |
| `recon` and `plan` | RFC 8415 is obsolete (RFC 9915 replaces it); RFC 4578 erratum 4624 swaps the EFI BC and x86-64 values (type 7 is x64 UEFI); a missing END in option 43 is legal (RFC 2132 section 8.4); the Intel text names the sub-options and the discovery-control bits that the first notes had as leads. |

Mutation totals: 89 mutants in `pxekit-dhcp` (2 equivalent), 91 in `pxekit-tftp` (4 equivalent), 87 in `pxekit-http`
(6 equivalent); in all three every survivor of the old suite got a test, none was a defect in the unmutated code.

### Blocked on real Hyper-V captures (D7)

The account used lacks the Hyper-V Administrators group. `fixtures/hyperv/` is empty, `scripts/capture-hyperv.ps1` was
parse-checked and never run, `docs/hyperv-runbook.md` was never followed on a host. Therefore these rows cannot be `[ok]`:
`hv.fixtures`, `hv.arch-observed` (what options 60, 93, 94 and 97 a Generation 1 and a Generation 2 guest send),
`tftp.firmware-quirks`, `hv.gen1.legacy`, `hv.gen2.pxe`, `hv.gen2.http`, `hv.bootorder`, and `srv.simclient` (its clients
must replay a real fixture). `pxe.arch-table` is partial for the same reason: it is to be built from what a guest sends,
and `dhcp6.vendor-class` keeps its enterprise number as a lab choice until a capture. Every statement in the runbook about
what a guest does is an expectation. What the sources already say, read from disk on this date: a Generation 1 guest
PXE-boots with a legacy network adapter, a Generation 2 guest with a standard adapter, and a Generation 2 guest uses IPv4
unless `Set-VMFirmware` says otherwise (`docs/sources.md`, "Sources added after M0").

### Open owner decisions

| Id | Question | State |
|---|---|---|
| D1 | Crate split and the names | Built as proposed (`pxekit-dhcp`, `pxekit-tftp`, `pxekit-http`, `pxeserve`, the `pxekit` facade, plus `pxekit-fixtures`); `publish = false` stays; the name has not been checked against crates.io |
| D2 | Default mode | ProxyDHCP by default is built; full DHCP needs the mode, a switch name and an exact acknowledgement on the command line. Needs confirmation |
| D3 | IPv6 PXE in the lab | DHCPv6 boot options are built and loopback-tested; the proxy case on 4011 is not, and it stays so unless a Generation 2 guest is to boot over IPv6 |
| D4 | Block-number rollover above 65535 blocks | Both behaviours (wrap and refuse) are built and tested; the choice is the owner's |
| D5 | Several byte ranges | The whole file with 200 is built (the recommendation); the choice is the owner's |
| D6 | The Intel PXE specification | A text extract from a third-party mirror is in use and unverified against Intel's own copy |
| D7 | Hyper-V captures | Blocked, see above |
| D8 | Configuration format | A hand-written `key = value` file with sections is built, no TOML dependency; needs confirmation |
| D9 | Create a GitHub repository for pxekit | Done: `https://github.com/b1tninja-labs/pxekit` is public (see 2026-12-13). Whether `projecthub sync` has issues for the rows was not checked |
| D10 | Register pxekit in `PORTFOLIO.md` | Not registered: the file has no entry for it |
| D11 | Extract `dhcpkit`, `tftpkit` and `httpkit` siblings | `docs/research/standards-and-corpus-gaps.md` already names `dhcpkit` and `httpkit` as users of the sources; no extraction was started |
| D12 | Move the tftp file code (`DirFiles`, `resolve_under`) out of the sans-I/O crate into `pxeserve` | Done by `fsmove`: both live in `pxeserve/src/files.rs`, the allowlist entries are gone and `boot.hostile.noio` is `[ok]` |
| D13 | The 4011 and ARP broadcast question | `std` cannot install an ARP entry, so an OFFER or ACK for a client with `ciaddr` 0 is sent to 255.255.255.255 on the client port instead of unicast to `yiaddr`; whether real firmware accepts that when it did not set the broadcast flag is unverified (`docs/sweeps/full-dhcp.md`). **Resolution note 2026-12-15 (`gen1fix`):** the Hyper-V Generation 1 legacy ROM accepted a broadcast OFFER and ACK (255.255.255.255:68, flags 0x8000) and booted, and so did the Generation 2 UEFI firmware; both set the broadcast flag in DISCOVER and REQUEST, so the case of a client that does not set it is still unverified |
| D14 | The DHCPv6 multicast interface setting | Done by `v6iface`: the configuration takes an interface index, DHCPv6 joins `ff02::1:2` and a link-local bind takes it as scope id. Not tried against a real client |
| D15 | Option 77 (iPXE user class) logic | Done by `ipxe77`: a user class option 77 decoder, `ipxe_script` selection in the DHCPv4 core and the `pxeserve` configuration. Not tried against a real iPXE; the runbook and the hyperward contract may still carry the older advice to serve a non-chaining loader |
| D16 | Handle Ctrl-C and other operating-system signals | Not built: `std` has no signal API and `unsafe` is forbidden, so it needs a dependency or an exception to the lint table. `quit` on standard input and `PXESERVE_STOP_FILE` are the clean stops. The choice is the owner's; the `srv.shutdown` row's "second signal" is implemented for the second `quit` line only |

### Known stale text

(as of recon2) `docs/running.md` said IPv6 bind addresses get no DHCPv6 responder. It no longer does: it describes the
responder and the `interface` setting added by `v6iface`.

### Gates

`cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, `cargo test` and `cargo doc --no-deps` were run in the
`recon2` worktree after the edits; results are in the commit report. Fuzz targets, the Hyper-V runbook, the capture script
and every real-network behaviour were not run.

## 2026-12-14: nbp (hv.nbp)

First-party test boot programs, written in this workspace with no third-party loader or code, built reproducibly in WSL
(GNU binutils 2.47, gcc 16.2.1 for the UEFI one) and tested under the installed QEMU 11.1.4. Nothing was downloaded and
nothing ran on Hyper-V.

- `nbp/bios` (121 bytes): entered at 0:7C00, prints `PXEKIT-NBP-BIOS-OK` through INT 10h and COM1, then `cli; hlt`.
  SHA-256 `305f21b5cb1f1676de488e5f647db2afb593a5be8024d9381ffbfe29ecee4227` (two builds identical). QEMU's PXE ROM
  loaded it over TFTP and the marker was read from the serial capture and from text video memory. Changing the marker
  in the source made the test fail.
- `nbp/uefi` (1536 bytes, PE32+ written by `build.py`): prints `PXEKIT-NBP-UEFI-OK` to COM1 and ConOut, then loops on
  `Stall`. SHA-256 `77a9f0061844dd5fcd7ab4387322870d3c3c0a95b8754a5213a8ad31d30426f5` (two builds identical). Run as
  `/EFI/BOOT/BOOTX64.EFI` from a FAT drive under OVMF: the marker appears and the image does not fall through to another
  boot option. **Not a network test.** The installed OVMF has no MNP, IP4, UDP4, DHCP4, PxeBc or HttpBoot drivers, so
  UEFI PXE over TFTP and UEFI HTTP Boot were not tested at all; QEMU user networking also cannot send option 60 or a boot
  URI. `test.sh pxe` is written and fails here, as expected.
- Not known: whether Hyper-V's Generation 1 legacy ROM accepts a flat 121-byte image, whether Generation 2 firmware
  accepts the minimal PE headers (Secure Boot off; the image is unsigned), and what the guest's COM1 shows, if
  anything. Hashes hold only for the recorded toolchain.
- `ROADMAP.md` `hv.nbp` is `[ok]` on `crates/pxekit/tests/nbp_sources.rs` (sources, markers, recorded hashes, no
  committed binary) plus the manual QEMU scripts. Merged with `src.recheck` and `http.target.map`; the count is 67 of 83.

## 2026-12-15: Gen 2 HTTP Boot, measured negative (run 8)

Hyper-V Generation 2 guest, Secure Boot off, NIC first in the boot order, `pxeserve --log-packets --pxe-vendor-option` with
`--http-boot-url 16=http://192.168.77.1:8080/pxekit-nbp-uefi.efi` and `--arch 7=pxekit-nbp-uefi.efi`. The firmware's DISCOVER
and REQUEST carried only `PXEClient:Arch:00007:UNDI:003000` (options 53, 57, 55, 97, 94, 93, 60): no `HTTPClient` class, no
architecture 16. `pxeserve` logged no HTTP request, and the guest booted `pxekit-nbp-uefi.efi` over the TFTP fallback, as in
run 7. So `hv.gen2.http` stays `[open]` with this recorded as a measured negative; whether another firmware setting turns on
UEFI HTTP Boot in Hyper-V is unknown. The run folder (`pxelab-run8`) is outside the repository.

## 2026-12-16: simulated clients from the real fixtures (srv.simclient)

`crates/pxeserve/tests/simclient_fixtures.rs`: BIOS PXE and UEFI PXE clients built from `fixtures/hyperv/gen1-legacy-pxe.fixture` and `gen2-pxe.fixture` run DISCOVER, OFFER, REQUEST, ACK and the TFTP download (tsize probe, abort, blksize read, windowsize 4 for Gen 2) against a running `pxeserve` in the normal test run, comparing every reply with the real run's. The TFTP requests are reconstructed (not logged by the runs). A negative test shows the same client against a server without `--pxe-vendor-option` seeing no option 43 and reporting it. A synthetic UEFI HTTP Boot client (real Gen 2 DHCP with options 60/93 swapped) fetches the file in full DHCP mode. Broken once and reverted: option 43 switched off in `pxekit-dhcp` made the BIOS and UEFI tests fail; serving one octet less made all three download tests fail. `srv.simclient` stays `[open]`: HTTP Boot has no capture. No row changed; counts unchanged.

