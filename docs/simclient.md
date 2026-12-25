# Simulated boot clients

Status: built 2026-12-05 as `pxeserve::simclient` (std only, `crates/pxeserve/src/simclient.rs`), tested by `crates/pxeserve/tests/simclient.rs`. ROADMAP rows `srv.simclient` and `srv.transport` stay `[open]` with a "partial" note; see "Why the rows are not flipped".

## What exists

Three clients, each a `SimClient` built from a `Profile`:

| Client | Profile | Option 60 | Option 93 | Flow |
|---|---|---|---|---|
| BIOS PXE | `Profile::bios()` | `PXEClient:Arch:00000:UNDI:002001` | 0 | DISCOVER, `ProxyDHCP` OFFER, REQUEST to the boot-server socket (4011 by default), ACK with the boot file, TFTP read |
| UEFI x64 PXE | `Profile::uefi_x64()` | `PXEClient:Arch:00007:UNDI:003000` | 7 | the same |
| UEFI HTTP Boot | `Profile::uefi_http()` | `HTTPClient:Arch:00016:UNDI:003000` | 16 | DISCOVER, OFFER carrying the URL, HTTP GET of the URL's path |

The architecture numbers are the `pxekit_dhcp::pxe::Arch` constants, which follow the IANA Processor Architecture Types registry (read raw 2026-12-05): 7 is x64 UEFI and 16 is x64 UEFI HTTP, not the RFC 4578 table that erratum 4624 corrects.

Each client records an `Exchange`: every packet it sends or receives, with protocol (`dhcp4`, `tftp`, `http`), direction, time, addresses and bytes. `Exchange::to_fixture` turns it into a `pxekit-fixtures` `Fixture` with provenance `synthetic` (every capture field `none`, first `source:` line in capitals), `to_fixture_text` writes the text, and `write_fixture` writes a file. A transcript can be diffed against `fixtures/synthetic/`.

## Using them

Bind the client before the server: the server sends replies to `config.ports.dhcp_client`, so that port must be the client's socket.

```rust
let mut client = SimClient::uefi_x64()?;
let mut config = /* ports.* = 0, binds = [127.0.0.1] */;
config.ports.dhcp_client = client.dhcp_client_port();
let server = Server::start(&config, log, limits)?;
let targets = Targets::from_addrs(server.addrs()).unwrap();
let booted = client.boot(&targets)?;      // bytes, boot file, OFFER and ACK
let fixture_text = client.exchange().to_fixture_text("my-run", "what this run was")?;
```

`SimClient::discover` and `SimClient::boot_server_request` are public for tests that want one step. `with_tftp_blksize` negotiates a block size; `with_timeout` shortens the wait for a silent server (the unknown-architecture case).

## What the tests prove

- **The three flows run end to end** against a real `Server` on loopback with OS-chosen ports, and the downloaded bytes equal the served file. The boot files are 5123 bytes (11 TFTP blocks of 512, the last short), 3089 bytes (4 blocks at a negotiated 1024) and 40 000 bytes over HTTP (several reads, with a matching `Content-Length`).
- **The server's log shows the decisions** (`OFFER` with the boot file and the architecture, the `ProxyDHCP` `ACK`, `tftp ... served`, `http ... served`).
- **An architecture with no boot file gets silence**, logged as a drop with "no boot file for this architecture"; no default image is offered.
- **A boot file missing from the root** gives TFTP error 1 (and HTTP 404), never an empty success.
- **A boot file name that escapes the root** is rejected by `RawConfig::validate` before a `Config` (hence any socket) exists. A name forced past validation by building a `Config` by hand is refused by the TFTP sandbox and the secret file never reaches the wire. This second test is defence in depth: four separate checks in `tftpkit` must all be broken before it fails.
- **A transcript round-trips** through `pxekit-fixtures`: written, parsed, equal to the in-memory fixture, packet for packet.

Each of these was broken once (see the commit message) and the test failed.

## What they do not prove

- **Nothing about real Hyper-V.** The clients of `simclient.rs` are not built from the captures in `fixtures/hyperv/` (Generation 1 and Generation 2 PXE; `hv.fixtures` stays open for HTTP Boot). Every MAC (`02:50:58:00:00:nn`), UUID (a counting pattern), UNDI version, option order and parameter request list is a placeholder written from the specifications. A transcript must never be filed under `fixtures/hyperv/` or cited as what a guest sends (`hv.arch-observed`). The REQUEST to the boot-server socket, the option 43 boot item, the Intel minimum request list for options 128 to 135 and the HTTP Boot class identifier are built from `docs/research/intel-pxe-spec-notes.md` and the encoders, and have not been compared with a firmware.
- **No firmware behaviour**: no retransmission timing, no block size or `tsize` probing that real firmware does, no HEAD before GET, no `User-Agent`.
- **Loopback concessions.** The client sends `ciaddr` 127.0.0.1 so that the core unicasts its reply to the client's socket (a real client has no address and the server broadcasts), and TFTP and HTTP go to the ports the server actually bound rather than 69 and the URL's port.
- **HTTP Boot ends at the OFFER.** The lab server is `ProxyDHCP`, so there is no REQUEST and ACK to run for that client. HTTPS is refused by the server and not simulated.
- **No fake clock, no simulated transport.** The clients use real sockets and real time. Reply waits are bounded by a timeout and the tests poll the log, never sleep for a fixed time.
- **The fixture writer limits apply**: at most 1024 packets per exchange and 65 535 bytes per packet, so a transcript of a very large TFTP download cannot be written as a fixture (`to_fixture_text` returns the writer's error).

## Why the rows are not flipped

`srv.simclient` asks for clients "built from the captured fixtures". The clients of `simclient.rs` are built from the specifications. The BIOS PXE and UEFI PXE clients of `simclient_fixtures.rs` replay the real fixtures (below), but no HTTP Boot capture exists, so the row keeps `[open]` with the real tests listed after "partial".

`srv.transport` asks for a real transport and a simulated transport with a fake clock that drive the same cores. The real transport is exercised here and in `server_loopback.rs`; the simulated one is not built, so that row also stays `[open]`.

## Update 2026-12-16: clients built from the real fixtures

`crates/pxeserve/tests/simclient_fixtures.rs` adds a second harness that plays a captured fixture against a running `pxeserve` (full DHCP mode, lab pool, `--pxe-vendor-option`, OS-chosen loopback ports; the client socket is the server's client port). The real Gen 1 (BIOS PXE) and Gen 2 (UEFI PXE) DISCOVER and REQUEST are sent as captured; only `ciaddr` (127.0.0.1, so the reply is unicast) and, in the REQUEST, options 50 and 54 (taken from our OFFER, as a client does) are changed; `xid` and `chaddr` are not. The OFFER and ACK are compared with the real server's for message type, boot file and option 43. The TFTP requests were never logged by the real runs, so they are reconstructed from the real OACKs; every OACK and DATA the server sends must equal the real one byte for byte, and the downloaded file must equal the fixture's DATA payload. Without `--pxe-vendor-option` the client reports `OFFER: option 43: the real run had 06 01 08 ff, this server sent (nothing)`, the run-5 failure.

The HTTP Boot client in that file is **synthetic**: no HTTP Boot capture exists (Hyper-V Gen 2 did not attempt it, run 8), so it is the real Gen 2 DISCOVER and REQUEST with options 60 and 93 swapped for `HTTPClient` and 16, followed by a GET of the URL in the ACK. `srv.simclient` stays `[open]` because the row asks for clients built from captured fixtures and the third kind has no capture.

