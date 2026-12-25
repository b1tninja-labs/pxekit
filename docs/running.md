# Running pxeserve

Status: written 2026-12-05 from the source of `crates/pxeserve/src/{cli,config,main}.rs` and `server.rs`. The command line, the JSON lines and the exit codes are exercised by `crates/pxeserve/tests/cli_binary.rs` on loopback. Lab runs of 2026-12-15 booted Hyper-V Generation 1 (BIOS PXE) and Generation 2 (UEFI PXE) guests from `pxeserve` (`docs/hyperv-runbook.md`, section 2); UEFI HTTP Boot and IPv6 have not booted on Hyper-V. One BIOS PXE client under QEMU was also served (`docs/research/qemu-capture-notes.md`). No firewall command below was executed by this repository: the firewall sections are things the operator does. The contract for a calling program is `docs/hyperward-contract.md`; the lab procedure is `docs/hyperv-runbook.md`.

`pxeserve` is a lab server. It binds only the addresses it is told to, defaults to ProxyDHCP, and does nothing until the whole configuration has been validated.

## Build and run

Clone `dhcpkit`, `tftpkit` and `httpkit` beside `pxekit` first (`README.md`), then from the `pxekit` directory:

    cargo build -p pxeserve --release
    target\release\pxeserve.exe --bind 192.168.77.1 --root D:\lab\root --arch 0=undionly.kpxe --arch 7=snponly.efi

At least `--bind` and `--root` are needed. Nothing is bound unless named: with no `--bind` the server refuses to start (exit 2). Validate a command line without opening a socket by adding `--print-config`.

## Flags

| Flag | Meaning |
|---|---|
| `--bind IP` | Interface address to bind; repeatable. A name is not accepted, only an IP. |
| `--relay IP` | Source address of a DHCP (IPv4) or DHCPv6 relay agent to answer; repeatable (file: `relay = IP`). None by default. See "Relays, and clients that have no address yet". |
| `--interface N` | IPv6 interface index (`ifIndex`, a non-zero number, not a name). With it the DHCPv6 responder joins `ff02::1:2` on that interface and a link-local (`fe80::/10`) `--bind` is bound with it as scope id. Needs a specific IPv6 `--bind`; a link-local bind without it is an error naming `interface`. See the IPv6 section below. |
| `--allow-wildcard` | Permit `0.0.0.0` or `::` as a bind address. A wildcard bind gets TFTP and HTTP but no DHCP responder (the responder must know which address to advertise). Not allowed with full DHCP. |
| `--broadcast-listen` | Linux only: also receive DHCP sent to 255.255.255.255 (see "DHCP broadcasts on Linux"). Off by default. Needs exactly one IPv4 `--bind`. No effect on Windows. |
| `--mode proxydhcp\|dhcp` | `proxydhcp` (default) never hands out addresses. `dhcp` answers as the DHCP server. |
| `--switch NAME` | Free text naming the switch or interface the lab runs on. Required for `--mode dhcp`; shown in the startup text and the JSON lines. |
| `--i-am-the-only-dhcp-server TEXT` | Required for `--mode dhcp`; `TEXT` must be exactly `no-other-dhcp-server-on-this-switch`. Read from the command line only, never accepted from a config file. |
| `--root DIR` | Directory to serve over TFTP and HTTP. Must exist; it is canonicalised. |
| `--log-file FILE` | Append the decision log here. Must be outside the root (a log inside the root would be downloadable). The parent directory must exist. |
| `--arch N=FILE` | TFTP boot file for DHCP client architecture `N` (option 93), relative to the root; the file must exist at start. Repeatable, `N` at most once. |
| `--http-boot-url N=URL` | URL to give an HTTP Boot client of architecture `N`. `http://` with an IP address as the host; a host name, user information, a fragment and `https://` are rejected (the same holds for `ipxe_script_url`). |
| `--boot-server N=IP` | Boot server (IPv4) that holds the `--arch N` file, when it is not this server (file: `[boot_server]`). None by default. See "A boot server for one architecture". |
| `--bootp-file FILE` | Answer plain BOOTP clients with this file, relative to the root (file: `bootp_file`). Off by default. See "BOOTP". |
| `--bootp-addresses` | Give a BOOTP client with no address one from the pool, with an infinite lease (file: `bootp_addresses = true`). Off by default; needs `--mode dhcp` and `--bootp-file`. |
| `--log-packets` | Diagnostic: for every DHCPv4 and DHCPv6 datagram received and every reply sent, and every TFTP datagram in either direction (RRQ, ACK, ERROR, anything unparseable), write a second log line (`kind=packet`) with the whole datagram as lowercase hex and a decoded summary (flags, broadcast bit, `giaddr`, `ciaddr`, message type, destination, option codes). File: `log_packets = true`. Off by default: the log then carries no payload. See "The log". |
| `--pxe-vendor-option` | Diagnostic, `--mode dhcp` only (an error otherwise): add option 43 carrying `PXE_DISCOVERY_CONTROL` (sub-option 6, value 8 "use the boot file", then the end sub-option 255) to the OFFER and ACK of a `PXEClient` that is given a boot file. Never added for `HTTPClient`. File: `pxe_vendor_option = true`. Off by default, so a full-DHCP reply is unchanged unless asked. A ProxyDHCP offer always carries it already. Observed 2026-12-15 on Hyper-V: the Generation 1 legacy ROM ("Hyper-V PXE Network Boot 09.14.2011") DECLINEd every ACK without this option (run 5) and booted with it (run 6); the Generation 2 UEFI PXE firmware (Secure Boot off) booted with it on, and no run without it exists, so whether Generation 2 needs it is untested. The default stays off. |
| `--limit KEY=VALUE` | Pass a limit through (see below). |
| `--dhcp-port`, `--dhcp-client-port`, `--tftp-port`, `--proxy-port`, `--http-port`, `--dhcp6-port` | Override 67, 68, 69, 4011 (UDP), 80 (TCP) and 547 (DHCPv6, UDP). Range 1 to 65535; the UDP ports must differ. Port 0 is not accepted. |
| `--config FILE` | Read settings from a file; flags win over the file. |
| `--print-config` | Validate everything (file, flags, limits, root, boot files), print the result as one JSON line `{"event":"config",...}` and exit 0. No socket is opened and no log file is created. |
| `--quiet` | Keep the startup text and the per-packet decision echo off standard error. Errors and the full-DHCP warning still go there. The `--log-file` is unaffected. |
| `-h`, `--help` | Print the usage text on standard output and exit 0. |

Each value-taking flag accepts `--name value` or `--name=value`. A repeated single-use flag, an unknown flag, a positional argument and an empty value are usage errors (exit 2).

## Config file

A hand-written `key = value` format with `[section]` headers (owner decision D8: no TOML dependency). Blank lines and lines starting with `#` or `;` are ignored; there are no inline comments (Windows paths may contain `#` and `;`), no quoting, and each key may appear once except `bind`.

    root = D:\lab\root
    log_file = D:\temp\pxe-runs\run1\pxeserve.log
    bind = 192.168.77.1
    mode = proxydhcp

    [ports]
    tftp = 69
    http = 8080

    [arch]
    0 = undionly.kpxe
    7 = snponly.efi

    [http_boot]
    16 = http://192.168.77.1:8080/snponly.efi

    [limits]
    max_tftp_transfers = 8

Top-level keys: `root`, `log_file`, `bind`, `relay`, `allow_wildcard`, `broadcast_listen`, `mode`, `switch`, `interface`, `bootp_file`, `bootp_addresses`, `log_packets`, `pxe_vendor_option`, `ipxe_script`, `ipxe_script_url` (the last two have no flag, see "Chainloading iPXE"). Sections: `ports` (`dhcp`, `dhcp_client`, `tftp`, `proxy`, `http`, `dhcp6`), `arch`, `boot_server`, `http_boot`, `limits`. An unknown key or section is an error that names it. Full DHCP cannot be switched on from a file.

Limits (all at least 1 except `rate_per_sec` and `unaddressed_per_sec`, at most 1 000 000): `max_tftp_transfers` (16), `max_http_connections` (32), `max_http_head_bytes` (8192), `idle_timeout_secs` (30), `total_transfer_secs` (300), `max_leases` (1024), `rate_burst` (20), `rate_per_sec` (10; 0 never refills), `rate_table_entries` (1024), `unaddressed_burst` (16), `unaddressed_per_sec` (1; 0 never refills), `max_tftp_transfers_per_ip` (4), `max_http_connections_per_ip` (4), `http_connection_secs` (600), `tftp_first_ack_secs` (5), `max_log_mib` (32).

What each time limit ends, and what the log says (`crates/pxeserve/tests/server_loopback.rs` makes each one fire with limits of tens of milliseconds): an HTTP connection with no bytes in either direction for `idle_timeout_secs` is closed (`idle timeout`); an HTTP request head still incomplete `idle_timeout_secs` after its first byte is answered `408 Request Timeout` and the connection closed (the log has `... -> 408` and `request head too slow`), which is what stops a client that sends one byte per interval, since every byte is progress for the idle rule. A connection with no request begun, new or kept alive, gets no 408: it is closed without an answer. Every HTTP response, the 408 and the 503 included, carries a `Date` header from the host's system clock (RFC 9110 section 6.6.1), so set that clock; none is sent while it reads before 1970. The 408 is closed in stages like any reply (below), so such a connection counts against the caps for up to one second more than `idle_timeout_secs`, and a client that is not reading gets one short attempt at the 408, not a second time limit; a TFTP transfer that hears nothing from its client for `idle_timeout_secs` is cancelled and the client gets an ERROR (`cancelled: idle timeout`); a TFTP transfer older than `total_transfer_secs` is cancelled even while the client keeps acknowledging (`cancelled: total transfer time exceeded`). A cancelled transfer or a closed connection returns its slot to the cap at once. `total_transfer_secs` also bounds the time spent writing one HTTP response batch.

One peer cannot take the whole server. `max_tftp_transfers_per_ip` and `max_http_connections_per_ip` cap what one source address holds at a time (TFTP answers `server busy`, HTTP answers 503; the log says `... for this address`); several guests behind one address share that cap. An HTTP connection older than `http_connection_secs` is closed however busy it is (`connection lifetime exceeded`), so raise it if a single download over a slow link takes longer. A connection the client resets is closed at once (`connection reset by peer`). When the server ends a connection after a reply (an error, a 408, `Connection: close`, or `http_connection_secs`), it closes its sending side first and discards what the client still sends for at most one second or 64 KiB, so that a reset does not destroy the reply; the connection counts against the caps until then. The 503 for a connection over a cap is closed the same way, by at most 8 threads for each HTTP listener, at most 2 of them for one source address; a connection over that is closed at once, with no 503. Until the client of a TFTP transfer has acknowledged something, its source address may be forged: the first packet (OACK or block 1) is sent at most twice, the second time after half of `tftp_first_ack_secs` at the latest, and the transfer is then dropped within `tftp_first_ack_secs` whatever `timeout` option it asked for (`no acknowledgement from peer`). The usual retries apply after the first acknowledgement.

## What is bound

For each `--bind` address the server binds: UDP DHCP (67) on a specific IPv4 address, UDP 4011 (ProxyDHCP mode only), UDP TFTP (69) and TCP HTTP (80). The client port 68 is a destination for replies, not a listener. A bind failure on any one stops the start: every socket is bound before any thread starts, so a failed start leaves nothing running.

A specific IPv6 bind address gets TFTP, HTTP and a stateless DHCPv6 boot-options responder on UDP 547 (`docs/dhcp6-wire.md`); a wildcard `::` gets TFTP and HTTP only. DHCP replies that the core would address to the offered address are sent as broadcasts, because `std` cannot install the ARP entry a unicast needs.

On Windows the UDP sockets are polled without blocking, not read with a timeout: a socket whose timed receive has expired can lose a later datagram there, which the server would never see (`crates/pxeserve/src/udp.rs`). An idle server therefore wakes a few hundred times a second for each UDP socket.

## DHCP broadcasts on Linux

A DISCOVER is sent to 255.255.255.255. Windows delivers it to the socket bound to your `--bind` address; Linux does not, so on Linux neither full DHCP nor the ProxyDHCP responder on port 67 hears it unless you give `--broadcast-listen` (file: `broadcast_listen = true`). Without it a startup note says so.

With it, a second, receive-only socket is bound to 255.255.255.255 on the DHCP port. This is wider than `--bind`:

- It receives from **every** interface of the host. `std` cannot tie a socket to an interface. A warning is printed at start, also with `--quiet`. The `ready` line lists the socket under `bound.dhcp_broadcast`.
- Replies leave only by the interface that has the `--bind` address. The socket takes only messages with `ciaddr` and `giaddr` zero, so every reply to them is a broadcast, which Linux sends by the interface of the address it is sent from, whatever the default route is.
- A client on another network is still read and logged. It gets no reply on its own network, but the reply is broadcast on yours, and in full DHCP mode each new hardware address holds a pool address for 60 seconds. On a host with other networks, firewall UDP 67 on them.
- A broadcast REQUEST from a rebinding client (`ciaddr` set, RFC 2131 4.3.2) is dropped. Renewal by unicast is answered as before.
- It needs exactly one IPv4 `bind`, and a second program already on 255.255.255.255 or 0.0.0.0 port 67 stops the start.

## IPv6: interface index, multicast and link-local binds

A real DHCPv6 client sends to the link-scoped group `ff02::1:2`, All_DHCP_Relay_Agents_and_Servers (RFC 9915 sections 5 and 7.1), on UDP port 547 (section 7.2). Joining a group needs an interface index, and `std` has no way to look one up by name, so the operator supplies the number:

    interface = 12            (config file)
    --interface 12            (command line)

Find it, as text to run yourself (not run by this repository):

    Get-NetAdapter | Select Name,ifIndex    (Windows)
    ip link                                 (Linux: the number that starts each entry)

Rules, all checked before a socket opens: the value is a non-zero 32-bit number; it needs at least one specific IPv6 `bind` address (not `::`, not IPv4), since the index is used for IPv6 only; a link-local `bind` (`fe80::/10`) needs it, and without it the error names the key `interface`. With it, each specific IPv6 bind address's DHCPv6 socket joins `ff02::1:2` on that index, and a link-local address is bound with the index as its scope id (TFTP and HTTP too). A join the host refuses stops the start (exit 3) with a message naming `interface`. Without `interface` nothing is joined, only unicast DHCPv6 is heard, and a startup note says so.

A link-local bind makes the generated `tftp://[fe80::...]/file` boot URL unusable for a client (no zone), so the startup note suggests `[http_boot]` URLs or a ULA or global address as well. Reception on a real Hyper-V switch is **unverified**.

On Windows a socket bound to a unicast address hears the group it joined. On Linux it does not, so other than on Windows `pxeserve` adds a receive socket bound to `ff02::1:2` on the interface and replies from the unicast socket. There is one such socket per port: with several IPv6 `bind` addresses the first that is neither link-local nor loopback answers requests to the group (else the first link-local one), and a startup note names it. A program already holding UDP 547 on `::` or on the group stops the start (exit 3). This was tried on Linux, not on macOS or a BSD.

## A boot server for one architecture

By default every boot file is served by `pxeserve`, and a PXE client is told the bind address as its boot server. `--boot-server N=IP` (file section `[boot_server]`, `N = IP`) names another TFTP server for the file of architecture `N`: a PXE client of that architecture gets `IP` in `siaddr` and option 66, and the `--arch N` name in option 67. The DHCP server identifier stays the bind address.

    [arch]
    7 = snponly.efi

    [boot_server]
    7 = 192.168.77.9

Every `boot_server` entry needs an `arch` entry with the same number. The file name keeps the same rule (relative, no `..`), but it need not exist under the root, since the other server holds it; `pxeserve` cannot check that it does. When `IP` is one of the `bind` addresses the file must exist as usual. The entry changes nothing for HTTP Boot (an `http_boot` URL names its own host) or for the iPXE script. A DHCPv6 client gets no generated `tftp://` URL for that architecture, because the boot server is an IPv4 address; an `http_boot` URL for it is still given. No other boot server was tried against this.

## BOOTP

A request without DHCP option 53 is from a BOOTP client, and by default it is not answered. `--bootp-file FILE` answers it with that one file (BOOTP states no architecture, so the `arch` table is not used), the bind address in `siaddr`, and no DHCP message type. The file must exist under the root and its name is at most 127 octets. Only a client that already has an address (`ciaddr`) is answered, in either mode, unless `--bootp-addresses` is also given. That needs full DHCP mode, and gives a client with no address one from the pool with an **infinite lease** (RFC 1534 section 2, which also has this off by default): the address is not freed while the server runs. Those requests spend from the same `unaddressed_burst` bucket as DISCOVERs, whatever their source. A request that names a server (`sname`) or another file is discarded. The relay rule below applies to BOOTP too. No real BOOTP client has been tried.

## Relays, and clients that have no address yet

**Relays.** A DHCPv4 request with a non-zero `giaddr` asks for the reply to be sent to port 67 of the address in `giaddr` (RFC 2131 section 4.1), and any host can put any address there. Such a request is therefore dropped (`giaddr set and the source is not a configured relay`) unless its UDP source address is listed with `--relay IP` or `relay = IP`; the list is empty by default, and it applies to the ProxyDHCP responder too. List the address the relay **sends from**, which need not be the one it writes in `giaddr`. A listed relay is trusted to name any `giaddr`, and a UDP source address can be forged by a host that is able to spoof, so list only relays you run. All requests from one relay share one per-peer rate bucket. The server identifier is still the bind address, and in full DHCP mode the pool is still the one beside it, whatever subnet the relay is on.

**Clients without an address.** Their per-peer rate bucket is keyed by hardware address, which the sender chooses, so a new one each time would get a new bucket. In full DHCP mode, on top of it, one bucket of `unaddressed_burst` tokens, refilled at `unaddressed_per_sec`, is shared by all DISCOVERs (whatever their source), and a second one of the same size by all other requests from 0.0.0.0; a request over it is dropped (`rate limited: all clients without an address`). ProxyDHCP has no pool to protect, so only the per-peer limit applies there. With the defaults (16, 1 per second) and the 60 second offer hold, unclaimed offers never number more than 76, fewer than the 80 to 100 addresses of the derived pool. Two limits remain. During a flood, real clients compete for the same tokens, so they boot slowly or not at all until it stops. And an attacker that completes the exchange turns offers into one-hour leases, one per token, so a patient one can still fill the pool; this bounds the rate, it does not authenticate anybody. To boot many machines at once, raise both values, for example `--limit unaddressed_burst=200`.

**DHCPv6 relays.** A Relay-forward is dropped (`Relay-forward and the source is not a configured relay`) unless its UDP source address is listed, the same `--relay IP` or `relay = IP` with an IPv6 address. From a listed relay it is answered in matching Relay-reply messages sent to port 547 of that address (RFC 9915 section 7.2). The relay must be able to reach a specific IPv6 `bind` address (or `ff02::1:2` on the `--interface` link); `pxeserve` joins no other multicast group. All requests from one relay share one rate bucket. The boot URL still names the bind address. This was tried on loopback only, not with a real relay agent.

## ProxyDHCP versus full DHCP, and the guard

Default is ProxyDHCP. The server answers PXE clients' DISCOVER with an offer that carries only boot information, and answers the follow-up request on port 4011. The address must come from a real DHCP server on the same segment. If no other DHCP server exists on the segment, a ProxyDHCP-only server leaves the guest with no address and the boot fails.

Full DHCP (`--mode dhcp`) makes `pxeserve` hand out leases. A second DHCP server on the same segment makes clients receive conflicting leases and can break the network, so three things are required, and each is checked before any socket opens:

1. `--mode dhcp`;
2. `--switch NAME`, naming the switch or interface;
3. `--i-am-the-only-dhcp-server no-other-dhcp-server-on-this-switch`, exactly.

No wildcard bind is allowed in this mode. When active, a `*** WARNING: FULL DHCP MODE ***` block is printed to standard error and the `mode` field of every JSON line says `dhcp`. The address pool is derived from the bind address, not configurable from the command line: the /24 containing the bind address, host numbers 100 to 199 (or 20 to 99 when the server's own host number is in 100 to 199), no router and no DNS, one-hour leases. Use it on a dedicated Internal or Private Hyper-V switch only, never an External switch on a shared network, and never the Default Switch (see `docs/hyperv-runbook.md`).

## Chainloading iPXE

A client that was itself chainloaded into iPXE would receive its architecture's boot file again and loop. Two optional
top-level keys break the loop:

    ipxe_script = chain.ipxe                      # a file under root; must exist; sent over TFTP
    ipxe_script_url = http://192.168.50.1/chain.ipxe   # sent to UEFI HTTP Boot clients

A request whose user class (option 77) is exactly `iPXE` (case-sensitive) gets the script instead of the
per-architecture file; any other request, and any class without a configured target, is unchanged. The option is decoded
as RFC 3004 length-prefixed instances, and a value that is not laid out that way is read as one plain class, because
iPXE sends the bare string (`ipxe.org/cfg/user-class` and the iPXE v2.0.0 source, read 2026-12-14, `docs/sources.md`). The iPXE ROM in
QEMU was seen sending option 77 `iPXE` (`docs/research/qemu-capture-notes.md`), but that run set no script, so no real
iPXE has been handed one.

## Stopping

Two clean ways, plus the process kill:

- **`quit` on standard input.** A line `q`, `quit`, `stop` or `exit` (surrounding whitespace ignored) requests a clean shutdown: transfers are aborted, sockets closed, the log flushed, threads joined (5 second deadline; stragglers are detached and counted). A second such line while shutting down exits at once with code 1 and no `stopped` line. End of file on standard input does **not** stop the server, so a caller that closes the pipe has not stopped it.
- **The stop file.** If the environment variable `PXESERVE_STOP_FILE` names a path, the server polls it every quarter second and shuts down cleanly when the file appears. If the file already exists at start, the server refuses to start (exit 2) rather than stop at once; remove it first. The `ready` line reports the path as `stop_file`.
- **Process kill** (`Stop-Process`, `taskkill`, Ctrl-C). Sockets are released by the operating system; the log loses at most a quarter second because the log is flushed every 250 ms. No `stopped` line is written.

Why there is no Ctrl-C handler: the Rust standard library has no signal API, installing a console control handler needs either a crate or `unsafe`, and this workspace forbids `unsafe` (`unsafe_code = "forbid"` in `Cargo.toml`) and takes no dependency for this. The console's default action ends the process. The two clean methods exist so that a program (not a person at a console) can ask for a graceful stop; the roadmap row `srv.shutdown` wanted "a second signal exits immediately", which is implemented for the second `quit` line only. Whether to add a signal handler (a dependency such as a console-control crate, or lifting the `unsafe` ban for one module) is the owner's decision (D16 in `docs/progress.md`); nothing here makes it. The stop file is polled, so it needs no handler: `a_stop_aborts_a_transfer_in_flight_tells_its_client_and_leaves_the_log_complete` creates it while a transfer is open and checks `stopped` with `reason` `stop_file`, nothing detached, the client's ERROR and the decision line in the log file.

## Output

Standard output carries JSON lines only (see `docs/hyperward-contract.md`): `config` (from `--print-config`), `ready`, `stopped`, `error`. `config` lists the configured ports (with `dhcp6`), `broadcast_listen`, `relays`, `arch`, `boot_server`, `bootp_file` and `bootp_addresses`; `ready` lists the sockets actually bound (with `dhcp6` and `dhcp_broadcast`). Standard error carries the human text: the plan, notes (for example a bind address that got no DHCP responder), the full-DHCP warning and one decision line per packet, unless `--quiet`. A caller that pipes standard error must drain it, or the process blocks when the pipe fills; redirect it to a file or pass `--quiet`. `--help` is the only non-JSON output on standard output.

Exit codes: 0 clean stop (or `--print-config`, or `--help`); 1 forced exit by a second stop request; 2 usage or configuration error, an unopenable log, or a stale stop file; 3 a socket could not be bound.

## The log

One line per packet decision, `key=value` pairs: `ts`, `proto` (`dhcp`, `proxydhcp`, `dhcp6`, `tftp`, `http`), `peer`, `mac`, `xid`, `class`, `arch`, `decision` (`offered`, `served`, `refused`, `dropped`), `reason`. Client-controlled strings are sanitised so a client cannot forge a second line. No payload is logged unless `--log-packets` is given. A repeated `dropped` line (same protocol, source address without the port, hardware address and reason) is written once and then counted for a second; the count follows in one line whose reason starts `N more dropped:`. At most 256 kinds are tracked, and drops beyond that are counted per protocol as `from other sources`, so no drop goes uncounted. When the `--log-file` would pass `max_log_mib` it is renamed to `<name>.1` (replacing the previous one) and started again; if it cannot be renamed it ends with a `log full` line and nothing more is written. This is where the values a guest really sent (option 60 class, option 93 architecture) are read; the boot-file table is keyed on option 93 and a client whose architecture has no entry is dropped with a logged reason, never given a default image.

`--log-packets` (file key `log_packets`) adds a second kind of line, `kind=packet`, for every DHCP datagram received and every reply sent: `ts`, `kind=packet`, `proto`, `peer`, `dir` (`in` or `out`), `len`, `captured` (at most 2048 bytes), a decoded `summary` and, last, `hex=` with the whole UDP payload as lowercase hex (only `0-9a-f`, so it cannot carry a control character). For a DHCPv4 request the summary gives `op`, `type`, the whole `flags` field, `broadcast=1|0` for its broadcast bit, `giaddr`, `ciaddr` and the option codes; for a reply the type, the destination it was sent to, `flags`, `yiaddr`, `siaddr`, `giaddr` and the option codes. The hex is the evidence of what a guest ROM was really sent: paste one into a decoder to see option 43 and the rest. The hex can hold client identifiers, so the log stays outside the root. Example:

    ts=2026-12-15T10:00:00.001Z kind=packet proto=dhcp peer="0.0.0.0:68" dir=in len=300 captured=300 summary="request op=1 type=DISCOVER flags=0x8000 broadcast=1 giaddr=0.0.0.0 ciaddr=0.0.0.0 opts=53,55,57,60,93,94,97" hex=0101060000001234...
    ts=2026-12-15T10:00:00.002Z kind=packet proto=dhcp peer="0.0.0.0:68" dir=out len=310 captured=310 summary="reply op=2 type=OFFER dst=255.255.255.255:68 flags=0x8000 yiaddr=192.168.77.100 siaddr=192.168.77.1 giaddr=0.0.0.0 opts=53,54,51,58,59,1,66,67,60,93,43" hex=0201060000001234...

TFTP is logged the same way, in both directions, so the requests a firmware really sends are on record (until 2026-12-16 only the server's OACK and DATA were, which is why the two Hyper-V fixtures hold reconstructed requests). `dir=in` lines are the client's datagrams, with `peer` the address they came from; the summary names the opcode and, for a request, the mode, the options with their values and the file name (`rrq mode=octet opts=tsize=0,blksize=1456 file=boot.bin`, `opts=-` when there are none); for an acknowledgement the block, for an ERROR the code and message, for a datagram that does not decode `malformed opcode=N (reason)`. The log volume is capped per transfer: the first 8 acknowledgements from the transfer's peer are logged, the rest are only counted, and when the transfer ends one line with an empty `hex=` says how many were held back (`len=0 captured=0 summary="ack suppressed 6 more (first 8 logged, last block=13)"`). Datagrams that are not such an acknowledgement (ERRORs, malformed datagrams, strays from another address) are capped at 64 per transfer with a line `other datagrams suppressed N more (first 64 logged)`. A request that is turned away before a transfer starts has its `dir=in` line beside its decision line, as for DHCP. Without `--log-packets` none of this is written and the log is unchanged.

    ts=2026-12-16T10:00:01.000Z kind=packet proto=tftp peer="192.168.77.100:2070" dir=in len=40 captured=40 summary="rrq mode=octet opts=blksize=1456 file=pxekit-nbp-bios.bin" hex=0001...

## Windows firewall

pxeserve does not create, change or remove firewall rules, and neither does this repository. Windows Defender Firewall can drop the lab's inbound traffic, and a bind that the firewall or security software refuses reports `permission denied` with that hint. The operator decides whether to add rules and runs the commands themselves, from an elevated PowerShell. The commands below are shown as text. **None of them was run, and none was checked against Microsoft's pages** (the research note records the `New-NetFirewallRule` pages as not fetched); read each parameter against `Get-Help New-NetFirewallRule` before use.

Needed inbound, to the lab interface address only:

| Port | Protocol | Why |
|---|---|---|
| 67 | UDP | DHCP DISCOVER and REQUEST from the guest |
| 68 | UDP | replies go to the client port; usually not needed inbound on the server |
| 69 | UDP | the first TFTP request |
| 4011 | UDP | ProxyDHCP boot-server request |
| the `--http-port` value | TCP | HTTP Boot and file downloads |

TFTP data is not on port 69: each transfer uses its own ephemeral UDP port on the server, and the guest's acknowledgements arrive there. A rule that opens only UDP 69 therefore does not cover transfers; allow the program instead (below) or accept that TFTP will stall at the first block. Whether Windows' stateful inspection permits the reply flow without such a rule is **unverified**.

Example rules, scoped to the program and the lab address, as PowerShell text (replace the paths and the address; `-Profile Any` because a new Hyper-V internal adapter often lands in the Public profile, which is unconfirmed):

    New-NetFirewallRule -DisplayName "pxekit-pxeserve-in" -Direction Inbound -Action Allow `
      -Program "C:\path\to\pxekit\target\release\pxeserve.exe" -Protocol UDP `
      -LocalAddress 192.168.77.1 -LocalPort 67,69,4011 -Profile Any
    New-NetFirewallRule -DisplayName "pxekit-pxeserve-http-in" -Direction Inbound -Action Allow `
      -Program "C:\path\to\pxekit\target\release\pxeserve.exe" -Protocol TCP `
      -LocalAddress 192.168.77.1 -LocalPort 8080 -Profile Any

The same as `netsh`, as text only:

    netsh advfirewall firewall add rule name="pxekit-pxeserve-in" dir=in action=allow program="C:\path\to\pxekit\target\release\pxeserve.exe" protocol=UDP localip=192.168.77.1 localport=67,69,4011

Remove them when the lab is done:

    Remove-NetFirewallRule -DisplayName "pxekit-pxeserve-in","pxekit-pxeserve-http-in"
    netsh advfirewall firewall delete rule name="pxekit-pxeserve-in"

Name the rules `pxekit-*` so a teardown can find them, keep them scoped to the lab address, and remove them afterwards. Whether a rule that names the program covers the ephemeral TFTP data sockets is the reason for naming the program; that is the expected behaviour but **unverified** here.

## Things that make a bind fail

- Another program holds the port: the Windows DHCP Server role, Internet Connection Sharing (reported, unconfirmed, to be what Hyper-V's Default Switch uses), another TFTP server, or a second pxeserve. The message names the service, protocol, address and port, and the exit code is 3.
- The address is not assigned to any interface on this machine (for a Hyper-V Internal switch, the host's `vEthernet (name)` adapter must have the address before the server starts).
- Permission denied: an elevated prompt may be needed, or the port is reserved. Whether binding 67 and 69 needs elevation on Windows was not tested.

## Tests that need no network

`cargo test -p pxeserve` runs the simulated BIOS PXE, UEFI PXE and UEFI HTTP Boot clients (`docs/simclient.md`) against a real server on loopback with OS-chosen ports, and `crates/pxeserve/tests/cli_binary.rs` runs the built binary. Neither opens UDP 67 or 68.
