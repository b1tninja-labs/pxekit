# The pxeserve contract for hyperward

Status: written 2026-12-05. This is the interface a calling program (`hyperward`, or a script in its lab tooling) can rely on when it starts `pxeserve` as a child process. It is enforced by `crates/pxeserve/tests/cli_binary.rs`, which runs the built binary. `pxeserve` has booted Hyper-V Generation 1 and Generation 2 PXE guests in lab runs (`docs/hyperv-runbook.md`, section 2), but no calling program such as `hyperward` has been shown to drive it through this contract. hyperward is a separate project that is not part of this repository. Its docs, as read on the author's machine (`docs/mcp.md`, `deployment.md` there), show it runs `vhdkit-cli.exe` as a child process under a job object; nothing in hyperward calls pxeserve yet, and how it would is for its owner to decide: this page says only what pxeserve guarantees.

Anything not listed here is not part of the contract. The human text on standard error, the order of keys inside a JSON object, and the wording of `message` can change; the keys, the `event` values, the exit codes and the stop methods are stable.

## Starting

    pxeserve.exe [--config FILE] --bind IP [--bind IP ...] --root DIR [flags]

Pass arguments as an argument vector, not through a shell. Arguments must be valid Unicode (otherwise exit 2). Environment: `PXESERVE_STOP_FILE` (optional, see "Stopping"). Working directory is irrelevant if every path is absolute. Standard input must be a pipe the caller keeps open for the life of the server if the caller wants to stop it with `quit`; end of file on it does **not** stop the server.

Preflight without sockets: add `--print-config`. It validates the same things a real start does (file, flags, limits, root, boot files, the full-DHCP guard) and prints one `config` line, exit 0, or one `error` line, exit 2. It opens no socket, creates no log file and does not look at the stop file.

## Standard output: JSON lines

Standard output carries nothing but JSON lines (UTF-8, `\n`, one object per line, no embedded raw newline: quote, backslash, control characters, DEL, U+2028 and U+2029 are escaped, so a hostile path or switch name cannot add a line). Every object has an `"event"` key. The one exception is `--help`, which prints text on standard output and exits 0.

Order of lines for a run: optionally nothing; then exactly one of `ready` or `error`; after `ready`, at most one `stopped`. A caller should wait for the first line.

### `config` (from `--print-config`)

    {"event":"config","mode":"dhcp","binds":["192.168.77.1"],"root":"\\\\?\\D:\\lab\\root","switch":"pxelab","ports":{"dhcp":67,"dhcp_client":68,"tftp":69,"proxy":4011,"http":8080,"dhcp6":547},"allow_wildcard":false,"broadcast_listen":false,"relays":[],"arch":{"0":"undionly.kpxe"},"boot_server":{},"bootp_file":null,"bootp_addresses":false,"log_packets":false,"pxe_vendor_option":false,"http_boot":{},"limits":{},"log_file":"D:\\temp\\pxe-runs\\r1\\pxeserve.log","stop_file":null}

`ports` are the configured numbers; `dhcp6` is the DHCPv6 port, listed whether or not there is an IPv6 bind to use it. `broadcast_listen` is the configured switch (boolean; it has an effect on Linux only). `relays` is the array of configured relay source addresses as IP strings, IPv4 or IPv6 (`--relay` and `relay =`), empty by default. `boot_server` maps an architecture number (as a string key) to the IPv4 boot server that holds its file (`--boot-server`), empty by default. `bootp_file` is the file name given to BOOTP clients, or `null` (the default: BOOTP is not answered), and `bootp_addresses` (boolean, default false) says whether a BOOTP client can be given a pool address. `log_packets` (boolean, default false; `--log-packets`, file key `log_packets`) says whether every DHCP datagram is logged as hex, see "Standard error and the log"; `pxe_vendor_option` (boolean, default false; `--pxe-vendor-option`, file key `pxe_vendor_option`) says whether a full-DHCP OFFER and ACK to a `PXEClient` carry option 43 with `PXE_DISCOVERY_CONTROL` "use the boot file", and is only accepted with `--mode dhcp`. `root` is the canonicalised path (on Windows it normally carries the `\\?\` prefix). `arch` maps an architecture number (as a string key) to the boot file name as given. `limits` echoes the `--limit` pairs, values as strings. `switch`, `log_file` and `stop_file` are strings or `null`.

### `ready`

Printed once, after every socket is bound and every service thread is started (a connection to the TCP port succeeds, and datagrams to the UDP ports are read).

    {"event":"ready","mode":"dhcp","binds":["192.168.77.1"],"root":"\\\\?\\D:\\lab\\root","switch":"pxelab","ports":{"dhcp":67,"dhcp_client":68,"tftp":69,"proxy":null,"http":8080,"dhcp6":null},"bound":{"dhcp":["192.168.77.1:67"],"dhcp_broadcast":[],"proxy":[],"tftp":["192.168.77.1:69"],"http":["192.168.77.1:8080"],"dhcp6":[]},"log_file":"D:\\temp\\pxe-runs\\r1\\pxeserve.log","stop_file":null,"pid":4242}

| Key | Type | Meaning |
|---|---|---|
| `mode` | `"proxydhcp"` or `"dhcp"` | the active DHCP mode |
| `binds` | array of IP strings | the addresses asked for |
| `root` | string | served directory, canonicalised |
| `switch` | string or null | the `--switch` text |
| `ports` | object | the ports actually bound, taken from the first bound address of each service: `dhcp`, `tftp`, `http` (numbers or `null` when nothing of that kind is bound, for example `dhcp` with only a wildcard bind), `proxy` (`null` in full DHCP mode), `dhcp6` (`null` without a specific IPv6 bind), and `dhcp_client` (the configured client port; it is a destination, not a listener) |
| `bound` | object of arrays | every bound socket address as `"ip:port"` (`[::1]:69` form for IPv6) per service: `dhcp`, `dhcp_broadcast`, `proxy`, `tftp`, `http`, `dhcp6`. `dhcp_broadcast` is the receive-only socket on `255.255.255.255` that `--broadcast-listen` adds on Linux (one more than `--bind` asked for); it is empty without that flag and on other systems |
| `log_file` | string or null | the decision log, if any |
| `stop_file` | string or null | the path of `PXESERVE_STOP_FILE` if set |
| `pid` | number | the process id |

Defaults when no port flag is given: UDP 67 (DHCP), 68 (client), 69 (TFTP), 4011 (ProxyDHCP), TCP 80 (HTTP) and UDP 547 (DHCPv6, on specific IPv6 binds; no flag, `[ports] dhcp6` only). A caller that must not collide with something on those can choose others (each flag takes 1 to 65535; 0 is rejected), then reads the `ports` key to confirm.

### `stopped`

Printed once after a clean shutdown and before exit 0.

    {"event":"stopped","reason":"stdin","joined":6,"detached":0,"elapsed_ms":258,"pid":4242,"exit":0}

`reason` is `"stdin"` or `"stop_file"`. `joined` is how many service threads exited; `detached` is how many were still running at the 5 second deadline and were left to end with the process (non-zero is worth recording; it is not a failure). A forced exit (second `quit`) or a kill writes no `stopped` line.

### `error`

Printed once on standard output (and the same message on standard error) just before a non-zero exit.

    {"event":"error","kind":"bind","message":"cannot bind DHCP on UDP 192.168.77.1:67: ...","exit":3}

`kind` is `usage` (bad command line), `config` (invalid configuration: the message names the key), `stop_file` (the stop file already exists), `log` (the log file cannot be opened) or `bind` (a socket could not be bound; the message names service, protocol, address and port and the likely cause). `exit` repeats the process exit code.

## Exit codes

| Code | Meaning | Line on standard output |
|---|---|---|
| 0 | clean stop, `--print-config` success, or `--help` | `stopped`, `config`, or usage text |
| 1 | forced exit: a second stop request on standard input while shutting down | none |
| 2 | usage error, configuration error, unopenable log, or a stale `PXESERVE_STOP_FILE` | `error` with kind `usage`, `config`, `log` or `stop_file` |
| 3 | start failure: a socket could not be bound (address in use, not assigned, permission) | `error` with kind `bind` |
| other (for example 101 from a panic, or the operating system's code for a killed process) | a defect or an external kill | none; treat as a failure and read standard error |

Before this contract, a bind failure exited 1; it is now 3 so 1 is free to mean only the forced exit.

## Stopping

1. **Write `quit` and `\n` to standard input** (`q`, `stop` and `exit` also work). The server stops accepting, aborts transfers, closes sockets, flushes the log, prints `stopped` and exits 0, normally in well under a second and at most about 5 seconds.
2. **Create the file named by `PXESERVE_STOP_FILE`** (the variable is set in the child's environment by the caller; the file must not exist when the server starts or it exits 2). Polled every 250 ms.
3. **Kill the process.** Sockets are released by the operating system; at most 250 ms of log is lost.

There is no Ctrl-C handler: the standard library has no signal API and the workspace forbids `unsafe` and takes no dependency (`docs/running.md`). Sending Ctrl-C to the console ends the process without a `stopped` line. A caller should wait for `stopped`, and if the process has not exited 15 seconds after asking, kill it and record that.

## Standard error and the log

Standard error holds human text: the plan, notes, the `*** WARNING: FULL DHCP MODE ***` block, and one decision line per packet. A caller that connects a pipe must read it continuously, or redirect it to a file, or pass `--quiet` (which keeps the plan and the per-packet echo off standard error; errors and the full-DHCP warning stay). Never leave it unread.

The durable record is `--log-file FILE` (the file must be outside the root and its directory must exist; the server appends; when the file would pass `max_log_mib` it is renamed to `<name>.1` and started again). The caller should always pass a per-run path. One line per decision, `key=value` pairs:

    ts=2026-01-02T03:04:05.678Z proto=dhcp peer="192.0.2.7:68" mac="aa:bb:cc:dd:ee:ff" xid=0x1234abcd class="PXEClient" arch="7" decision=offered reason="proxy offer"

`proto` is `dhcp`, `proxydhcp`, `dhcp6`, `tftp` or `http`; `decision` is `offered`, `served`, `refused` or `dropped`; absent fields are `-`. Client-controlled strings are sanitised and capped, so a guest cannot forge a line. No packet payload is logged unless the caller passes `--log-packets` (a diagnostic, off by default). The format is stable in its keys; the reasons are human text.

With `--log-packets` every DHCPv4 and DHCPv6 datagram received, and every reply sent, adds one more line of a second kind, `kind=packet`, right after its decision line (a request is captured before the server decides what to do with it, so a request that is answered, and one that is not, both have their `dir=in` line; a datagram dropped before that, for its source address, size or a malformed header, has it beside its `dropped` line):

    ts=2026-01-02T03:04:05.678Z kind=packet proto=dhcp peer="0.0.0.0:68" dir=in len=300 captured=300 summary="request op=1 type=DISCOVER flags=0x8000 broadcast=1 giaddr=0.0.0.0 ciaddr=0.0.0.0 opts=53,55,57,60,93,94,97" hex=01010600...
    ts=2026-01-02T03:04:05.679Z kind=packet proto=dhcp peer="0.0.0.0:68" dir=out len=310 captured=310 summary="reply op=2 type=OFFER dst=255.255.255.255:68 flags=0x8000 yiaddr=192.168.77.100 siaddr=192.168.77.1 giaddr=0.0.0.0 opts=53,54,51,58,59,1,66,67,60,93,43" hex=02010600...

`dir` is `in` (a request received) or `out` (a reply sent); `len` is the datagram size and `captured` the bytes shown, at most 2048. `hex` is always the last field: the whole UDP payload as lowercase hex, two digits a byte, so it holds only `0-9a-f`. The `summary` is sanitised like every other quoted field and, for DHCPv4, decoded: for a request the BOOTP `op` (1), the message type (`DISCOVER`, `REQUEST`, ..., `BOOTP` when there is no option 53), the whole `flags` field, `broadcast=1` when its broadcast bit (0x8000) is set, `giaddr`, `ciaddr`; for a reply `op` (2), the type, `dst` (where it was really sent, after the server's own broadcast rule), `flags`, `yiaddr`, `siaddr`, `giaddr`; both end with `opts=`, the option codes present in the order they appear in the datagram (the values are in the hex). A DHCPv6 line has `summary="request type=Solicit relayed=false"` or the reply's reason. Hex can contain a client's identifiers, so keep the log file outside the root and treat it as lab data. Without `--log-packets` no `kind=packet` line is ever written.

With `--log-packets` the same `kind=packet` line is written for every TFTP datagram, `proto=tftp`, `dir=out` for the server's OACK, DATA and ERROR and `dir=in` for the client's RRQ (and WRQ), ACK, ERROR and any datagram that does not decode; `peer` is the address the datagram came from or went to. The inbound summary names the opcode: `rrq mode=octet opts=tsize=0,blksize=1456 file=NAME` (`opts=-` when none; the option values are the client's, sanitised and capped like every quoted field, so a long file name can be cut short, which is why the options come first), `ack block=N`, `error code=N message=TEXT`, `data block=N bytes=M`, `malformed opcode=N (reason)`. The first inbound datagram of a transfer is the request itself, written before the server answers. Volume cap: per transfer only the first 8 acknowledgements from the transfer's peer are written; when the transfer ends one line with `len=0 captured=0`, an empty `hex=` and `summary="ack suppressed N more (first 8 logged, last block=B)"` reports the rest. All other inbound datagrams of a transfer are capped at 64, with `summary="other datagrams suppressed N more (first 64 logged)"`. The outbound summary stays `tftp`.

    ts=2026-01-02T03:04:06.000Z kind=packet proto=tftp peer="192.168.77.100:2070" dir=in len=40 captured=40 summary="rrq mode=octet opts=tsize=0,blksize=1456 file=boot.bin" hex=0001...

## Served root and the boot-file table

- `--root DIR` is served read-only by both TFTP (UDP) and HTTP (TCP). Requests name files by path relative to the root; `..`, absolute paths, drive letters, backslashes, NUL, alternate data streams, reserved device names and links that leave the root are refused. HTTP supports GET and HEAD, one byte range, persistent connections; HTTPS is refused; there are no writes. A file that does not exist is a TFTP error 1 or HTTP 404, never an empty success.
- `--arch N=FILE` (or `[arch]`) maps DHCP option 93 value `N` to a file in the root. The file must exist when the server starts or the start fails with exit 2 (unless `--boot-server N=IP` names another server as holding it, `docs/running.md`). The name sent to the client has its backslashes changed to `/`.
- `--http-boot-url N=URL` (or `[http_boot]`) gives an HTTP Boot client of architecture `N` the URL. `http://` only.
- A client whose architecture has no entry gets no offer; the log has a `dropped` line saying so. There is no default image.

Architecture numbers (IANA Processor Architecture Types, read raw 2026-12-05; lab runs of 2026-12-15 saw 0 from a Generation 1 legacy guest and 7 from a Generation 2 guest doing UEFI PXE; no HTTP Boot value was seen):

| N | Client | Suggested file (an asset the operator fetches: `docs/assets.md`) |
|---|---|---|
| 0 | x86 BIOS PXE (Hyper-V Generation 1, legacy adapter) | `undionly.kpxe` |
| 6 | x86 UEFI | not used by the lab |
| 7 | x64 UEFI PXE (Generation 2) | `snponly.efi` or `ipxe.efi` |
| 15 | x86 UEFI HTTP Boot | not used by the lab |
| 16 | x64 UEFI HTTP Boot (Generation 2) | `http_boot` URL; a TFTP entry is optional |

An unmodified iPXE would be offered the same file again and loop, unless the config file sets `ipxe_script` (or `ipxe_script_url`): a request whose user class (option 77) is exactly `iPXE` then gets the script (`docs/running.md`, "Chainloading iPXE"). That rule has no command-line flag and has not been tried with a real iPXE; for automated tests without it the caller should serve a loader that does not chain (`docs/hyperv-runbook.md`, section 2).

## Modes and the guard

`--mode proxydhcp` (default) answers PXE requests beside an existing DHCP server and never hands out leases. `--mode dhcp` needs `--switch NAME` and `--i-am-the-only-dhcp-server no-other-dhcp-server-on-this-switch`; without both the process exits 2 with kind `config` before any socket opens. A caller should pass these only after it has established that the named switch is dedicated to the lab. In full DHCP mode the address pool is the /24 around the first bind address, host numbers 100 to 199 (or 20 to 99 if the server itself is in 100 to 199), no router, no DNS.

## Limits and safety

`--limit KEY=VALUE` takes `max_tftp_transfers`, `max_http_connections`, `max_http_head_bytes`, `idle_timeout_secs`, `total_transfer_secs`, `max_leases`, `rate_burst`, `rate_per_sec`, `rate_table_entries`, `unaddressed_burst`, `unaddressed_per_sec`, `max_tftp_transfers_per_ip`, `max_http_connections_per_ip`, `http_connection_secs`, `tftp_first_ack_secs`, `max_log_mib` (`docs/running.md` lists defaults). Datagrams from unspecified, broadcast, multicast or port-0 sources are dropped; DHCP replies are capped at a multiple of the request; each peer is rate limited.

The server does not create or change firewall rules, switches, VMs, addresses or routes. The operator does the firewall and the host address (`docs/running.md`, `docs/hyperv-runbook.md`).

## A minimal caller, in words

1. Choose a run directory outside any repository; write nothing into the served root.
2. Run `--print-config` with the intended arguments; abort on exit 2.
3. Spawn the real command with standard input piped and held open, standard output piped, standard error to `<run>\pxeserve.err` or `--quiet`, `--log-file <run>\pxeserve.log`, optionally `PXESERVE_STOP_FILE=<run>\stop`.
4. Read standard output until `ready` or `error`; check `mode`, `binds` and `ports` against the request.
5. Do the work (create or start the VM, wait).
6. Write `quit\n`; read until `stopped` and exit 0; kill after 15 seconds otherwise.
7. Read `<run>\pxeserve.log` for the evidence.
