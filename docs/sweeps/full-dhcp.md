# Full DHCP mode of pxeserve: loopback evidence and its limits

Written 2026-12-05. Tests: `crates/pxeserve/tests/full_dhcp.rs` (32) and the unit tests at the foot of `crates/pxeserve/src/server/dhcp.rs`. Protocol statements below were read from RFC 2131 section 4.3.1 and 4.3.2 through the primarysource tools, not from memory.

## What is covered

- DISCOVER, OFFER, REQUEST, ACK for a BIOS client, a UEFI client (backslash in the configured name goes out as `/`), a plain client with no class identifier (address, no boot file) and an architecture with no boot file (address, no boot file). The boot file appears in `file`, `siaddr`, option 66 and option 67.
- Lease persistence: the same MAC (or the same client identifier) gets the same address on a repeated DISCOVER, before and after the ACK. A free requested address in the pool is honoured; one outside it is not.
- Exhaustion: no reply, one `decision=refused` log line naming the pool. RELEASE (with the right `ciaddr`) frees an address; a RELEASE from a non-holder or with the wrong `ciaddr` does not. DECLINE by the holder quarantines the address (it is not reused, unlike after RELEASE); DECLINE by a non-holder is ignored.
- A REQUEST for an address not offered: NAK when it names us and the address differs, NAK for an INIT-REBOOT request off our subnet, silence for an INIT-REBOOT request on our subnet with no record (RFC 2131 4.3.2: the server "MUST remain silent"), silence for a SELECTING request with no requested address, silence and a withdrawn offer when the server identifier is another server's.
- Hostile input: empty, junk, truncated, oversize, BOOTREPLY, BOOTP (no message type), a client identifier over 255 octets (nothing is stored; exactly 255 is accepted), `giaddr` broadcast and multicast (never answered), `giaddr` unicast (the reply goes to the relay on port 67, not to the client).
- `max_leases` sizes the derived pool; the server stops offering after that many clients.
- The guard (`mode = dhcp` needs the switch, the exact acknowledgement text and a named bind; a wildcard bind is refused by validation and, on a hand-built config, gets no DHCP socket).
- ProxyDHCP-mode responders never put a `yiaddr` or a lease time in an answer, and answer a plain client with nothing.

## Bugs found and fixed

1. **A real client's DISCOVER was dropped.** `Responder::datagram` refused every datagram whose source is 0.0.0.0, but a DHCP client with no address sends from 0.0.0.0:68 (RFC 2131 4.1). Full mode and ProxyDHCP on port 67 would have ignored every real client; the code that keys the rate limiter by hardware address for such clients was unreachable. The loopback tests could not see it because every simulated client has the source 127.0.0.1. Fixed with `unanswerable_source` (port 0, broadcast and multicast sources are still refused); covered by unit tests that call `Responder::datagram` with source 0.0.0.0:68.
2. **Wrong log line for a full-mode request with no reply.** Pool exhaustion, a DECLINE, a RELEASE and a request for another server were all logged as `dropped ... no PXEClient or HTTPClient class identifier`, because that reason was written for ProxyDHCP. A DISCOVER with no reply in full mode is now `refused` with a reason naming the pool; the others say what they are. This needed `Server::assigns_addresses` and `MAX_CLIENT_ID` made public in `pxekit-dhcp` (additive).

## Destination logic and what is not verified

The core addresses an OFFER or ACK for a client with `ciaddr` 0 to `yiaddr`, asking for a layer 2 unicast (`dst_hw`). `std` cannot install the ARP entry, so `real_destination` sends a broadcast to 255.255.255.255 on the configured client port instead. NAK is a broadcast by RFC 2131 4.3.2 already. A request with `ciaddr` set is answered by unicast to `ciaddr`; the broadcast flag forces a broadcast; a relayed request is answered to `giaddr`:67.

Tested on loopback (Windows): a client with `ciaddr` 0 receives the OFFER as a broadcast on its socket, and the log names `255.255.255.255:<client port>`. On other systems sending a limited broadcast from a loopback-bound socket may fail; the test then only requires the log line that says so.

**Not verified:** anything on a real network. No second machine, no real NIC, no capture. Unknown: which interface a broadcast leaves by when the server is bound to a specific address (Windows uses the bound address, Linux uses the routing table), whether a real PXE ROM accepts an OFFER broadcast when it set the broadcast flag to 0 (RFC 2131 permits it; most do), whether the server's 0.0.0.0-source handling matches a real client's frames (only unit-tested), and whether any real client accepts `siaddr`/option 66/67 as built. The loopback client sends `ciaddr` 127.0.0.1 (which a real client never does) so that the reply reaches its socket.

## Gaps

- No test sends REQUEST in REBINDING (broadcast) or checks lease expiry (the pool clock is real seconds; a fake clock would be needed).
- Option 61 handling when it changes between DISCOVER and REQUEST is the core's, and covered there.
- `ProxyDHCP` coexistence with a real DHCP server is not tested here.
