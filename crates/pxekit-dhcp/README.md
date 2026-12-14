# pxekit-dhcp

Sans-I/O DHCP for network booting. No sockets, no clock: callers pass received bytes, the peer address and a
monotonic `now` (seconds) in, and send the datagrams that come back. The one dependency is the sibling crate
[dhcpkit](https://github.com/b1tninja-labs/dhcpkit), which holds the generic DHCPv4 and DHCPv6 codecs, the lease pool and the error types;
this crate re-exports them and keeps the PXE layer and the two boot servers.

## What is here

- `v4`: the DHCPv4/BOOTP codec of `dhcpkit` (fixed header, magic cookie, options, option overload via
  `file`/`sname`, long option split and concatenation), re-exported, typed accessors for the options a boot exchange
  needs (`BootOptions`), opt-in service to plain BOOTP clients (`Server::with_bootp`) and a server state machine with
  two modes:
  - **Full**: small lease pool; DISCOVER/OFFER, REQUEST/ACK/NAK (SELECTING, INIT-REBOOT, RENEWING/REBINDING),
    DECLINE, RELEASE, INFORM; boot info added for `PXEClient` and `HTTPClient`.
  - **Proxy** (ProxyDHCP): never assigns addresses; `PXEClient` only by default (`answer_http` opts in
    `HTTPClient`); answers DISCOVER on 67, REQUEST on 4011 (reply from 4011 to the sender), INFORM on either.
    Either the boot file is in the offer (PXE_DISCOVERY_CONTROL = use boot file) or a two-step menu flow.
- `pxe`: option 93 (architecture list), 94 (NDI), 97 (GUID), option 60 grammar, option 43 PXE sub-options.
- `v6`: the DHCPv6 codec of `dhcpkit`, re-exported, and a stateless boot server (SOLICIT/ADVERTISE,
  REQUEST/REPLY, INFORMATION-REQUEST/REPLY) with RFC 5970 options and the option 16 vendor class reply; relayed
  messages are answered in Relay-reply, and the `dhcpkit` DUID types are re-exported.
- `classify` (BIOS, UEFI, UEFI HTTP, other or not PXE, from options 60 and 93), `uri` (boot URL grammar) and
  `user_class` (option 77, used to hand iPXE a script instead of the boot file again).

Boot file selection is a table (`BootTable`): rows of architecture numbers with a TFTP file name (for
`PXEClient`) and/or a URL (for `HTTPClient`), and optionally the boot server that holds the file. The client's option 93 list is walked in preference order; a
client that states no architecture is treated as 0 (BIOS). Option 60's `Arch:` field is the fallback when
option 93 is absent or malformed.

## RFC references (all read through the primarysource `rfc_*` tools on 2026-12-05)

| Item | Source |
| --- | --- |
| Fixed header, flags, `file`/`sname`, reply addressing | RFC 2131 sections 2, 3, 4.1, 4.3 |
| Magic cookie 99.130.83.99 | RFC 2131 section 3 |
| Pad 0, End 255; options 1, 3, 6, 12, 15, 28, 43, 50-61, 66, 67 | RFC 2132 sections 3, 5.3, 8.4, 9 |
| Option 43 framing (no cookie, END inside) | RFC 2132 section 8.4 |
| Option overload values 1/2/3 | RFC 2132 section 9.3 |
| Message types 1-8 | RFC 2132 section 9.6 (errata 486: the range is 1-8) |
| Long options, aggregate buffer order options, file, sname | RFC 3396 sections 5-8 |
| Options 93, 94, 97; arch types 0-9 | RFC 4578 section 2 |
| Arch 7 is EFI x86-64 and 9 is EFI BC | RFC 4578 errata 4624 (the RFC text has them swapped) |
| DHCPv6 header, types 1-11, options 1,2,3,5,6,7,8,13,14,25 | RFC 9915 (obsoletes RFC 8415) sections 7.3, 8, 21 |
| DHCPv6 message validation (Solicit, Request, Information-request) | RFC 9915 section 16 |
| Ports 546/547 | RFC 9915 section 7.2 |
| Options 59-62 (boot file URL, params, arch type, NII) | RFC 5970 sections 3, 4, 6 |

RFC 8415 is obsolete; RFC 9915 is the current DHCPv6 specification and is the one cited.

## Unverified, assumed, or deliberately not done

These could not be checked against a primary source available to the tools. Treat as open items.

1. **PXE option 43 sub-options and discovery-control bits** (codes 1 to 12 and 71; bits 0 to 3; boot server
   types; boot menu, menu prompt and boot item layouts) were checked on 2026-12-05 against the raw text of
   Intel PXE 2.1 (Table 2-1, p.19-22; a text extract of a third-party mirror, not Intel's own copy, kept at
   `D:\reference\pxe\` on the author's machine and not part of this repository). Not settled by that text: the byte order of the multi-byte sub-options ("Intel
   order" is undefined there), so the codec writes them in network order; the `PXE_BOOT_ITEM` and
   `PXE_BOOT_SERVERS` layouts are as the table prints them. A captured packet is still needed.
2. **`PXEClient:Arch:xxxxx:UNDI:yyyzzz`**: five digit architecture, three digit UNDI major and minor, each
   0 to 255, option length 32, no NUL (Intel Table 2-1; UEFI 24.3.1 agrees). UEFI 24.7.4.1.1 prints the
   HTTP form as `HTTPClient:Arch:XXXX:UNDI:YYYZZZ` with four placeholders, so the parser takes four or five
   digits for `HTTPClient` and exactly five for `PXEClient`. UEFI's own PXE example `UNDI:00300` has five
   digits, which is a typo in that text and is not accepted.
3. **UEFI HTTP Boot** (URL in option 67, bare `HTTPClient` in the reply's option 60, architectures 0x0F
   and 0x10) is read from UEFI 2.11 24.7.4.1; offer ranking (24.7.5 to 24.7.8) is client behaviour and is
   not implemented by this server.
4. **Architecture numbers** 0 to 0x29 come from the IANA "Processor Architecture Types" registry
   (`https://www.iana.org/assignments/dhcpv6-parameters/processor-architecture.csv`, read 2026-12-05,
   page "Last Updated 2026-09-01"; sha256 of the csv `da68198e6546cf40121975837e212b10543b200f6d896c7811d747daf54ba615`).
   7 is x64 UEFI and 9 is EBC (errata 4624 was right), 16 (0x10) is x64 UEFI boot from HTTP. `Arch` still
   takes any `u16`; only 0 to 11 and 0x0F to 0x14 have constants.
5. A client with no architecture information is treated as architecture 0. This is assumed from PXE 2.0
   behaviour, not found in the RFCs.
6. Whether a ProxyDHCP offer carrying the boot file plus discovery-control "use boot file" is accepted by
   every firmware (including Hyper-V generation 1 and 2) is untested. The two-step menu mode exists as the
   alternative. Neither has been run against a real client.
7. `IA_TA` is option code 4 (RFC 9915 section 24 "IA_TA (option code 4)", IANA registry agrees) and is
   obsolete (section 21.5: SHOULD be ignored). The server still discards an INFORMATION-REQUEST that
   carries it, as section 16.12 says for "an IA option"; ignoring it would also be defensible.
8. DHCPv6 rapid commit, reconfigure, authentication and address assignment are not implemented (the option 16
   vendor class reply is, in `v6::vendor_class`; relay messages are answered, and which relay agents to trust is the
   caller's choice). The DHCPv6 server never assigns addresses and answers an IA_NA
   with `NoAddrsAvail` (status 2).
9. DHCPv4: no option 82 relay agent information, no ICMP/ARP probing before
    offering (RFC 2131 section 2.2 says SHOULD), no persistence of leases, lease table is in memory.
10. Replies are zero padded to 300 octets (BOOTP minimum) without citing a section.
11. Client-side numbers in the Intel text have no code here, since this crate is a server: the option 55
    minimum list (1, 3, 43, 60 and 128 to 135, Table 2-1), DISCOVER retries at 4, 8, 16 and 32 seconds and
    boot-server request retries at 1, 2, 3 and 4 seconds (Figure 2-2). The simulated clients are in
    `pxeserve::simclient` (`docs/simclient.md`) and do not model firmware retransmission.
12. Boot-server ACK `siaddr`: Intel Table 2-5 prints an address but the text under it says it should be
    null; this server sets it to the next server for `PXEClient`. `ciaddr` is always 0 in ACKs (Table 2-5).
13. The IPv6 proxy placement (4011 on the DHCPv6 host, 547 on a separate host; UEFI 24.3.18.3) is not
    implemented in `v6`. The enterprise number of the option 16 reply is the one the client sent; no capture
    says what a real client sends.

## Tests

- Unit tests beside the code use bytes hand-built from the specifications (cited in comments). The codec tests
  (RFC 2131 header layout, the RFC 3396 section 8 example, the DHCPv6 header) moved to `dhcpkit` with the codec.
- `tests/v4_flows.rs`, `tests/v6_flows.rs`: state machine flows; `tests/pxe_rows.rs`, `tests/ipxe_chainload.rs`:
  the PXE, HTTP Boot and iPXE rows; `tests/hostile_*.rs`, `tests/sweep_*.rs`: hostile input and mutation
  survivors.
- `tests/fuzz.rs`: seeded splitmix64 mutation fuzz, every-prefix truncation, random bytes, round trip of
  anything that decodes. `PXEKIT_FUZZ_ITERATIONS` sets the iteration count (default 2000 per target).
- Every group was mutation-checked: a deliberate break of the code made at least one test fail, then reverted.
