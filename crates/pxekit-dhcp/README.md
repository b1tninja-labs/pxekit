# pxekit-dhcp

Sans-I/O DHCP for network booting. No dependencies, no sockets, no clock: callers pass received bytes, the
peer address and a monotonic `now` (seconds) in, and send the datagrams that come back.

## What is here

- `v4`: DHCPv4/BOOTP codec (fixed header, magic cookie, options, option overload via `file`/`sname`, long
  option split and concatenation, bounds checked, no panics, allocation bounded by input size) and a server
  state machine with two modes:
  - **Full**: small lease pool; DISCOVER/OFFER, REQUEST/ACK/NAK (SELECTING, INIT-REBOOT, RENEWING/REBINDING),
    DECLINE, RELEASE, INFORM; boot info added for `PXEClient` and `HTTPClient`.
  - **Proxy** (ProxyDHCP): never assigns addresses; `PXEClient` only by default (`answer_http` opts in
    `HTTPClient`); answers DISCOVER on 67, REQUEST on 4011 (reply from 4011 to the sender), INFORM on either.
    Either the boot file is in the offer (PXE_DISCOVERY_CONTROL = use boot file) or a two-step menu flow.
- `pxe`: option 93 (architecture list), 94 (NDI), 97 (GUID), option 60 grammar, option 43 PXE sub-options.
- `v6`: DHCPv6 message/option codec subset and a stateless boot server (SOLICIT/ADVERTISE, REQUEST/REPLY,
  INFORMATION-REQUEST/REPLY) with RFC 5970 options.

Boot file selection is a table (`BootTable`): rows of architecture numbers with a TFTP file name (for
`PXEClient`) and/or a URL (for `HTTPClient`). The client's option 93 list is walked in preference order; a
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

1. **PXE option 43 sub-option numbers and layouts** (6 discovery control, 7 multicast address, 8 boot
   servers, 9 boot menu, 10 menu prompt, 11 multicast allocation, 12 credential types, 71 boot item) and the
   PXE_DISCOVERY_CONTROL bit meanings come from the Intel PXE 2.1 specification as remembered. That
   document is not an RFC and is not in the corpus. RFC 4578 only says options 128-135 are requested.
2. **`PXEClient:Arch:xxxxx:UNDI:yyyzzz` grammar** (five digit decimal arch, UNDI as three digit major and
   three digit minor) is from the PXE specification, not an RFC. Parsing is tolerant.
3. **`HTTPClient:Arch:...` and the UEFI HTTP Boot behaviour** (URL in option 67, `HTTPClient` echoed in
   option 60) come from the UEFI specification, which is not in the corpus. A search for "HTTPClient" in
   the RFC library found nothing relevant.
4. **Architecture numbers above 9** (ARM, HTTP boot variants and so on) are in the IANA registry, which the
   tools could not reach. `Arch` is a plain `u16` and the table takes raw numbers; only 0-9 have names.
   Tests use 16 as an arbitrary number for the HTTP-only table row, not as a claim about the registry.
5. Arch 9: RFC 4578 text calls it EFI x86-64, errata 4624 calls it EFI BC. Default tables in tests map both
   7 and 9 to the x86-64 file because firmware in the field has used both; confirm against the registry.
6. A client with no architecture information is treated as architecture 0. This is assumed from PXE 2.0
   behaviour, not found in the RFCs.
7. Whether a ProxyDHCP offer carrying the boot file plus discovery-control "use boot file" is accepted by
   every firmware (including Hyper-V generation 1 and 2) is untested. The two-step menu mode exists as the
   alternative. Neither has been run against a real client.
8. `IA_TA` (code 4) is rejected in INFORMATION-REQUEST as an IA option from memory of RFC 3315/8415; RFC 9915
   text did not show it. IA_NA (3) and IA_PD (25) were verified in RFC 9915.
9. DHCPv6 rapid commit, reconfigure, relay messages (types 12/13), authentication, DUID parsing and
   address assignment are not implemented. The DHCPv6 server never assigns addresses and answers an IA_NA
   with `NoAddrsAvail` (status 2).
10. DHCPv4: no option 82 relay agent information, no BOOTP (cookie-less) replies, no ICMP/ARP probing before
    offering (RFC 2131 section 2.2 says SHOULD), no persistence of leases, lease table is in memory.
11. Replies are zero padded to 300 octets (BOOTP minimum) without citing a section.

## Tests

- Unit tests beside the code use bytes hand-built from RFC figures (cited in comments): header layout (RFC 2131
  figure 1), RFC 3396 section 8 example, RFC 4578 sections 2.1-2.3, RFC 5970 sections 3.1-3.4, DHCPv6 header.
- `tests/v4_flows.rs`, `tests/v6_flows.rs`: state machine flows.
- `tests/fuzz.rs`: seeded splitmix64 mutation fuzz, every-prefix truncation, random bytes, round trip of
  anything that decodes. `PXEKIT_FUZZ_ITERATIONS` sets the iteration count (default 2000 per target).
- Every group was mutation-checked: a deliberate break of the code made at least one test fail, then reverted.
