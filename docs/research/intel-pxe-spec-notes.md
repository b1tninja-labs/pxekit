# Intel PXE Specification 2.1: notes for pxekit

**Local paths.** Paths that begin `D:\` in this file are on the author's machine and are not part of this repository. They are kept as a record of what was read.

Status: research, 2026-12-05. Source: Intel Preboot Execution Environment (PXE) Specification, Version 2.1, 20 September 1999, read as text from a third-party mirror (provenance and hashes in `docs/sources.md`, row `src.intel-pxe`; text in `D:\reference\pxe\`, not in this repository).

Conventions:

- Section numbers are the specification's. "p." is the printed page number (PDF page minus 2).
- Everything below is a paraphrase. Table values are facts about the format, not quotations of prose.
- **Unverified against Intel's own copy.** The original hosts were unreachable (Intel 403, pix.net TLS failure, archive.org 429). The Intel Internet-Draft `draft-henry-remote-boot-protocol-00` (24 June 1999, also in `D:\reference\pxe\`) was used as a second text; where it agrees, that is marked **D**. Where only the mirror says it, that is marked **M**.
- The mirror's extraction has typos that are the specification's own (listed in "Inconsistencies").

## What was read, and what was not

Read in full: 1.5.1 (overview), 2.1 to 2.5.3.1 (protocol, Table 2-1 to Table 2-7, ProxyDHCP, timeouts, server behaviour), the PXE_GET_CACHED_INFO entry of 3.4.1 (one paragraph).

**Not read** (skimmed headings only, nothing recorded from them): 2.4.10 MTFTP operation (listen, open, receive, close packet flows), 3.x API service descriptions apart from the one paragraph above, 4.x option ROM and boot sequence, 5.x BIOS support, the data-type chapter 1.3, and the BIS credential formats (the specification defers to a separate [BIS] document that is not in any corpus). pxekit rows that need those parts are still leads.

## 1. Ports and packet flow (2.2.1 p.13-14; 2.2.3 p.16-18; 2.5.1 p.35)

| Step | Direction | Port | Content |
|---|---|---|---|
| 1 | client broadcasts DHCPDISCOVER | server UDP 67 | PXE tags: option 97 and 61 (UUID), 94 (UNDI), 93 (architecture), 60 `PXEClient:Arch:xxxxx:UNDI:yyyzzz` |
| 2 | DHCP and/or ProxyDHCP reply with DHCPOFFER | client UDP 68 | ProxyDHCP offer has client IP address (yiaddr) 0.0.0.0; a DHCP service gives a real address |
| 3 | client records offers | | IP and parameters from DHCP/BOOTP offers; boot-server list, discovery control, multicast discovery address from the PXE offer |
| 4 | if a DHCP address was chosen, normal DHCPREQUEST/DHCPACK | 67 / 68 | per RFC 2131; a BOOTP reply address is used directly |
| 5 | boot-server discovery: DHCPREQUEST (also DHCPINFORM allowed, Table 2-4) | broadcast to 67, **or** multicast to 4011, **or** unicast to 4011 | same tags as step 1 plus option 43 carrying sub-option 71 (boot item) |
| 6 | boot server unicasts DHCPACK | to the client's source port | boot file name, optional MTFTP sub-options |
| 7 | download | TFTP 69, or the MTFTP port from the ACK | |
| 8 | optional authenticity check: a second DHCPREQUEST with the layer MSB set asks for a credentials file | | needs BIS; 2.4.7, 2.4.8 |
| 9 | execute the downloaded program (x86: loaded at 0:7C00h, far call, 2.4.9.1 p.31) | | |

Facts a server author needs:

- **ProxyDHCP, same machine as the DHCP server (2.2.3, Figure 2-3)**: the proxy listens on UDP **4011** because it cannot share 67 with the DHCP service. The client knows to ask it because the DHCP server's offer carries option 60 `PXEClient` but no option 43 sub-options and no boot file name. The client then sends a DHCPREQUEST to port 4011 and gets an offer back. **M** (the draft, 3.3.1, also sends discovery requests to 4011 for unicast and multicast, **D**).
- **ProxyDHCP on a separate machine (Figure 2-4)**: the proxy listens on UDP **67** and answers a PXE DHCPDISCOVER in parallel with the DHCP server, with an offer whose client IP is 0.0.0.0. The client then sends its request for boot service to **4011** and receives an ACK carrying the boot file name; the figure shows a further boot-service discover to 67 or 4011 and an ACK to port 68 or the client's port for the chain case.
- A redirection service must always be ready for an extended DISCOVER on 67 or an extended REQUEST on 4011, and must answer only messages whose option 60 is `PXEClient` (2.5.1.1 p.35). A Proxy DHCP server must leave the client IP address field null.
- The boot service must accept unicast, multicast or broadcast requests and should support multicast if it was given a multicast discovery address (2.5.3 p.36).
- Reply ports: a DHCPOFFER goes to client port 68 (2.4.3); the boot-server ACK goes to the client's source port (2.2.1 step 6).

## 2. Option 60 class identifier (Table 2-1 p.19; Tables 2-2, 2-4 p.24-26)

- Client form: the ASCII string `PXEClient:Arch:xxxxx:UNDI:yyyzzz`, option length **32**, case sensitive, **not null terminated**. Fields are separated by `:`.
- `xxxxx` is the architecture, 0 to 65535, **5 characters**; `yyy` is the UNDI major version, 0 to 255, **3 characters**; `zzz` is the UNDI minor, 0 to 255, **3 characters** (spelled out in the draft too, **D**, which says "5 octets long" and "3 octets long"). 9 + 6 + 5 + 6 + 6 = 32 confirms zero padded fixed widths; the specification does not use the word "zero padded" in the parts read.
- Server and proxy replies carry the bare string `PXEClient`, length **9** (Tables 2-3, 2-5, 2-7).
- `PXEServer` is the class identifier "used for transactions between servers" (Table 2-1 p.19). A boot server may ask for a multicast address by sending a DHCPREQUEST or DHCPINFORM with option 60 `PXEServer` and receiving tag 43 sub-options 7 and 11 (2.5.3 p.36-37). **M**
- The information of options 93 and 94 is embedded in the string.
- In the PXE spec the UNDI major/minor "must" be 2 and 1 for this version (Note #1 p.21).
- Nothing in this specification mentions the `HTTPClient` prefix; that comes from UEFI (ROADMAP `pxe.opt60` cites UEFI for it).

## 3. Options 93, 94, 97 and 61 (Table 2-1; Note #1 p.21)

- **93 client system architecture**: length 2, a 16-bit value, required in client packets. Values defined in Table 2-1: 0 IA x86 PC, 1 NEC/PC98, 2 IA64 PC, 3 DEC Alpha, 4 ArcX86, 5 Intel Lean Client. Only these six; UEFI values (6, 7, 9, ...) come from later documents (RFC 4578 2.1 lists 0 to 9 and its entry 7 is wrong, erratum 4624, per ROADMAP). The client "must" report it in tag 93. The list-of-types form (length greater than 2, even) is from RFC 4578, not this specification.
- **94 client network interface identifier**: length 3: type byte (1 = UNDI), major, minor.
- **97 client machine identifier (UUID)**: length 17: type byte 0, then 16 bytes. The client must have a UUID and report it in tag **97 and 61** (Table 2-1 says "97 & 61"); Table 2-3 (offer) shows only 97 and Tables 2-5, 2-7 (ACKs) show "97 & 61". Byte order of the 16 bytes is not stated in the parts read (see section 5 UUID pointer, 5.2.1, not read). The draft says option 61 with a type of 254, a conflict with this specification's type 0 (**D differs**); RFC 4578 governs 97.
- Option 55 parameter request list: minimum a PXE base-code ROM must request is subnet mask (1), router (3), vendor (43), class (60), and "vendor options (128 through 135)" (Table 2-1 p.19). The latter is the source of `pxe.opt128-135`: the client asks for 128 to 135; the specification gives no meaning to them here ("Vendor NBP specific" for 128-254).

## 4. Option 43 PXE sub-options (Table 2-1 p.19-22, raw text)

Encoding: the vendor-specific option holds a sequence of code, length, value triples (the draft says identical syntax to DHCP options, **D**). Pad is code 0 (shown as PXE_PAD in Tables 2-6, 2-7) and end is code **255** (PXE_END, required, no length or data). Multiple option 43 instances may be used (Table 2-1: "Multiple DHCP_VENDOR options can be used"). Sub-options 1 to 63 are "reserved for PXE use".

| Code | Name | Length | Value | Notes |
|---|---|---|---|---|
| 1 | PXE_MTFTP_IP | 4 | multicast IP address of the boot file | recommended |
| 2 | PXE_MTFTP_CPORT | 2 | UDP port the client monitors for MTFTP replies, "Intel order" | |
| 3 | PXE_MTFTP_SPORT | 2 | UDP port MTFTP servers listen on for open requests, "Intel order" | |
| 4 | PXE_MTFTP_TMOUT | 1 | open timeout, seconds the client listens before starting a new transfer | |
| 5 | PXE_MTFTP_DELAY | 1 | reopen timeout, seconds the client listens before restarting a transfer | |
| 6 | PXE_DISCOVERY_CONTROL | 1 | bit field, below | required; absent means all bits 0 |
| 7 | DISCOVERY_MCAST_ADDR | 4 | boot-server discovery multicast address | recommended; required unless bit 1 of code 6 is set |
| 8 | PXE_BOOT_SERVERS | varies | repeated: type (2), IP count (1), then count x 4 address bytes | required for a PXE client; count 0 means any server of that type |
| 9 | PXE_BOOT_MENU | varies | repeated: type (2), description length (1), description text | required for the menu; length may not be 0; order of entries is the menu order |
| 10 | PXE_MENU_PROMPT | varies | timeout (1), prompt text | see section 6 |
| 11 | PXE_MCAST_ADDRS_ALLOC | 8 | base address (4), block size (2), range (2) | for boot servers only, not clients |
| 12 | PXE_CREDENTIAL_TYPES | varies | list of 4-byte credential types, network order | required for security requests |
| 64 to 127 | loader options | varies | boot-server specific | |
| 71 | PXE_BOOT_ITEM | 4 | boot server type (2), layer (2) | absent means type 0, layer 0; required to discover boot servers |
| 128 to 254 | vendor options | varies | vendor NBP specific | |
| 255 | PXE_END | none | | required |

Multi-byte numbers: the port sub-options say "Intel order", the table does not define that term in the parts read and does not say big or little endian for types, layers and the MTFTP block. The draft does not settle it either. **Unread / ambiguous: do not assume byte order for sub-options 2, 3, 8, 9, 11, 71 from this specification.** The credential sub-option says network order explicitly. A captured packet (`hv.fixtures`) or a real PXE ROM is needed to fix it; RFC 4578 / 2132 do not cover these sub-options.

Table 2-1 lists the boot item at **71**, inside the range 64 to 127 that it labels "loader options, boot server specific". The draft also gives 71 (3.2.3.6, **D**).

### Code 6, discovery control bits (bit 0 least significant)

| Bit | Meaning when set |
|---|---|
| 0 | disable broadcast discovery |
| 1 | disable multicast discovery |
| 2 | only use or accept servers in the code 8 list |
| 3 | if the initial DHCP/ProxyDHCP offer has a boot file name, download it with no prompt, menu or discovery (**M** only; the draft lists bits 0 to 2) |
| 4 to 7 | must be 0 |

### Boot-server types (code 8 and code 9 and the type half of code 71)

Code 8 (**M** only; the draft gives no table): 0 PXE bootstrap server, 1 Microsoft Windows NT boot server, 2 Intel LCM, 3 DOS/UNDI, 4 NEC ESMPRO, 5 IBM WSoD, 6 IBM LCCM, 7 CA Unicenter TNG, 8 HP OpenView, 9 to 32767 reserved, 32768 to 65534 vendor use, 65535 PXE API test server. Code 9 has its own note: type **0 means "local boot"** (remove the base code and UNDI from memory if possible), i.e. choosing that menu entry boots the local disk instead of a server. Only the client may change a type; the client or server may change the layer.

### Layer field of code 71

Layer 0 is the first file of the chosen boot-server type. The **most significant bit** of the 16-bit layer marks a request for the credentials of that file (layer 0x8000 is the credentials for layer 0x0000). The boot service uses the MSB to tell a normal boot-file request (MSB 0, answer with the executable's name) from a credentials request (MSB 1, answer with the credentials file name) (2.5.3 p.35-36). A server that can supply the file asked for must answer; one that cannot must not.

## 5. BOOTP/DHCP header and option field usage (Tables 2-2 to 2-7, raw text)

| Field | Client DISCOVER (2-2) | Server OFFER (2-3) | Boot-server REQUEST (2-4) | Boot-server ACK (2-5) |
|---|---|---|---|---|
| op | 1 | 2 | 1 | 2 |
| ciaddr | 0.0.0.0, always | 0.0.0.0 | client IP if it has one | 0.0.0.0 |
| yiaddr | not set (`*`) | client IP, from a DHCP service; 0.0.0.0 from a ProxyDHCP | 0.0.0.0 ("must be 0") | client IP as in the table |
| siaddr | `*` (next server) | next bootstrap server IP | 0.0.0.0 ("must be 0") | table shows an address; the text says siaddr **should be null** and the boot server should itself host MTFTP |
| giaddr | `*` | `*` | 0.0.0.0 | `*` |
| chaddr | client MAC | `*` | client MAC | `*` |
| sname, file | `*`, may hold options when option overload (66, 67) is used | same | same | same; the boot file name is carried here for the ACK |
| magic cookie | 99.130.83.99 (0x63825363) | same | same | same |

Options in each message:

- **DISCOVER**: 97 and 61 (length 17), 94 (3), 93 (2), 55, 53 (= 1), 57 (max DHCP message size), 60 (32).
- **Offer from DHCP or ProxyDHCP**: 53 (= 2), 54 server id (4), 97 (17), 60 `PXEClient` (9), 43 with sub-options 6, 7, 8, 9, 10 and 255.
- **Boot-server request**: 97 and 61, 94, 53 (3 = DHCPREQUEST, or 8 = DHCPINFORM), 93, 60 (32), 43 with sub-option 71 and 255.
- **Boot-server ACK**: 53 (= 5), 54 (the responding server), 97 and 61, 60 `PXEClient`, 43 with sub-options 1 to 5 (MTFTP, only if multicast transfer is used), 71 (type and layer) and 255. The file name of the boot program is in the header file field ("The boot file name (PXE_BOOT_ITEM) must be included" in 2.4.5 is the specification's own loose wording).
- **Credentials request** (2.4.7 Table 2-6, p.28-29): as the request but with sub-option 71 layer MSB set, sub-option 12 (credential types) and the original boot file name in the file field. **Credentials ACK** (2.4.8 Table 2-7): the name of the credentials file in the file field, siaddr null.

The client must be ready for several offers at once (DHCP, ProxyDHCP, BOOTP) and records the boot server list, discovery control and multicast address from the offer that has the PXE tags (2.2.1 step 3).

### Option precedence (2.4.1 p.23)

When the client gets the same PXE option from several sources: DHCP over proxy, proxy over boot server. Within one level the client may pick any one reply but must take **all** its options from that one reply. A boot server cannot override options set by the DHCP service or proxy.

## 6. Boot server discovery, boot menu and prompt (Note #3, #4, 2.4.3-2.4.4, 2.2.1)

Discovery order (Note #3 p.22), applied by the client:

1. **Multicast**, if the client supports it, multicast is not disabled (code 6 absent, or bit 1 clear), and a multicast address is available (code 7).
2. **Broadcast**, if broadcast is not disabled (code 6 absent, or bit 0 clear).
3. **Unicast**, if a boot server list (code 8) is available.

Bit 2 does not stop multicast or broadcast discovery; it only restricts which servers' replies the client accepts (to those in code 8). Wire ports: broadcast to 67, multicast to 4011, unicast to 4011 (2.2.1 step 5). The draft's narrative (3.3.1) gives the same fall-through order multicast, then broadcast, then unicast (**D**).

Menu and prompt:

- The menu is code 9 entries, in order; each is a boot-server type with a description text. The first entry is the default.
- Code 10: a timeout byte then the prompt text. The prompt is shown followed by the seconds left before the first menu item is auto-selected. Pressing **F8** forces the menu to display. Timeout 0 selects the first item at once; timeout 255 shows the menu and prompt with no auto-selection; with code 10 absent the menu is displayed with no prompt and no timeout. (Draft agrees on the 0, 255 and absent rules, **D**; the F8 key is **M**.)
- If code 6 bit 3 is set and the first offer already has a boot file name, the client downloads it without prompting. With no menu and discovery bits clear, the "single boot file, no menu" default in ROADMAP `pxe.opt43.discovery` corresponds to the client using the file in the offer; the specification expresses that as bit 3, which is **M** only.
- Menu type 0 is "local boot".

## 7. Timeouts (2.2.2 p.15-16, Figure 2-2)

DHCPDISCOVER retried four times at 4, 8, 16 and 32 seconds. If an offer arrives without option 60 `PXEClient`, the DISCOVER is retried on the 4 and 8 second timeouts to look for a PXE response (client must act as a normal DHCP boot ROM if none comes). Boot-server request retried four times at 1, 2, 3 and 4 seconds. TFTP open retries six times at 4 seconds, with the default TFTP port 69 used after the first three retries; MTFTP open also six retries, using the option-controlled timeout (reference PDK 2 s) and the MTFTP listen timeout (PDK 1 s). The figure is a diagram in extracted text; the numbers above are from its labels.

## 8. Inconsistencies in the text (specification's own, for the record)

- Table 2-2 lists the parameter request list as tag "9"; Table 2-1 and the DHCP standard say 55.
- Table 2-4 prints the class string as `PXEClient Arch:xxxxx:UNDI:yyyzzz` (missing colon); Table 2-1 has `PXEClient:Arch:...`.
- Table 2-3 lists option 97 only; Table 2-1 says tags 97 and 61 are both reported.
- Table 2-5 shows an siaddr value while the text calls for null.
- Table 2-1's mirror layout garbles the multi-column cells; the raw extraction is clean and agrees with the other tables.
- The draft says option 61 type 254; the specification says 0.

## 9. Effect on ROADMAP rows (unmarked: the notes are enough to start; ROADMAP.md not edited)

Now readable and therefore no longer blocked by `src.intel-pxe` for the **format** half: `pxe.opt43.codec` (codes, pad 0, end 255, length-bounded; byte order of multi-byte sub-options still to be confirmed), `pxe.opt43.discovery` (codes 6 to 10, 71, bits, layer MSB), `pxe.proxy.offer` (yiaddr 0, class `PXEClient`, ports 67 / 4011), `pxe.proxy.port4011` (ports confirmed), `pxe.opt60` (string form and widths), `pxe.opt94`, `pxe.opt97` length and type (UUID byte order still not read), `pxe.opt128-135` (client requests 128 to 135; no meaning given). `pxe.opt93` architecture list and names still need the IANA registry (`src.iana`, not done here); `pxe.classify` and `pxe.arch-table` do not depend on this document beyond the 0 to 5 values. Boot-server exchange rows and anything on MTFTP packet flow (`2.4.10`) remain leads for that part.

## 10. Audit of `pxekit-dhcp` against this text (2026-12-05)

Done by re-reading the raw mirror text (`pxespec-2.1.raw.txt`, Table 2-1 to 2-5, 2.2.1 to 2.2.3, 2.5) and UEFI 2.11 24.3.1,
24.3.18 and 24.7.4.1. The values that were right: sub-option codes 1 to 12 and 71, discovery-control bits 0 to 3 (bit 0
least significant), the 5/3/3 digit widths of option 60, option 94 (type 1, major, minor), option 97 (type 0 and 16
octets), ports 67, 68 and 4011, `PXEClient` and `HTTPClient` as bare reply strings. What differed, and is now fixed with
a test each (crate README, "Unverified" list, and `crates/pxekit-dhcp/tests/v4_flows.rs`, `src/pxe.rs`):

- UNDI major and minor are each 0 to 255 (Table 2-1), not 0 to 999.
- UEFI prints the HTTP class identifier with four architecture placeholders; the parser takes four or five digits for
  `HTTPClient` and five for `PXEClient`.
- "desclen cannot be 0" in the boot menu (Table 2-1); fixed lengths of sub-options 1 to 5 and 11; bits 4 to 7 of
  discovery control must be 0.
- The boot-server ACK (Table 2-5): `ciaddr` always 0.0.0.0, option 43 with `PXE_BOOT_ITEM` (type and layer) and
  `PXE_END`, "97 & 61", the ACK to INFORM on 4011 goes to the client's source port, and a boot item the server does not
  have (any layer other than 0, which includes every credentials request) gets no answer (Note #6, 2.5.3).
- Menu type 0 means "local boot" and 9 to 32767 are reserved (Table 2-1), so the proxy menu refuses them.
- The menu offer now sets discovery control bits 0, 1 and 2, so the client unicasts to the listed server on 4011
  instead of first broadcasting a REQUEST to 67, which a proxy does not answer (Note #3).

Not changed, and why: Table 2-5 shows a `siaddr` value while the text under it says it should be null (section 8
above); the server still sets it to the next server. RFC 2132 section 8.4 paragraph 3 lets option 43 end without an END
octet, so a missing PXE_END on decode is accepted (the roadmap row had said "error"); encode always adds it. The client
side numbers of the specification (option 55 minimum list, DISCOVER retries 4, 8, 16 and 32 seconds, boot-server request
retries 1, 2, 3 and 4 seconds) have no code in this server crate.
