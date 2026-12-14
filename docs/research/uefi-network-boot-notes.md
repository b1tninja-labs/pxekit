# UEFI 2.11 network boot: raw-read notes

**Local paths.** Paths that begin `D:\` in this file are on the author's machine and are not part of this repository. They are kept as a record of what was read.

Written 2026-12-05. Source: `D:\reference\uefi\pages\uefi-2.11\*.html`, read **raw** (each chapter converted to plain
text outside the repository and read around the cited headings, not through a passage extract). Paraphrase only; page
means the HTML file, section means the heading number inside it. This replaces the "script extract was partial" caveat in
`docs/sources.md`. Anything the specification does not say is listed under **Not in the specification**; those items need
packet captures (`hv.fixtures`) or another source, and are not filled in from memory.

Files used: `24_Network_Protocols_SNP_PXE_BIS.html` (24.3, 24.4, 24.7), `29_Network_Protocols_ARP_and_DHCP.html` (29.2,
29.3, 29.6), `13_Protocols_Media_Access.html` (13.1.2 LoadFile), `03_Boot_Manager.html` (3.1.2, 3.5.2),
`10_Protocols_Device_Path_Protocol.html` (10.3.4.11, 10.3.4.22, 10.3.4.29, 10.3.5.9), `Apx_Q_References.html`.

## 1. Directory layout of the corpus

`D:\reference\uefi` holds `catalog.json`, `index.sqlite`, `extracted` and `pages`; `pages\uefi-2.11` has one HTML file per
chapter (`01_` to `39_`, `Apx_A_` to `Apx_R_`), a `Frontmatter` folder, `index.html` and `manifest.json`. The chapter
numbering is the printed one (chapter 24 is `24_...`). The spec points to the UEFI Forum "Links to UEFI-Related
Documents" page for the Processor Architecture Types table and for the Intel PXE specification; neither is on disk.

## 2. DHCPv4 DISCOVER from UEFI HTTP Boot (24.7.4.1.1, 24.7.3, 24.7.1)

The client broadcasts a DISCOVER to port 67 carrying these options (the text lists them in this order):

- Option 55, parameter request list: address configuration, server information, name server, **vendor class identifier**
  (the spec words it as categories, not as a list of numbers; the vendor class identifier is the item that makes a server
  answer with option 60). The spec gives no other option numbers for option 55.
- Option 97, UUID/GUID-based client identifier.
- Option 94, client network interface identifier, present if UNDI is supported (layout in 24.3.1, Table 24.1: length 3,
  type 1 byte, major 1 byte, minor 1 byte; type 1 is UNDI; versions 2.0 and 2.1 for 16-bit UNDI, 3.0 for 32/64-bit and
  hardware UNDI; the NII-less default is type 1, 3.0).
- Option 93, client system architecture, two bytes in network order. HTTP Boot values named: **0x0F** x86 UEFI HTTP Boot
  and **0x10** x64 UEFI HTTP Boot (24.7.4.1.1, repeated in 24.7.1).
- Option 60, vendor class identifier, the string `HTTPClient:Arch:XXXX:UNDI:YYYZZZ` (placeholders as printed; the
  PXE counterpart in 24.3.1 Table 24.1 is `PXEClient:Arch:xxxxx:UNDI:yyyzzz`, case sensitive, **not NUL-terminated**, option
  length 32 for the PXE form; the example `PXEClient:Arch:00002:UNDI:00300` is an IA64 client). The HTTP string is one
  character longer ("HTTPClient" is 10 characters, "PXEClient" is 9), so a fixed 32-byte assumption does not hold for it.

Option 77 (user class, RFC 3004) is **not** mentioned in the HTTP Boot or PXE text; RFC 3004 appears only in the RFC list of
24.7.1 and in Appendix Q. Do not expect option 77 in an HTTP Boot DISCOVER.

Where the information may come from instead of DHCP (24.7.3.1): a boot option holding a URI device path node, a boot option
holding a short-form URI device path (the boot manager must support booting from one, 3.1.2), or a UEFI application or user
entry. In those cases no boot URI is read from DHCP, and with no DHCP server the address may be provisioned (24.7.2.2,
24.7.8.1).

## 3. What the client expects in the reply (24.7.4.1, 24.7.5 to 24.7.8)

- A service that recognises the HTTP extensions **must** answer with an OFFER whose option 60 is `HTTPClient` (the bare
  word; the prefix, without the Arch/UNDI tail), in response to the vendor class identifier requested in option 55.
- The boot URI is carried in the `file` field of the DHCP header or in option 67. The client records the URI, the offered
  address, and an optional name server (needed only if the URI has a registered name).
- A **Proxy DHCP** service offers with the client address field 0.0.0.0; a real DHCP service returns a valid address. So an
  HTTP Boot offer may arrive split across two offers (address from one, URI from another).
- Selection among several OFFERs (24.7.5 to 24.7.8): first prefer one OFFER giving address configuration, boot URI and, if
  the URI uses a name, a name server. Otherwise combine offers, preferring URIs written with an IP address (then any offer
  with address configuration, packet 4 plus 1 or 2 in the spec's example) over URIs written with a domain name (then an
  offer with address and name URI plus a name-server offer). If an offer is combined, the address from the URI-bearing offer
  is overridden by the address offer. If nothing yields URI, address and (on demand) name server, the result is a
  failed-configuration. Implementation choice is stated for ties.
- URI forms (24.7.8): `http://reg-name:port/boot/image`, `http://ipv4:port/boot/image`, `http://ipv6:port/boot/image`;
  the port is optional (80). A name needs a DNS exchange; several addresses may come back and the driver chooses (24.7.8.2).
  `https` is mentioned only as "TLS is consumed if HTTPS is needed" (24.7.3).
- After selection the client does the standard DHCP REQUEST/ACK (24.7.4.1).
- **BootFileSize (option 13)**: the text of 24.7 does not mention option 13 at all. Option 13 appears only in the PXE
  option list of 24.3.18.1 ("NBP file size"). For netboot6 the size travels in the Boot File Parameters option, in units of
  512-octet blocks, maximum 65535 blocks (24.3.18.1). So for HTTP Boot the size comes from the HTTP response, not from DHCP.
- Timing (24.7.4.1.1): after the DISCOVER the client waits to collect offers, retries the DISCOVER at most four times, with
  timeouts of 4, 8, 16 and 32 seconds. `EFI_PXE_BASE_CODE_PROTOCOL.Dhcp()` "can take at least 31 seconds" before it times
  out (24.3.8); `Discover()` at least 10 seconds (24.3.9); `Mtftp()` up to 10 seconds (24.3.10). The generic DHCP4
  protocol takes try counts and per-try timeouts from the caller, zero meaning a 1-second default (29.2.4); the DHCP4
  default try counts are not given.

## 4. The HTTP exchange (24.7.8.3, 24.7.10, 29.6)

The specification is **thin** here. What it states:

- "HTTP GET message is used to get image from the Web server" (24.7.8.3). With a proxy host the client first sends HTTP
  CONNECT to the proxy and then "a GET/HEAD request" for the endpoint URI (24.7.10). So a HEAD is *possible* but the
  section does not say HTTP Boot sends HEAD first.
- The EFI HTTP protocol (29.6) supports versions 1.0 and 1.1 (`HttpVersion10`, `HttpVersion11`), and methods GET, POST,
  PATCH, OPTIONS, CONNECT, HEAD, PUT, DELETE, TRACE (29.6.6). The caller sets headers; the driver builds the request line
  from the URL, deriving port 80 or 443 from the scheme if none is given. A single TCP connection to a host is kept and
  reused while the host name is unchanged (29.6.6, 29.6.8).
- Response bodies are read in caller-sized pieces (29.6.8); the example code in 29.6.9.1 reads `Content-Length` from the
  response headers to know when the download is complete. The status-code enumeration includes 3xx values 300 to 305, 307
  and 308 (29.6.6 "EFI_HTTP_STATUS_CODE"), but **nothing says HTTP Boot follows redirects**.
- A callback protocol, `EFI_HTTP_BOOT_CALLBACK_PROTOCOL` (24.7.11 to 24.7.13), is invoked for each DHCP4/DHCP6 packet and
  each HTTP request, response, entity-body chunk and authentication event; it exists so a platform can observe or veto.

## 5. NBP type, ISO and RAM disk (24.7.1, 24.7.3.1, 13.1.2, 10.3.5.9)

- The boot file is either a UEFI-formatted executable for the machine type, or "a binary image which contains a
  UEFI-compliant file system" that is mounted as a RAM disk (24.7.1, 13.1.2).
- For the second kind `LoadFile()` returns the `EFI_WARN_FILE_SYSTEM` status and a RAM disk mapped over the returned
  buffer is registered (13.1.2).
- The device path after the download gets a RAM-disk node appended after the URI node (24.7.3.1): the example uses a URI
  ending in `boot.iso` and the disk type GUID `3D5ABD30-4175-87CE-6D64-D2ADE523C4BB`, which 10.3.5.9 defines as the
  *virtual CD* (ISO image in volatile memory). 10.3.5.9 also defines the virtual disk GUID (raw disk in volatile memory),
  `77AB535A-45FC-624B-5560-F7B281D1F96E`, and persistent-memory variants.
- **How the driver decides** between executable and RAM disk (by PE header, by file name suffix, by media type) is **not
  specified**. The only suffix in the text is the `.iso` in an example URI. Treat suffix-based selection as unverified.
- Device-path nodes for the boot option (10.3.4.11, 10.3.4.22, 10.3.4.29): IPv4 node (type 3 sub-type 12, 27 bytes), URI node
  (type 3 sub-type 24, length 4 + n), DNS node (type 3 sub-type 31, length 5 + n, with an IsIPv6 flag); a DNS node is added
  only when name servers are known and is placed before the URI node (24.7.3.1). The boot manager is told to match on the
  presence of a URI node and not on the contents of the IP and URI nodes (24.7.3.1), because the driver rewrites them.
  With two stacks the driver makes two child handles, IPv4 and IPv6 (24.7.3.1).
- The URI device path text form carries the full URI. No maximum URI length is stated in the corpus.

## 6. DHCPv6 equivalents

HTTP Boot (24.7.9.1.1 to 24.7.9.1.4): the client multicasts a SOLICIT to port 547 with: option 6 (option request) asking
for option 59 (boot file URL), option 60 (boot file parameters), option 23 (DNS servers) and option 16 (vendor class);
option 1 (client identifier); **option 16** vendor class data `HTTPClient:Arch:XXXX:UNDI:YYYZZZ`; **option 61** client
architecture type with 0x0F or 0x10; **option 62** client network interface identifier if UNDI. A server recognising the
extensions must answer the ADVERTISE with option 16 carrying `HTTPClient`. Boot URI comes from option 59, optional boot
parameters from option 60 (may be omitted), name servers from option 23, address from the IA option. The REQUEST repeats
the SOLICIT content; the server unicasts a REPLY. Option numbers 59 to 62 here match the RFC 5970 names; cite RFC 5970 for the option formats.

PXE over IPv6, "Netboot6" (24.3.18): the DHCPv4 option set (siaddr/54, 67, 13, 60, 93, 94) maps to option 59 (next server
plus file name), 60 (size in 512-octet units), 16 (vendor class, example enterprise number 343 with data
`PXEClient:Arch:00006:UNDI:003016`), 61, 62. A DUID-UUID (type 4) is used to report the platform identifier. The URL example
form is `tftp://[addr];mode=octet` (server only) or `tftp://[addr]/FILE;mode=octet`. Steps (24.3.18.2): SOLICIT with the
tags above; ADVERTISE from DHCP6 or Proxy DHCP6; REQUEST/REPLY for the address when one was selected; then the client sends a
REQUEST to the boot server on **port 4011** with the same tags; the boot server unicasts a REPLY with the NBP name and
size; TFTP on port 69.

Proxy DHCP6 (24.3.18.3): the netboot6 options may come from the DHCP6 service or a proxy. Two placements:

1. Proxy on the same host as DHCP6: it listens on **4011** because it cannot share 547 with the DHCP6 service. The client
   knows to ask it because the DHCP6 ADVERTISE carries a vendor class option with the `PXEClient` tag and **no** boot file
   URL. The client does not put option 16 in its option request, yet the server must still reply with `PXEClient` to start
   proxy mode; the client accepts the bare string `PXEClient` as enough.
2. Proxy on a different host: it listens on **547** and answers in parallel with the DHCP6 service.

The proxy ADVERTISE gives the boot server address through the boot file URL; the DHCP6 service gives the address through
the IA option (24.3.18.2.2).

## 7. DHCPv4 ProxyDHCP and port 4011

UEFI 2.11 defines the client side only. It confirms: the Dhcp() call caches an address-bearing ACK and a separate proxy
offer in the mode structure (`ProxyOfferReceived`, `ProxyOffer`, 24.3.1); the `Discover()` call takes a server list and
uses broadcast, multicast or unicast to boot servers (24.3.9); the offer packet buffer is the fixed 1472-byte union with
an options area of 56 bytes in the v4 view (24.3.2, an artifact of the struct, not a wire limit). Port 4011 is stated
only for the IPv6 text (24.3.18). **The IPv4 ProxyDHCP packet layout, the port 4011 request for IPv4 and the vendor
encapsulated option 43 sub-options are the Intel PXE specification's** (24.3.1 defers to it) and are still unread
(`src.intel-pxe`).

## 8. Not in the specification (could not find)

- Exact request headers HTTP Boot sends (Host, User-Agent, Accept, Range, Connection), and whether it sends HEAD before GET
  or GET with Range. Only GET (and optionally HEAD with a proxy) is mentioned.
- Whether chunked transfer coding is accepted, and whether `Content-Length` is required (29.6.9.1's sample reads it; no
  normative text).
- Redirect handling, maximum URI length, maximum image size, TCP/HTTP timeouts for HTTP Boot (29.6.5 sets
  `TimeOutMillisec`, zero meaning a default that is not given).
- How NBP type is detected (see section 5).
- A DHCPv4 option 55 list as option numbers. Option 77 use. The vendor encapsulated sub-options for PXE (Intel).
- What Hyper-V Generation 2 firmware actually sends; capture only (`hv.fixtures`).
- Retry timing for DHCPv6 beyond what RFC 9915 sets; 29.3.6 exposes `SolicitRetransmission` for the caller.
