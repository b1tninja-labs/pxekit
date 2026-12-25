# Where every RFC claim in this repository comes from

Every row was read through the `primarysource` `rfc_*` tools (`rfc_info`, `rfc_outline`, `rfc_read`, `rfc_grep`,
`rfc_errata`) on 2026-12-05, except the RFC 1534, RFC 5612 and RFC 6585 rows, read on 2026-12-25. No number, section or status here is from memory. Specifications outside the RFC series are
in [sources.md](sources.md). "Errata" counts are as the tool reported them; the verified ones that touch a row are
listed in "Errata that matter".

## The spine

| Document | Title | Status | Published | Errata (at reading) | Used for |
|---|---|---|---|---|---|
| RFC 951 | Bootstrap Protocol | Draft Standard, current; updated by RFC 1395, 1497, 1532, 1542, 5494 | 1985-09 | 0 verified (1 on file) | the BOOTP message format and plain-BOOTP clients (`dhcp4.header`, `dhcp4.bootp`) |
| RFC 1534 | Interoperation Between DHCP and BOOTP | Draft Standard, current | 1993-10 | 1 verified (545, technical, section 2) | BOOTP clients of a DHCP server: support is optional, automatic addresses are off by default and get an infinite lease (section 2, `dhcp4.bootp`) |
| RFC 1542 | Clarifications and Extensions for the Bootstrap Protocol | Draft Standard, current; obsoletes RFC 1532; updates RFC 951 | 1993-10 | 1 verified | relay behaviour (`dhcp4.relay`, `dhcp4.bootp`) |
| RFC 2131 | Dynamic Host Configuration Protocol | Draft Standard, current; updated by RFC 3396, 4361, 5494, 6842 | 1997-03 | 7 verified, all editorial | the DHCPv4 exchange and server behaviour (sections 2, 4.1, 4.3.1 to 4.3.6) |
| RFC 2132 | DHCP Options and BOOTP Vendor Extensions | Draft Standard, current; updated by RFC 3442, 3942, 4361, 4833, 5494 | 1997-03 | 2 verified (486 technical, 2305 editorial) | option format (2), vendor specific information (8.4), overload (9.3), message type (9.6), TFTP server name and bootfile name (9.4, 9.5), vendor class identifier (9.13) |
| RFC 3396 | Encoding Long Options in DHCPv4 | Proposed Standard, current; updates RFC 2131 | 2002-11 | none | repeated and over-255-byte options (`dhcp4.options.long`) |
| RFC 3942 | Reclassifying DHCPv4 Options | Proposed Standard, current; updates RFC 2132 | 2004-11 | 0 verified (1 on file) | options 128 to 223 are publicly defined (`pxe.opt128-135`) |
| RFC 4361 | Node-specific Client Identifiers for DHCPv4 | Proposed Standard, current; updated by RFC 5494 | 2006-02 | 1 verified | client identifier forms (`dhcp4.clientid`) |
| RFC 6842 | Client Identifier Option in DHCP Server Replies | Proposed Standard, current; updates RFC 2131 | 2013-01 | none | echoing the client identifier (`dhcp4.clientid`) |
| RFC 5494 | IANA Allocation Guidelines for ARP | Proposed Standard, current | 2009-04 | none | updates RFC 951, 2131, 2132, 4361 (the ARP name spaces); noted, not implemented |
| RFC 4578 | DHCP Options for the Intel PXE | **Informational**, current | 2006-11 | 1 verified (4624, technical, section 2.1) | options 93, 94, 97 and the 128 to 135 request (`pxe.opt93`, `pxe.opt94`, `pxe.opt97`, `pxe.opt128-135`) |
| RFC 5071 | DHCP Options Used by PXELINUX | Informational, current | 2007-12 | none | options 208 to 211 are PXELINUX's; **not implemented**, listed so nobody reads them as PXE |
| RFC 5859 | TFTP Server Address Option for DHCPv4 | Informational, current | 2010-06 | none | option 150 (the number in use); not implemented, listed so it is not mistaken for option 66 |
| RFC 4702 | DHCP Client FQDN Option | Proposed Standard, current | 2006-10 | none | tolerated in requests, never required |
| RFC 1350 | The TFTP Protocol (Revision 2) | Internet Standard (STD 33), current; obsoletes RFC 783; updated by RFC 1782 to 1785 and 2347 to 2349 | 1992-07 | 2 verified (4971 editorial, 7167 technical, both section 6), 1 held | packets, transfer, termination (`tftp.packets`, `tftp.read`, `tftp.tid`, `tftp.modes`) |
| RFC 2347 | TFTP Option Extension | Draft Standard, current; obsoletes RFC 1782; updates RFC 1350 | 1998-05 | 1 verified | option negotiation and OACK (`tftp.options`); body is unnumbered in the tool |
| RFC 2348 | TFTP Blocksize Option | Draft Standard, current; obsoletes RFC 1783 | 1998-05 | none | `tftp.blksize` |
| RFC 2349 | TFTP Timeout Interval and Transfer Size Options | Draft Standard, current; obsoletes RFC 1784 | 1998-05 | none | `tftp.timeout-tsize` |
| RFC 7440 | TFTP Windowsize Option | Proposed Standard, current | 2015-01 | none | `tftp.windowsize` (sections 3, 4, 6) |
| RFC 9110 | HTTP Semantics | Internet Standard (STD 97), current; obsoletes RFC 2818, 7230 (part), 7231, 7232, 7233, 7235, 7538, 7615, 7694 | 2022-06 | 6 verified | GET and HEAD (9.3.1, 9.3.2), Content-Length (8.6), Date (6.6.1), Range (14), statuses (15) |
| RFC 9112 | HTTP/1.1 | Internet Standard (STD 99), current; obsoletes RFC 7230 (part); **updated by RFC 9931** | 2022-06 | 2 verified | message syntax, request line, body length, persistence (2, 3, 5, 6, 9, 11.2) |
| RFC 9931 | Security Considerations for Optimistic Protocol Transitions in HTTP/1.1 | Proposed Standard, current; updates RFC 9112 | 2026-03 | none | concerns protocol upgrade; this server does not upgrade, so no row; recorded because it updates the document the HTTP rows cite |
| RFC 6585 | Additional HTTP Status Codes | Proposed Standard, current; updates RFC 2616 | 2012-04 | 0 verified (1 on file) | 431 for an oversize header section (section 5, `http.status`) |
| RFC 3986 | URI: Generic Syntax | Internet Standard (STD 66), current; updated by RFC 7320, 8820 | 2005-01 | 2 verified | percent-encoding (2.1), authority and host (3.2), absolute URI (4.3), dot segments (5.2.4), malicious construction (7.2) |
| RFC 768 | User Datagram Protocol | Internet Standard (STD 6), current; updated by RFC 9868 | 1980-08 | none | transport of DHCP, TFTP |
| **RFC 9915** | DHCPv6 | **Internet Standard (STD 102), current; obsoletes RFC 8415** | 2026-01 | 1 verified | the DHCPv6 base; messages (8), relay (9), DUID (11), exchanges (18), options (21) |
| RFC 8415 | DHCPv6 | Proposed Standard, **OBSOLETE, obsoleted by RFC 9915**; obsoleted RFC 3315, 3633, 3736, 4242, 7083, 7283, 7550 | 2018-11 | 1 verified | cited by the brief that started this repository; **do not cite** |
| RFC 3315 | DHCPv6 | Proposed Standard, **OBSOLETE** (RFC 8415, then 9915) | 2003-07 | 7 verified | historic only |
| RFC 5970 | DHCPv6 Options for Network Boot | Proposed Standard, current | 2010-09 | none | boot file URL (3.1), parameters (3.2), client architecture type (3.3), network interface identifier (3.4), appearance (4), download protocol (5) |
| RFC 4291 | IPv6 Addressing Architecture | Draft Standard, current; updated by RFC 5952, 6052, 7136, 7346, 7371, 8064 | 2006-02 | 2 verified | link-local and multicast addresses for DHCPv6 binding (`srv.bind`) |
| RFC 8200 | IPv6 Specification | Internet Standard (STD 86), current; updated by RFC 9673 | 2017-07 | 2 verified | context only |
| RFC 7230 | HTTP/1.1 Message Syntax and Routing | Proposed Standard, **OBSOLETE** (RFC 9110, 9112) | 2014-06 | 8 verified | do not cite; superseded by the two documents above |
| RFC 5612 | Enterprise Number for Documentation Use | Informational, current | 2009-08 | none | enterprise number 32473 in the server's DUID-EN (section 2, `docs/dhcp6-wire.md`) |
| RFC 2119 | Key words | BCP 14, current; updated by RFC 8174 | 1997-03 | 8 verified | normative wording convention |

TFTP (the RFC 1350, 2347, 2348, 2349 and 7440 rows above) is implemented in the sibling crate `tftpkit`, which keeps its own record of those documents. The `tftp.*` rows in `ROADMAP.md` point at its tests, except `tftp.firmware-quirks`, which stays in pxekit.

## Errata that matter

| Document | Erratum | Section | Effect on this repository |
|---|---|---|---|
| RFC 4578 | 4624, verified, technical | 2.1 | The printed table has EFI BC at 7 and EFI x86-64 at 9; the erratum says they are swapped and that UEFI implementations report **7** for x64. `pxe.opt93` takes names from the IANA registry (`docs/sources.md`), never from the RFC table |
| RFC 1534 | 545, verified, technical | 2 | The text gives the DHCP message type option as 51; it is 53. The code treats a request without option 53 as BOOTP |
| RFC 2132 | 486, verified, technical | 9.6 | The range printed for the message type option is corrected by the erratum (`dhcp4.msgtype`) |
| RFC 1350 | 7167 (technical) and 4971 (editorial), both verified | 6 | The two disagree with each other about the datagram length that ends a transfer (and with the printed 516); `tftp.read` ends a transfer on a DATA packet with fewer data bytes than the block size and does not use the datagram length |
| RFC 2131 | 489, 490, 7177, 7367, 7368, 7369, 8719, all verified editorial | 3, 3.1, 3.2, 4.1 | typographical only; no behaviour changes |
| RFC 4291 | 3480 and 6848, both verified, technical | 2.7, Appendix A | interface-local multicast received from another node is discarded; the bytes inserted into a modified EUI-64 are 0xFF, 0xFE. No effect found: the lab server joins `ff02::1:2`, which is link scope, and builds no interface identifiers (errata read 2026-12-14) |
| RFC 8200 | 5256 (editorial) and 5945 (technical), both verified | 4.8, 4.5 | context only; no behaviour changes (errata read 2026-12-14) |

## User class (option 77)

RFC 3004, Proposed Standard, current, no errata (rfc_info 2026-12-05): section 4 defines the value as one or more
length-prefixed instances, each length non-zero, summing to the option length. `pxekit_dhcp::user_class` implements it
and additionally accepts a plain unprefixed string, the form iPXE sends: `ipxe.org/cfg/user-class` says so, and iPXE v2.0.0 `src/net/udp/dhcp.c` builds option 77 as the four bytes `iPXE` (both read raw 2026-12-14, `docs/sources.md`; neither is an RFC).

## Not in the RFC series

The Intel PXE Specification 2.1, the UEFI specification's PXE Base Code and HTTP Boot chapters, the IANA registries, and
the Hyper-V WMI pages are not RFCs. See [sources.md](sources.md). RFC 4578 is the only RFC that describes PXE, and it
describes three options of it; ProxyDHCP and the boot-server exchange on port 4011 are in no RFC read here.

## Not read

`rfc_search` was not used to look for further DHCP boot options (for example relay agent information, option 82) or for
an RFC that registers the HTTP boot client class; none was found by the documents above, and none is claimed absent.
