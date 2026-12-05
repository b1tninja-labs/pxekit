# IANA registries read for pxekit

Written 2026-12-05. Read raw (the page and the registry csv were fetched and parsed, not summarised) from
`https://www.iana.org/assignments/` on 2026-12-05. Nothing from the registries is kept in this repository except the
facts below. Used by ROADMAP rows `src.iana`, `pxe.opt93`, `httpboot.arch`, `dhcp6.client-arch`, `hv.arch-observed`.

| Document | URL | Page "Last Updated" | sha256 of the bytes read |
|---|---|---|---|
| Processor Architecture Types (csv) | `https://www.iana.org/assignments/dhcpv6-parameters/processor-architecture.csv` | see the DHCPv6 page | `da68198e6546cf40121975837e212b10543b200f6d896c7811d747daf54ba615` (2768 bytes) |
| DHCPv6 parameters (page) | `https://www.iana.org/assignments/dhcpv6-parameters/dhcpv6-parameters.xhtml` | 2026-09-01 | `c804f1f88d647acce30abdbc446d9692a2b521078daa3998783220cffda5267b` (102871 bytes) |
| BOOTP/DHCP parameters (page) | `https://www.iana.org/assignments/bootp-dhcp-parameters/bootp-dhcp-parameters.xhtml` | 2026-02-02 | `85c7759fb1d6cbbd2f6bfd700adc22dbbc5cb149633ac2b994369b1769c5695e` (110236 bytes) |

The registry says: registration procedure Expert Review; references RFC 5970 and RFC 9915. The first DHCPv6 page
fetch answered a redirect (302) and was followed.

## Processor Architecture Types (the csv, in full)

| Type | Name in the registry | Reference |
|---|---|---|
| 0 | x86 BIOS | RFC 5970, RFC 4578 |
| 1 | NEC/PC98 (DEPRECATED) | same |
| 2 | Itanium | same |
| 3 | DEC Alpha (DEPRECATED) | same |
| 4 | Arc x86 (DEPRECATED) | same |
| 5 | Intel Lean Client (DEPRECATED) | same |
| 6 | x86 UEFI | same |
| 7 | x64 UEFI | same |
| 8 | EFI Xscale (DEPRECATED) | same |
| 9 | EBC | same |
| 0x0A (10) | ARM 32-bit UEFI | RFC 5970 |
| 0x0B (11) | ARM 64-bit UEFI | RFC 5970 |
| 0x0C (12) | PowerPC Open Firmware | Thomas Huth |
| 0x0D (13) | PowerPC ePAPR | Thomas Huth |
| 0x0E (14) | POWER OPAL v3 | Jeremy Kerr |
| 0x0F (15) | x86 uefi boot from http | Samer El-Haj-Mahmoud |
| 0x10 (16) | x64 uefi boot from http | same |
| 0x11 (17) | ebc boot from http | same |
| 0x12 (18) | arm uefi 32 boot from http | same |
| 0x13 (19) | arm uefi 64 boot from http | same |
| 0x14 (20) | pc/at bios boot from http | same |
| 0x15 (21) | arm 32 uboot | Joseph Shifflett |
| 0x16 (22) | arm 64 uboot | same |
| 0x17 (23) | arm uboot 32 boot from http | same |
| 0x18 (24) | arm uboot 64 boot from http | same |
| 0x19 (25) | RISC-V 32-bit UEFI | Dong Wei |
| 0x1A (26) | RISC-V 32-bit UEFI boot from http | same |
| 0x1B (27) | RISC-V 64-bit UEFI | same |
| 0x1C (28) | RISC-V 64-bit UEFI boot from http | same |
| 0x1D (29) | RISC-V 128-bit UEFI | same |
| 0x1E (30) | RISC-V 128-bit UEFI boot from http | same |
| 0x1F (31) | s390 Basic | Hendrik Brueckner |
| 0x20 (32) | s390 Extended | same |
| 0x21 (33) | MIPS 32-bit UEFI | Jiading Zhang |
| 0x22 (34) | MIPS 64-bit UEFI | same |
| 0x23 (35) | Sunway 32-bit UEFI | same |
| 0x24 (36) | Sunway 64-bit UEFI | same |
| 0x25 (37) | LoongArch 32-bit UEFI | LI Chao |
| 0x26 (38) | LoongArch 32-bit UEFI boot from http | same |
| 0x27 (39) | LoongArch 64-bit UEFI | same |
| 0x28 (40) | LoongArch 64-bit UEFI boot from http | same |
| 0x29 (41) | arm rpiboot | Peter Harper |
| 0x2A to 0xFFFF | Unassigned | |

What this settles: type 7 is x64 UEFI and type 9 is EBC, as RFC 4578 erratum 4624 says; 0x0F and 0x10 (UEFI 2.11
24.7.4.1.1) are the x86 and x64 UEFI HTTP Boot values. `Arch::is_http_boot` in `pxekit-dhcp` lists the "boot from http"
entries above (0x0F to 0x14, 0x17, 0x18, 0x1A, 0x1C, 0x1E, 0x26, 0x28).

## Option numbers checked on the two pages

- DHCPv4: 43 Vendor Specific Information (RFC 2132), 55 Parameter Request List, 60 Class Identifier, 61 Client
  Identifier, 93 Client System Architecture and 94 Client Network Device Interface (RFC 4578), 97 UUID/GUID-based
  Client Identifier (RFC 4578), and **128 to 135 "PXE - undefined (vendor specific)" (RFC 4578)**.
- DHCPv6: 16 OPTION_VENDOR_CLASS, 4 OPTION_IA_TA (status Obsolete, RFC 9915), 25 OPTION_IA_PD, 59 OPT_BOOTFILE_URL,
  60 OPT_BOOTFILE_PARAM, 61 OPTION_CLIENT_ARCH_TYPE, 62 OPTION_NII (RFC 5970).

`IA_TA` in RFC 9915 (read through `rfc_read`): section 24 says the "Option Codes" registry status is "Obsolete" for
"IA_TA (option code 4)" and UNICAST (option code 12); section 21.5 obsoletes the option (SHOULD NOT be sent, SHOULD be
ignored when received); section 16.12 still says a server MUST discard an Information-request that "includes an IA
option". `pxekit-dhcp` keeps discarding one carrying code 4.
