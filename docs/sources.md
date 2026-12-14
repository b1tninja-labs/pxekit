# pxekit sources: the specification spine

Written 2026-12-05 (M0). **In primarysource** means a tool of the `primarysource` MCP server serves it, with a ref (the
RFC series: `rfc_*`). **In D:\reference** means the file is on disk but no MCP tool serves it. **Web-read** means it was
reached through a fetch or search tool in this session that **summarised** the page or returned only snippets, so key
names below are leads to re-read raw (`ROADMAP.md` row `src.recheck`), not verified text. **Not found** means searched
and absent. Nothing here quotes a specification, and no row in `ROADMAP.md` takes a port, option number, sub-option code,
architecture value or section number from memory.

**Local paths.** Paths that begin `D:\` in this file are on the author's machine and are not part of this repository. They, the `primarysource` server and its checkouts are recorded as provenance only.

## How the catalog was reached

- primarysource tool groups used: `rfc_*` (info, outline, read, grep, errata). The RFC corpus answered every RFC row.
  `rfc_info` gives status and successor; both obsolete documents found are named in `docs/rfc-map.md`.
- primarysource also exposes itu, nist, usb, bluetooth, iso, gm, sae, fido, w3c and openspecs. None of them was searched for
  PXE, ProxyDHCP or HTTP Boot content: they are not where such a document lives. **The `openspecs` and `iso` corpora were
  not searched for Hyper-V WMI classes**; that is for the Hyper-V research document (`docs/research/hyperv-network-boot.md`).
- `D:\reference\uefi\pages\uefi-2.11` holds UEFI 2.11 as HTML, with chapters on PXE Base Code and HTTP Boot. It is not
  served by an MCP tool in this session (the `bootkit` sources file records the same). It was read here with a script
  that lists headings and extracts the passages the rows cite.
- The Intel PXE Specification is in no primarysource corpus. A third-party mirror copy was text-extracted on 2026-12-05 and is
  kept in `D:\reference\pxe\` (see the Intel row below); Intel's own copy was not reachable.

## RFCs

All RFCs are **in primarysource**, with status, successor and errata in `docs/rfc-map.md`. The two facts that change
what a reader of the brief would assume:

| Source | Used for | State |
|---|---|---|
| RFC 8415 | none | In primarysource, **obsolete**: RFC 9915 replaces it. Every DHCPv6 row cites RFC 9915 |
| RFC 4578 2.1 | `pxe.opt93` | In primarysource, **informational**, with verified erratum 4624 swapping the EFI BC and EFI x86-64 values (type 7 is x64 UEFI) |
| RFC 9112 | `http.*` | In primarysource, current, updated by RFC 9931 (protocol-upgrade security; no row) |
| RFC 7233 (range requests) | none | Obsolete; RFC 9110 14 replaces it (RFC 9110 lists it as obsoleted) |
| RFC 2616, 7230 | none | Obsolete; do not cite |

## UEFI specification 2.11 (in D:\reference, not in primarysource)

| Source | Used for | State |
|---|---|---|
| UEFI 2.11 chapter 24, `24_Network_Protocols_SNP_PXE_BIS.html`: 24.3 PXE Base Code Protocol (24.3.18 Netboot6: DHCP6 options for PXE, IPv6-based PXE boot, Proxy DHCP6) | `pxe.*`, `dhcp6.vendor-class`, `dhcp6.proxy` | **Read raw 2026-12-05** (`D:\reference\uefi\pages\uefi-2.11\24_Network_Protocols_SNP_PXE_BIS.html`; notes in `docs/research/uefi-network-boot-notes.md`). Describes the client side as UEFI implements it: `PXEClient:Arch:xxxxx:UNDI:yyyzzz` class identifier, proxy offers, the boot-server request to port 4011 in the IPv6 text. **The IPv4 ProxyDHCP packet layout is not specified here**; it is the Intel specification's |
| UEFI 2.11 24.7 HTTP Boot (24.7.1 to 24.7.13) | `httpboot.*`, `hv.gen2.http` | **Read raw 2026-12-05** (same file; notes in `docs/research/uefi-network-boot-notes.md`). Boot from URL, message exchange with and without the DHCP client extensions, IPv4 and IPv6, DNS query, HTTP download, proxy host, the HTTP Boot callback protocol. Architecture codes 0x0F (x86) and 0x10 (x64) and the class identifier `HTTPClient:Arch:XXXX:UNDI:YYYZZZ` appear in 24.7.4.1; re-read raw: option 55, 60, 93, 94, 97 and DHCPv6 59 to 62 confirmed; the HTTP request headers, HEAD/Range, chunked and redirect behaviour are **not specified** (notes section 8) |
| UEFI 2.11 chapter 29, `29_Network_Protocols_ARP_and_DHCP.html`: 29.2 DHCP4, 29.3 DHCP6, 29.6 EFI HTTP protocols | context for what the client firmware parses | **Read raw 2026-12-05** (`D:\reference\uefi\pages\uefi-2.11\29_Network_Protocols_ARP_and_DHCP.html`); protocol interfaces of the client, not wire formats; 29.6 gives HTTP methods, versions and status enumeration only |
| UEFI 2.11 chapter 30, `30_Network_Protocols_UDP_and_MTFTP.html`: 30.3 MTFTPv4, 30.4 MTFTPv6 | context for the client TFTP | In D:\reference (not read raw this pass); **MTFTP is not built** |
| UEFI 2.11 chapter 16, iSCSI Boot | none | In D:\reference; out of scope (`PLAN.md`) |
| UEFI 2.11 Appendix E (UNDI), Appendix A (GUID formats), Appendix Q (references) | `pxe.opt94`, `pxe.opt97` byte order | In D:\reference (Appendix Q read raw 2026-12-05; the others not). Related raw reads: `13_Protocols_Media_Access.html` 13.1.2 (RAM disk on `EFI_WARN_FILE_SYSTEM`), `10_Protocols_Device_Path_Protocol.html` 10.3.4.11, 10.3.4.22, 10.3.4.29, 10.3.5.9, `03_Boot_Manager.html` 3.1.2, 3.5.2. Appendix Q lists no URL for the Intel PXE specification; it only names it |

## PXE and boot-server specifications (not in any corpus)

| Source | URL | Used for | State |
|---|---|---|---|
| Intel Preboot Execution Environment (PXE) Specification, Version 2.1, 20 September 1999 | `https://wiki.cs.umbc.edu/images/3/3d/Pxespec.pdf` (third-party mirror); RFC 4578 cites `http://www.pix.net/software/pxeboot/archive/pxespec.pdf`; accessed 2026-12-05 | `pxe.opt43.*`, `pxe.proxy.*`, boot-server exchange, DHCP packet layout for PXE, port 4011 for IPv4 | **Read raw (text-read) 2026-12-05, from the mirror only.** PDF 1.2, 502352 bytes, sha256 `7e3e3103b18904d013b579ed53e42ebee1c7d6d06edc31af45f7e383f0ead41a` (identical to the hash the planning pass recorded), saved outside every repository; `pdftotext -layout` and `-raw` both extract it (the earlier "compressed, cannot extract" note was a tool limit, not a property of the file). Text kept in `D:\reference\pxe\` (README there holds the provenance). Notes with section and printed-page numbers: `docs/research/intel-pxe-spec-notes.md`. Still **unverified against Intel's own copy**: `download.intel.com/design/archives/wfm/downloads/pxespec.pdf` returns 403, the RFC 4578 URL at pix.net fails the TLS handshake and its http form returns an empty reply, and archive.org answered 429 for every snapshot. The option 60 string form, sub-option codes 6 to 10 and 71, the discovery-control bits, the menu-prompt timeout rules and the multicast, broadcast, unicast order were cross-checked against the Intel Internet-Draft (row below, now opened and saved); the boot-server type table, bits 3 and the credentials sub-options are in the mirror only. Row `src.intel-pxe` |
| Intel draft-henry-remote-boot-protocol (datatracker) | `https://datatracker.ietf.org/doc/html/draft-henry-remote-boot-protocol-00` | context | **Text-read 2026-12-05** from `https://www.ietf.org/archive/id/draft-henry-remote-boot-protocol-00.txt` (36190 bytes, sha256 `799c1e46cd67506e02bbe37fd6ad32a5726fa7fb28bcdd50e97288888527dfe7`, saved in `D:\reference\pxe\`). A 24 June 1999 expired Internet-Draft by Intel authors; used only as an independent cross-check of `src.intel-pxe` (it differs from the specification in places, see the notes file); not a source for any row by itself |
| IANA DHCP parameters, BOOTP parameters, DHCPv6 parameters | `https://www.iana.org/assignments/dhcpv6-parameters/dhcpv6-parameters.xhtml` (anchor `#processor-architecture`) | `pxe.opt93`, `httpboot.arch`, `dhcp6.client-arch` | **Read raw 2026-12-05** (csv and both pages fetched and parsed; hashes, the full architecture table and the option numbers checked are in `docs/research/iana-registries-notes.md`). x86 BIOS 0, x86 UEFI 6, x64 UEFI 7, EBC 9, ARM UEFI 10 and 11, x86 and x64 UEFI HTTP boot 0x0F and 0x10, entries to 0x29; DHCPv6 options 16, 59 to 62 agree with RFC 5970, and IA_TA (code 4) is marked Obsolete. DHCPv4 options 43, 55, 60, 61, 93, 94, 97 and 128 to 135 ("PXE - undefined (vendor specific)") confirmed. Row `src.iana` |
| Hyper-V, Msvm WMI classes (`Msvm_VirtualSystemSettingData` BootSourceOrder, `Msvm_BootSourceSettingData`, `Msvm_BootSourceComponent`, `AddBootSourceSettings`, the emulated and synthetic Ethernet port setting data) | `https://learn.microsoft.com/windows/win32/hyperv_v2/msvm-virtualsystemsettingdata`, `.../msvm-bootsourcesettingdata`, `.../msvm-bootsourcecomponent` | `hv.bootorder`, `hv.gen1.legacy` | **Web-read through search snippets only; no page opened.** The snippets say BootSourceOrder is a string array on the virtual system setting data, that an older reference also lists a `BootOrder` array, and that the three classes link boot sources to the settings. The class that holds a Generation 1 legacy adapter (emulated Ethernet port) was **not confirmed**. Take the findings of `docs/research/hyperv-network-boot.md`, not these |
| Hyper-V Generation 1 versus Generation 2 virtual machine documentation (Learn) | not fetched | `hv.gen1.legacy`, `hv.gen2.*` | **Not read when this table was written.** Left to the Hyper-V research document (2026-12-05, later: the Learn pages are now on disk and two were read, see "Sources added after M0") |

## Sources added after M0 (recon2, 2026-12-05)

Each row says which route serves it. **Served by an MCP tool** means a tool of a server running in this session answered a call. **On disk only** means the files exist but no tool in this session serves them. The `primarysource` server of this session runs from `D:\venvs\primarysource-main`; the tools it offers here are `rfc_*`, `itu_*`, `nist_*`, `usb_*`, `bluetooth_*`, `gm_*`, `iso_*` and `sae_*`, with `openspecs_*`, `fido_*` and `w3c_*` from sibling servers, and there is no `iana_*`, `uefi_*`, `msdocs_*` or `draft_*` tool. Branches of `D:\code\primarysource` that build such corpora exist (`iana-fresh`, `iana-index`, `iana-links`, `claude/msdocs-hyperv-pktmon`, `claude/uefi-acpi-corpus-4a8fda`); whether the checkout that server runs includes them was not checked. **Read** means a section was opened in this pass and the sentence used below comes from it; **available, not yet read** means the source exists and nothing was opened.

| Source | Route | State | What the read gave, or what is missing |
|---|---|---|---|
| IANA registries (`dhcpv6-parameters.xml`, `bootp-dhcp-parameters.xml` and the rest of the set) | On disk only: `D:\reference\iana\*.xml` with `manifest.json` (fetched 2026-12-05T18:29:08Z, sha256 per file); no `iana_*` tool in this session | **Read** (the `processor-architecture` registry, lines 1768 to 1900 of `dhcpv6-parameters.xml`) | Agrees with `docs/research/iana-registries-notes.md`: the "boot from http" entries (x86, x64, EBC, ARM 32 and ARM 64 UEFI) are present. `src.iana` was already `[ok]` from the raw web read; this is the on-disk copy of the same registry |
| UEFI 2.11 | On disk only: `D:\reference\uefi\pages\`; no `uefi_*` tool in this session | Read raw earlier the same day (chapters 24 and 29, see the UEFI table above) | Unchanged. Chapter 30 (MTFTP) and Appendices A and E are available, not yet read |
| MS-DHCPE (DHCP extensions) | **Served by an MCP tool**: `openspecs_*` (search, read, outline) answered in this session; the catalog entry that held 0 pages in `docs/research/standards-and-corpus-gaps.md` now has pages | **Read** (`openspecs:MS-DHCPE§2.2.2`; search hits in §2.2.2.4, §2.2.2.5, §3.2.5.3, §4 and §9 seen as snippets only) | Option 43 in the Microsoft client and server profile defines only Microsoft sub-options (0x01, 0x02, 0x03, 0x5E, 0x5F and ANDROID_METERED); it defines nothing about PXE, so it is not a source for any `pxe.*` row |
| MS-DHCPF (DHCP failover) | Served by an MCP tool (`openspecs_outline` returned the full table of contents) | Outline only; **available, not yet read** | Failover between two Microsoft DHCP servers; pxekit has no failover, so no row cites it |
| MS-WDSOSD (WDS OS deployment protocol) | Served by an MCP tool (a search for "Windows Deployment Services PXE" returned §2.2, §2.2.10 and §3.1.5.9) | Search snippets only; **available, not yet read** | Matters only if the lab is pointed at a real WDS server. The other `MS-WDS*` documents were not looked for in this pass |
| Hyper-V generation, firmware and network-adapter pages (`hyperv-generation.md`, `hyperv-set-vmfirmware.md`, `hyperv-add-vmnetworkadapter.md`, `hyperv-create-vm.md`) | On disk only: `D:\reference\msdocs\raw\`; no `msdocs_*` tool in this session | **Read** (`hyperv-generation.md` lines 190 to 260 and `hyperv-set-vmfirmware.md` near line 426); the other two are available, not yet read | PXE boot with a legacy network adapter is supported in Generation 1 and not in Generation 2; PXE boot with a standard network adapter is supported in Generation 2 and not in Generation 1; a Generation 2 guest network-boots with IPv4 by default and `Set-VMFirmware` selects the IP protocol (`hv.gen1.legacy`, `hv.gen2.pxe`, owner decision D3). The `Msvm_*` WMI class pages were not read in this pass, so `hv.bootorder` stays `(web-read)` |
| pktmon pages (`pktmon.md`, `pktmon-start.md`, `pktmon-filter-add.md`, `pktmon-etl2pcap.md`, `pktmon-command.md`) | On disk only, same directory | **Read** (`pktmon-etl2pcap.md`, syntax and output-filtering sections); the others are available, not yet read | `pktmon etl2pcap <file> [--out <name>] [--drop-only] [--component-id <id>]` writes pcapng, which does not distinguish flowing from dropped packets or components, so a capture can hold a packet once per component; `docs/fixtures.md` already says so and `pcap2fixture` reads pcapng. The elevation and MAC-filter questions under Unverified are not settled by this page |
| pcap and pcapng file-format drafts | On disk only: `D:\reference\draft\draft-ietf-opsawg-pcap\09`, `D:\reference\draft\draft-ietf-opsawg-pcapng\06` and `draft-ietf-opsawg-pcaplinktype`, each with `status.json`; no `draft_*` tool in this session | **Available, not yet read** | The source `pcap2fixture` should cite for the block layout; its pcapng handling has not been checked against the draft |

## Not found

- (Resolved 2026-12-05) A plain-text copy of the Intel PXE Specification 2.1: extracted from the third-party mirror PDF into
  `D:\reference\pxe\`. Still not found: Intel's own copy, and any copy that is not that mirror.
- A specification of ProxyDHCP outside the Intel document: no RFC defines it, and UEFI 2.11 describes only the client side.
- (Resolved 2026-12-05) The DHCPv4 vendor encapsulation sub-option codes for PXE: now read from the Intel text mirror and recorded in
  `docs/research/intel-pxe-spec-notes.md` section 4; audited against `pxekit-dhcp` in section 10 there.
- A Microsoft document on what a Hyper-V guest firmware sends in options 60, 93, 94 and 97: only packet captures answer
  it (`hv.fixtures`, owner decision D7).
- Real Hyper-V captures: none exist. `fixtures/synthetic/` is built from the encoders and the RFCs and is evidence of nothing
  about Hyper-V (`docs/fixtures.md`).
- Any use of PXE or HTTP Boot content in the `primarysource` corpora other than rfc: not searched (no reason to expect it).

## Unverified

- pktmon flag spellings used by `scripts/capture-hyperv.ps1` were read on Microsoft Learn on 2026-12-05 (`pktmon start`, `pktmon filter add`, `pktmon etl2pcap`, the pktmon overview); the elevation requirement, MAC filter spelling and etl2pcap timestamp fidelity were not stated there. Never run on a host.

- Every remaining web-read name above (the Hyper-V Learn classes; the IANA and Intel rows are no longer web-read) came through a summarising fetch tool or a search snippet. `src.recheck` re-fetches raw text,
  records sha256 and date, and confirms each key name before a row is built.
- Name: `pxekit` was not checked for crates.io, PyPI or trademarks (the scaffold's README says the name is not reserved).

## Boot assets

Upstream pages for the boot binaries a lab would fetch (iPXE builds, shim, wimboot), their licences and what integrity data
they publish are in `docs/assets.md`, read 2026-12-05 through a summarising fetch tool and so also to be re-read raw. No
binary was downloaded; `scripts/fetch-assets.ps1` and `assets.lock.json` are the owner's fetch-and-pin path.
