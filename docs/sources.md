# pxekit sources: the specification spine

Written 2026-12-05 (M0). **In primarysource** means a tool of the `primarysource` MCP server serves it, with a ref (the
RFC series: `rfc_*`). **In D:\reference** means the file is on disk but no MCP tool serves it. **Web-read** means it was
reached through a fetch or search tool in this session that **summarised** the page or returned only snippets, so key
names below are leads to re-read raw (`ROADMAP.md` row `src.recheck`), not verified text. **Not found** means searched
and absent. **Update 2026-12-14:** every source this file or a note marked web-read has since been fetched raw; see
"Web-read sources re-read raw". "In D:\reference" also describes the day it was written: see "Sources added after M0" for
what an MCP tool serves now. Nothing here quotes a specification, and no row in `ROADMAP.md` takes a port, option number, sub-option code,
architecture value or section number from memory.

**Local paths.** Paths that begin `D:\` in this file are on the author's machine and are not part of this repository. They, the `primarysource` server and its checkouts are recorded as provenance only.

## How the catalog was reached

- primarysource tool groups used: `rfc_*` (info, outline, read, grep, errata). The RFC corpus answered every RFC row.
  `rfc_info` gives status and successor; both obsolete documents found are named in `docs/rfc-map.md`.
- primarysource also exposes itu, nist, usb, bluetooth, iso, gm, sae, fido, w3c and openspecs. None of them was searched for
  PXE, ProxyDHCP or HTTP Boot content: they are not where such a document lives. **The `openspecs` and `iso` corpora were
  not searched for Hyper-V WMI classes**; that is for the Hyper-V research document (`docs/research/hyperv-network-boot.md`).
- `D:\reference\uefi\pages\uefi-2.11` holds UEFI 2.11 as HTML, with chapters on PXE Base Code and HTTP Boot. It is not
  served by an MCP tool in this session (the `bootkit` sources file records the same; a `uefi_*` tool serves it now, see
  "Sources added after M0"). It was read here with a script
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

Later (2026-12-14): the heading is out of date. `uefi_read` served UEFI 2.11 sections 24.7.4 and 24.7.4.1.1 (document
`uefi:uefi-2.11`); `uefi_search` failed that day (its index has schema version 1, the server reads version 2). The local
copy of `24_Network_Protocols_SNP_PXE_BIS.html` had sha256
`e0b662bce90979e12bb9981652e605e9e2219b1c8ac1c6f5216c6574a4d2e9ad`.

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
| Hyper-V, Msvm WMI classes (`Msvm_VirtualSystemSettingData`, `Msvm_BootSourceSettingData`, `Msvm_BootSourceComponent`, `AddBootSourceSettings`, the emulated and synthetic Ethernet port setting data, the management service) | `https://learn.microsoft.com/en-us/windows/win32/hyperv_v2/` | `hv.bootorder`, `hv.gen1.legacy` | **Read raw 2026-12-14** (hashes and key names under "Web-read sources re-read raw"). Until then these were search snippets only. `BootSourceOrder` is a string array on the virtual system setting data beside the `BootOrder` uint16 array; no page read says what the strings contain or which method writes the order. The Generation 1 legacy adapter is the emulated Ethernet port (`Msvm_EmulatedEthernetPortSettingData`); that page does not use the word "legacy", the 2013 blog ties the two |
| Hyper-V Generation 1 versus Generation 2 virtual machine documentation (Learn) | `msdocs:hyperv-generation` | `hv.gen1.legacy`, `hv.gen2.*` | **Read** (2026-12-05 from disk, see "Sources added after M0"; `msdocs:hyperv-generation`, ms.date 2025-06-18, sha256 `dfda9add4137e9dcaff96428459d7915f66dafd3e31483ffa78e82c7087a6182`) |

## Sources added after M0 (recon2, 2026-12-05)

Later (2026-12-14): the server now serves `iana_*`, `uefi_*`, `msdocs_*`, `draft_*` and `tianocore_*` as well. Calls to
`iana_lookup` and `iana_read` (`processor-architecture`, file updated 2026-09-01), `uefi_read`, `msdocs_info` and
`draft_list` (`draft-ietf-opsawg-pcap` -09, `-pcapng` -06, `-pcaplinktype` -18, the last expired 2026-10-09) answered.
The route column below describes 2026-12-05. The pcap and pcapng drafts are still not read.

Each row says which route serves it. **Served by an MCP tool** means a tool of a server running in this session answered a call. **On disk only** means the files exist but no tool in this session serves them. The `primarysource` server of this session runs from `D:\venvs\primarysource-main`; the tools it offers here are `rfc_*`, `itu_*`, `nist_*`, `usb_*`, `bluetooth_*`, `gm_*`, `iso_*` and `sae_*`, with `openspecs_*`, `fido_*` and `w3c_*` from sibling servers, and there is no `iana_*`, `uefi_*`, `msdocs_*` or `draft_*` tool in that session. Branches of `D:\code\primarysource` that build such corpora exist (`iana-fresh`, `iana-index`, `iana-links`, `claude/msdocs-hyperv-pktmon`, `claude/uefi-acpi-corpus-4a8fda`); whether the checkout that server runs includes them was not checked. **Read** means a section was opened in this pass and the sentence used below comes from it; **available, not yet read** means the source exists and nothing was opened.

| Source | Route | State | What the read gave, or what is missing |
|---|---|---|---|
| IANA registries (`dhcpv6-parameters.xml`, `bootp-dhcp-parameters.xml` and the rest of the set) | On disk only: `D:\reference\iana\*.xml` with `manifest.json` (fetched 2026-12-05T18:29:08Z, sha256 per file); no `iana_*` tool in that session | **Read** (the `processor-architecture` registry, lines 1768 to 1900 of `dhcpv6-parameters.xml`) | Agrees with `docs/research/iana-registries-notes.md`: the "boot from http" entries (x86, x64, EBC, ARM 32 and ARM 64 UEFI) are present. `src.iana` was already `[ok]` from the raw web read; this is the on-disk copy of the same registry |
| UEFI 2.11 | On disk only: `D:\reference\uefi\pages\`; no `uefi_*` tool in that session | Read raw earlier the same day (chapters 24 and 29, see the UEFI table above) | Unchanged. Chapter 30 (MTFTP) and Appendices A and E are available, not yet read |
| MS-DHCPE (DHCP extensions) | **Served by an MCP tool**: `openspecs_*` (search, read, outline) answered in this session; the catalog entry that held 0 pages in `docs/research/standards-and-corpus-gaps.md` now has pages | **Read** (`openspecs:MS-DHCPE§2.2.2`; search hits in §2.2.2.4, §2.2.2.5, §3.2.5.3, §4 and §9 seen as snippets only) | Option 43 in the Microsoft client and server profile defines only Microsoft sub-options (0x01, 0x02, 0x03, 0x5E, 0x5F and ANDROID_METERED); it defines nothing about PXE, so it is not a source for any `pxe.*` row |
| MS-DHCPF (DHCP failover) | Served by an MCP tool (`openspecs_outline` returned the full table of contents) | Outline only; **available, not yet read** | Failover between two Microsoft DHCP servers; pxekit has no failover, so no row cites it |
| MS-WDSOSD (WDS OS deployment protocol) | Served by an MCP tool (a search for "Windows Deployment Services PXE" returned §2.2, §2.2.10 and §3.1.5.9) | Search snippets only; **available, not yet read** | Matters only if the lab is pointed at a real WDS server. The other `MS-WDS*` documents were not looked for in this pass |
| Hyper-V generation, firmware and network-adapter pages (`hyperv-generation.md`, `hyperv-set-vmfirmware.md`, `hyperv-add-vmnetworkadapter.md`, `hyperv-create-vm.md`) | On disk only: `D:\reference\msdocs\raw\`; no `msdocs_*` tool in that session | **Read** (`hyperv-generation.md` lines 190 to 260 and `hyperv-set-vmfirmware.md` near line 426); the other two are available, not yet read | PXE boot with a legacy network adapter is supported in Generation 1 and not in Generation 2; PXE boot with a standard network adapter is supported in Generation 2 and not in Generation 1; a Generation 2 guest network-boots with IPv4 by default and `Set-VMFirmware` selects the IP protocol (`hv.gen1.legacy`, `hv.gen2.pxe`, owner decision D3). The `Msvm_*` WMI class pages were not read in this pass (they were on 2026-12-14, below) |
| pktmon pages (`pktmon.md`, `pktmon-start.md`, `pktmon-filter-add.md`, `pktmon-etl2pcap.md`, `pktmon-command.md`) | On disk only, same directory | **Read** (`pktmon-etl2pcap.md`, syntax and output-filtering sections); the others are available, not yet read | `pktmon etl2pcap <file> [--out <name>] [--drop-only] [--component-id <id>]` writes pcapng, which does not distinguish flowing from dropped packets or components, so a capture can hold a packet once per component; `docs/fixtures.md` already says so and `pcap2fixture` reads pcapng. The elevation and MAC-filter questions under Unverified are not settled by this page |
| pcap and pcapng file-format drafts | On disk only: `D:\reference\draft\draft-ietf-opsawg-pcap\09`, `D:\reference\draft\draft-ietf-opsawg-pcapng\06` and `draft-ietf-opsawg-pcaplinktype`, each with `status.json`; no `draft_*` tool in that session | **Available, not yet read** | The source `pcap2fixture` should cite for the block layout; its pcapng handling has not been checked against the draft |

## Web-read sources re-read raw (`src.recheck`, 2026-12-14)

Fetched as raw text or JSON and read on 2026-12-14 unless a row says otherwise. No binary was downloaded. "msdocs" rows
were read through the `primarysource` `msdocs_*` tools, whose retrieval date and sha256 are given. The other hashes are of
the bytes one `curl` fetch returned; the fetched copies were kept in a temporary directory and are not preserved. Learn and
ipxe.org pages can differ byte for byte between fetches (two did, `msvm-bootsourcecomponent` and `ipxe.org/secboot`), so a
hash records what was read and is not a check to repeat; Learn's `git_commit_id` is given where it was noted.

### Hyper-V and pktmon

| Source | sha256 and date | Key names and statements confirmed |
|---|---|---|
| `msdocs:msvm-virtualsystemsettingdata` (ms.date 2018-05-31, retrieved 2026-12-06) | `cbdfac0077fbc87faf18fa7ca4e2114802fb2f62816a82f9c50f1303e69613c9` | `BootOrder` uint16[] of 4 (0 Floppy, 1 CD-ROM, 2 IDE Hard Drive, 3 PXE Boot, 4 SCSI), default [0,1,2,3]; `BootSourceOrder` string[], read/write; `NetworkBootPreferredProtocol` 4096 IPv4, 4097 IPv6; `PauseAfterBootFailure`; `VirtualSystemSubType` `Microsoft:Hyper-V:SubType:1` and `:2`; `BIOSGUID`; `SecureBootEnabled`; `SecureBootTemplateId`, which the page says is changed with `ModifyVirtualSystem` |
| `msdocs:msvm-bootsourcesettingdata` | `6a91b41c751c61b8818d79e7e76034eac7a91d5a0294eae4a257deaf1dc25598` | derives from `CIM_SettingData`; `InstanceID` (key), `ElementName`, `BootSourceType` uint32 (0 Unknown, 1 Drive, 2 Network, 3 File), `OtherLocation`, `FirmwareDevicePath`, `BootSourceDescription`, `OptionalData` uint8[] (Windows 10); read-only |
| `msdocs:msvm-emulatedethernetportsettingdata` (updated_at 2025-06-14) | `ec1c13777f8ba808ea81c1e071d7c74a6a111b948b55e23474b6e0f0038ab236` | emulated Ethernet adapter, `ResourceSubType` "Microsoft Emulated Ethernet Port", `ResourceType` 10; `Address` and `StaticMacAddress` (default TRUE) changed with `ModifyResourceSettings` |
| `msdocs:msvm-syntheticethernetportsettingdata` | `7bcf0822e972da303b2071b9d0678796ca3b6bad20e49de04b22f6974f798957` | `ResourceSubType` "Microsoft:Hyper-V:Synthetic Ethernet Port"; `Address`, `StaticMacAddress` (default False), read-only, no method named for them |
| `msdocs:msvm-virtualsystemmanagementservice` | `852d00d24005efd2f9d6c39f653716ec2e59345be5b4e705c8f361ccaa6089a9` | lists `AddBootSourceSettings`, `RemoveBootSourceSettings`, `ModifySystemSettings`, `ModifyResourceSettings`; it lists no `ModifyVirtualSystem` |
| Learn `.../hyperv_v2/msvm-bootsourcecomponent` (updated_at 2021-01-07, git `6c0db431`) | `01d32e3f11e7e9e8551ddcb99dcdec849cd6049cbb8939e37fb6e336b96e4145` | derives from `CIM_Component`; associates `Msvm_BootSourceSettingData` to `Msvm_VirtualSystemSettingData`; `GroupComponent` (parent), `PartComponent` (child), read-only |
| Learn `.../msvm-virtualsystemmanagementservice-addbootsourcesettings` (git `6c0db431`; returned 404 on 2026-12-05) | `f557d1fd9f2c5aac6df5442e499f9f761b83308ed4f0ff586e46d4e54b0e098c` | `uint32 AddBootSourceSettings([in] CIM_VirtualSystemSettingData REF AffectedConfiguration, [in] string BootSourceSettings[], [out] CIM_SettingData REF ResultingBootSourceSettings[], [out] CIM_ConcreteJob REF Job)`; returns 0 or 4096; Windows 10, Server 2016 |
| Learn `.../powershell/module/hyper-v/set-vmbios` (ms.date 2016-12-20, git `0ef3f225`; not fetched before) | `bd91c5ad7e1edeffd4ac27320328c9c06de61d16c0cfdf620c88cc9e303b5777` | `-StartupOrder` values `CD`, `IDE`, `LegacyNetworkAdapter`, `Floppy`; `NetworkAdapter` and `VHD` are Generation 2 only |
| `msdocs:hyperv-set-vmfirmware` (ms.date 2016-12-20, retrieved 2026-12-05) | `af3a88dff140a542db5cc67b37f158b769e9da81da10b9a4a1f842db94a9bc2c` | `-BootOrder` (entries not specified are removed), `-FirstBootDevice`, `-PreferredNetworkBootProtocol` IPv4 or IPv6, `-PauseAfterBootFailure`; no `-IPProtocolPreference`; Generation 2 only |
| `msdocs:hyperv-add-vmnetworkadapter` (retrieved 2026-12-05) | `aaf276bed791d126d7052bbb0be37bd14cce425a17e0f6812ed138e6ce446f78` | `-IsLegacy`, `-StaticMacAddress` |
| Learn `.../powershell/module/hyper-v/set-vmnetworkadapter` (ms.date 2016-12-20) | `07f5ad80daa91e84906d8ffe0251155c5c1f874e8ecc71e8cd8aada1278a25ad` | `-DhcpGuard` drops DHCP messages from a VM that claims to be a server; `-PortMirroring`; `-MacAddressSpoofing` (the page's default value is "None", so it states no on or off default) |
| `msdocs:pktmon-command`, `pktmon-start`, `pktmon-filter-add`, `pktmon-etl2pcap` (ms.date 2021-06-24, retrieved 2026-12-05) | `7033174bdf241733f577d37becc40ce74701b6b14c0ac8d860caa032c6ec9896`, `e6766411e11bed25cc22abfa3c1bd7195bb5b5cb5af44f13104cd5793ddef2a7`, `b1ad877468b8ad9c0839fa4ed6012a9734de050576002272b7d90eb35d54146a`, `8e39e353992c249f501fb279b63ee81111130eb32972586a6e0e32c1ed0b8380` | `pktmon stop`, `etl2pcap` (to pcapng); `start --capture --comp nics --pkt-size 0 --file-name` (default 128 bytes); `filter add -m <mac>` (no example spelling), CIDR, 32 filters |
| Learn `.../windows-commands/pktmon` and `.../pktmon-filter` (git `48fd0532`) | `451400fd8226aa89d44dff656e65ee418dc794353d94b70888c24b03e4592c76`, `c0ed3c03fba1861b1c1127d495542d752ffb5ed79788878716b13af511e54220` | "pktmon stop" stops data collection; `pktmon filter remove` removes all packet filters. There are no separate pages for either (404) |
| Learn `.../networking/technologies/pktmon/pktmon-syntax` (ms.date 2021-10-27) | `8fdb4927f9340840f28f7a31cae0d2d060d52532e2066dd01f8cbd7801dcc587` | 32 filters, no source or destination distinction, `--comp nics`, component IDs not persistent, MAC filtering |
| Learn `.../generation-2-virtual-machine-security-features` (ms.date 2025-07-01) | `6602d5eacfdb4cfdd9989a8846aa18ae5cec5b9fdfb51b2a6cb8c0eda2d4bf30` | the three Secure Boot templates; their certificate contents are not listed |
| John Howard's 2013 blog, part 2 | `45e072deb8a3406ff48a78fb982159ba2b33832b9f7e90a64d59c8dd085b2f3e` | old `BootOrder` not used by Generation 2; no legacy adapter in Generation 2; Generation 1 IPv4 only; File entries are lost when an order omits them; it names a `-NetworkBootPreferredProtocol` parameter |
| syslinux list, 2014-11 `022854.html` | `efac9bf74efeb521d379c19e69005f35da9f8c3070c9945460e9c7230104926b` | dhcpd maps `00:07` and `00:09` to `bootx64.efi` |
| Microsoft Q&A 287020 | `e5540e82cd057b99b2ff07e098bf2d9310d1de77174e209d1899ad2633a0c93f` | a fourth PXE server leads to a hang with no ACK; the answer gives no root cause and the page does not say its author is Microsoft staff |
| Tech Community thread on the Default Switch (posts 2018 to 2020) | `a3114e5f4b82c5b4f21a04a84bfcaf5fd97237276741cbc2e24e35dd948ac45d` | address range and address change across reboots; posters disagree about its DHCP |

### iPXE, shim and wimboot

| Source | sha256 | Key names and statements confirmed |
|---|---|---|
| `ipxe.org/cfg/user-class` (last modified 2017/08/22) | `24e52bf4e1f6dc6eacf89c33e3bbb1222db12010a0520341cf92f6977c4201c5` | `user-class` is DHCP option 77, default "iPXE", sent for DHCPv4 as a plain string, which the page calls a long-standing bug in iPXE and ISC dhcpd |
| `ipxe/ipxe` tag v2.0.0, `src/net/udp/dhcp.c` and `src/include/ipxe/dhcp.h` | `b653c2fa82c3035559915be28f5d06bd6206af68fe745e363b317979b21d0cbd`, `1d07473f18f5f48ba53d8b3e134735d823ad15e3871df3b7a255dc9f79527488` | the request carries `DHCP_USER_CLASS_ID` (77) as `DHCP_STRING('i','P','X','E')`, and `DHCP_STRING` adds no prefix: four bytes, not the RFC 3004 form |
| `ipxe.org/howto/dhcpd` | `725e165c7e795599c2ba0ccaf0dfd80300516375732a75a9c44382a81a766899` | tests `user-class = "iPXE"` first, then `00:00` |
| `ipxe.org/appnote/buildtargets` | `75599c4d2182636e95c93c826399d63ae817a6cf86a99910cae0c20e3849b559` | `ipxe` has all native drivers, `undionly` keeps UNDI, `snponly` boots only the device it was chained from |
| `ipxe.org/download` | `b524e5c757b378146790a89bda52e4d1fd2374c28062a3cb29fa53e6c37b149b` | `make bin/undionly.kpxe`, the git URL, `ipxe.iso` |
| `boot.ipxe.org` listing, with `x86_64-pcbios/`, `x86_64-efi/`, `x86_64-efi-sb/` | `757f582c1cdfa7fe1aaa97b5d717dea25bdbc3dfe231eb0e2c6c93e1a48994f4`, `e7b335d3b02e03a31d950b9b520d95e47a68fdb01cbe8090d520a87bfb16a454`, `c37fb91127cd495e4a6488bdb1b09aed9c16876d65892c4b0e05acdd7d1397e1`, `df0dcf5167b11fb6f58fa8ceeb49aa60fb2230aafbf2a5a8c2a6a4bb9f8ba95f` | the file names in `assets.lock.json`; no checksum file; `testsign.crt` under `x86_64-efi-sb/`; `version.txt` read "2.0.0+ (g53685)" |
| `ipxe.org/licensing` | `e109077ace851fc705c4461183e40566b331389d022ba8be4af57f3a68f4eadd` | GPL version 2 or later, some BSD-2-clause; `make <target>.licence` |
| `ipxe.org/embed`, `/cmd/sleep`, `/cmd/echo` | `6b65a7aa59e0e19a5b0feb7536d8fb8ab880e979e20289157a5bfc98e7a194c3`, `c072da05625c2d33b8b430d0a1df8f2818e043c96d215b5ec7d40822d405903f`, `e69c760c2fb7707c40996a5e9a7ada7a698203371d3ee47186e7ee8f9d755830` | `EMBED=`, `sleep`, `echo` |
| `ipxe.org/howto/chainloading` | `5ef69bd02394993a5337dab201457dfdc341d3a4d0668177fad42cc289c9a615` | loop breaking with `autoexec.ipxe`, the DHCP server or an embedded script |
| `ipxe.org/secboot` (last modified 2026/03/06), `/wimboot` (2025/11/15), `/cmd/shim` | `a7d3f14a3bde4e73b5de6344b450a545f8969c768ca9b6427de2d2b318dcb4e7`, `43c4c14b5ce4e8bde31334106dd2cf8f4df0f8ac6cddf83668aefb48ce600328`, `0ed08bced38b2a6e52041c8b28ff395bb4cd639d8c2023c9e3e286b411c0f624` | archive layout `x86_64-sb/`, `arm64-sb/`; the shim loads the binary of the matching name; the wimboot hybrid binary covers BIOS and 64-bit UEFI including Secure Boot; "GNU GPL", linking to version 2 |
| ipxe-devel post 007651 (2025-11) | `ca7c5313ddb61e899a6cebf7aa71e03c3357c86de59059377ac76bc5cc8fe9b8` | the signed shim announcement; no hypervisor named |
| GitHub API, releases: ipxe/shim `ipxe-16.1`, ipxe/wimboot `v2.9.0`, ipxe/ipxe `v2.0.0` | `3091bb693520a567827223eae497ea2e54ded971466fef0f66a6ddac2797090b`, `7a41bccbcdf63cb27de527fd201d3d17d48685c96a5bd091580725d16ccfea82`, `2d927cb7d9855416356a685251e600dbe80f7dfc020f7d21eae284639b3a3a71` | asset names, sizes, `browser_download_url` and per-asset sha256 digests (`docs/assets.md`) |
| `ipxe/ipxe` `COPYING`, `COPYING.GPLv2`, `COPYING.UBDL` | `275c34960cfe7bb213df43bc00b0079dd1b9ebc2f3b8d6acff269cb217db938c`, `8177f97513213526df2cf6184d8ff986c675afb514d4e68a404010521b880643`, `5be9d2f0268908f2eeb87578d9b730caf6f7b36bdc7a520b1a176f9ac0bf1db8` | the licences (`docs/assets.md`) |
| `ipxe/shim` `COPYRIGHT` and `.github/README.md` | `15edf527919ddcb2f514ab9d16ad07ef219e4bb490e0b79560be510f0c159cc2`, `252e8f4b428005f29bef1864d92d82bd801784ba49a3ca8d89f27cdc42349f7c` | two-clause BSD-style terms; the shim trusts the iPXE Secure Boot CA; full releases are signed, prereleases are not |

What the re-read did not settle, because no page read says it: what the `BootSourceOrder` strings contain and which
method writes the order; whether pktmon needs elevation, how it spells a MAC address and how faithful `etl2pcap`
timestamps are; what the Secure Boot templates trust; anything a Hyper-V guest actually sends.

## Not found

- (Resolved 2026-12-05) A plain-text copy of the Intel PXE Specification 2.1: extracted from the third-party mirror PDF into
  `D:\reference\pxe\`. Still not found: Intel's own copy, and any copy that is not that mirror.
- A specification of ProxyDHCP outside the Intel document: no RFC defines it, and UEFI 2.11 describes only the client side.
- (Resolved 2026-12-05) The DHCPv4 vendor encapsulation sub-option codes for PXE: now read from the Intel text mirror and recorded in
  `docs/research/intel-pxe-spec-notes.md` section 4; audited against `pxekit-dhcp` in section 10 there.
- A Microsoft document on what a Hyper-V guest firmware sends in options 60, 93, 94 and 97: only packet captures answer
  it (`hv.fixtures`, owner decision D7).
- A wire capture from Hyper-V: none. `fixtures/hyperv/` holds Generation 1 and Generation 2 PXE exchanges taken from the
  `pxeserve` packet log on 2026-12-15; there is none for HTTP Boot. `fixtures/synthetic/` is built from the encoders and the RFCs and is evidence of nothing
  about Hyper-V (`docs/fixtures.md`).
- Any use of PXE or HTTP Boot content in the `primarysource` corpora other than rfc: not searched (no reason to expect it).

## Unverified

- pktmon flag spellings used by `scripts/capture-hyperv.ps1` were read on Microsoft Learn (`start`, `filter add`, `filter remove`, `stop`, `etl2pcap`; see "Web-read sources re-read raw"); the elevation requirement, MAC filter spelling and etl2pcap timestamp fidelity were not stated there. Never run on a host.

- No source named in this file is web-read since 2026-12-14. A row that cites one may be built on the text recorded above, not on the earlier summaries. "Web-read sources re-read raw" records sha256 and date, and confirms each key name before a row is built.
- Name: `pxekit` was not checked for crates.io, PyPI or trademarks (the scaffold's README says the name is not reserved).

## Boot assets

Upstream pages for the boot binaries a lab would fetch (iPXE builds, shim, wimboot), their licences and what integrity data
they publish are in `docs/assets.md`, read 2026-12-05 through a summarising fetch tool and re-read raw 2026-12-14. No
binary was downloaded; `scripts/fetch-assets.ps1` and `assets.lock.json` are the owner's fetch-and-pin path.
