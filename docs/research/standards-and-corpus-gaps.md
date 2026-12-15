# Standards and corpus gaps for pxekit and its siblings

**Local paths.** Paths that begin `D:\` in this file are on the author's machine and are not part of this repository. They are kept as a record of what was read.

Written 2026-12-05. A survey of which bodies of work the `primarysource` MCP catalogs and `D:\reference` already hold,
which are missing, and what each sibling project should cite. Searches were run in this session (primarysource `rfc_*`,
`openspecs_*`, a directory listing of `D:\reference`); anything not searched is marked so.

## Already available (use these, never memory)

| Body of work | Where | Used by |
|---|---|---|
| RFC series (DHCPv4 2131/2132, DHCPv6 5970 boot options and the 8415/9915 pair, TFTP 1350 and options, HTTP 9110/9112, DNS) | `rfc_*` in primarysource | all protocol crates |
| UEFI 2.11 (PXE Base Code, HTTP Boot, DHCP4/6, MTFTP chapters) | `D:\reference\uefi` (not served by an MCP tool) | pxekit, dhcpkit, httpkit |
| Intel PXE 2.1 text extract and the Intel remote-boot draft | `D:\reference\pxe` (third-party mirror, unverified against Intel's original) | pxekit-dhcp PXE layer |
| TianoCore edk2 documentation (driver guide, module guide and others) | `D:\reference\tianocore` | context for the firmware client behaviour |
| Microsoft Learn extracts (PE/Authenticode, ARM ABI and others) | `D:\reference\msdocs` | `pekit`, not pxekit |
| virtio 1.0 to 1.2 | `D:\reference\virtio` | non-Hyper-V guests later |

## Present in primarysource but only as a catalog entry (0 pages stored)

`openspecs_docs` lists these with `0/N pages`, meaning they exist upstream but are not fetched:
`MS-DHCPE` (DHCP extensions, 116 pages), `MS-DHCPM`, `MS-DHCPF`, `MS-IPAMM`. A search of MS-DHCPE for option 43 and PXE
returned nothing because nothing is stored. Action: ask the owner to run the openspecs fetch for these before a row cites
them.

Update 2026-12-05 (recon2): `MS-DHCPE` and `MS-DHCPF` are now stored and served by `openspecs_*`; see "Sources added after M0" in `docs/sources.md` for what was read.

`MS-WDSOSD` (WDS OS Deployment Protocol) returned hits, so it is stored. It matters only if the lab is ever pointed at a
real WDS server; pxekit does not implement it.

## Missing, with where each would come from

| Need | Why | Candidate source | State |
|---|---|---|---|
| pcap and pcapng file formats | `pcapkit`, `pcap2fixture` | IETF drafts (opsawg pcap, pcapng) and the `tcpdump` project's format page | The `rfc_search` for pcapng returned no relevant RFC. Not read. Must be fetched and recorded as unverified |
| Ethernet frame, 802.1Q VLAN | `pcapkit` link layer | IEEE 802.3 and 802.1Q (paywalled) | Not in any corpus. Use the RFC framing text only for what an RFC states |
| Intel PXE 2.1 original | `src.intel-pxe`, option 43 sub-options | Intel (unreachable) | Extract exists from a mirror; owner decision D6 |
| Hyper-V behaviour: Generation 1 versus 2, network boot, WMI | `hv.*` rows | Microsoft Learn pages and the `Msvm_*` WMI reference | Not in `msdocs` as far as the listing shows (no Hyper-V file in `raw/`); read through fetch only |
| pktmon and `etl2pcap` | capture scripts | Microsoft Learn | Read via a summarising fetch on 2026-12-05; re-read raw |
| iPXE documentation and boot-script semantics | assets, `hv.nbp` | ipxe.org | Re-read raw 2026-12-14 (`docs/sources.md`, "Web-read sources re-read raw") |
| Secure Boot and shim signing facts | `docs/assets.md` | UEFI 2.11 chapter on Secure Boot, the shim project | UEFI is on disk; the shim pages were re-read raw 2026-12-14 (`src.recheck`) |
| SMBIOS or ACPI identification of the guest | optional PXE client identification | DMTF SMBIOS, ACPI spec | Not searched; probably out of scope |
| iSCSI boot | out of scope | RFC 4173 (present), UEFI chapter 16 | Not built |
| DNS and name-based HTTP Boot | `dnskit` | RFC 1034/1035 and updates | In the RFC corpus; `dnskit` session cites them |

Update 2026-12-14: `primarysource` now serves `uefi_*`, `iana_*`, `msdocs_*`, `draft_*` and `tianocore_*`. The pktmon,
iPXE and shim sources in the table were read raw that day (`docs/sources.md`, "Web-read sources re-read raw"); the pcap
and pcapng drafts are stored and still unread.

## Recommended actions for the owner

1. Fetch `MS-DHCPE` and `MS-DHCPF` into the openspecs corpus (they are catalogued but empty).
2. Decide D6: whether the Intel PXE extract from the UMBC mirror is acceptable, or an Intel-origin copy is needed.
3. Add pcap and pcapng sources to a corpus (or approve a one-off fetch of the IETF drafts) so `pcapkit` can cite them.
4. Add the Microsoft Learn Hyper-V network-boot pages to `msdocs` so `hv.*` rows no longer rest on a fetch tool (the pages were re-read raw 2026-12-14, `src.recheck`; the corpus step is still open).
5. Real captures remain blocked on a Hyper-V Administrators account (D7).
