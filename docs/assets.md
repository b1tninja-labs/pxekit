# pxekit boot assets for a Hyper-V lab

Written 2026-12-05. **pxekit does not ship, vendor or redistribute any boot binary**, and nothing was downloaded or
executed while writing this page. The pages named in the table were first read on 2026-12-05 through a summarising fetch
tool and read again raw on 2026-12-14 (hashes of what was read: `docs/sources.md`, "Web-read sources re-read raw").
"Unverified" means the page did not say it. Hashes: none is invented here; the owner pins one after a first fetch (see
"Pinning").

**Digests on GitHub.** GitHub's release API (read 2026-12-14) gives a `digest` for each release asset. GitHub computes
it; it is not a checksum list or signature published by the project, and nothing here was checked against a file. An
owner can compare it with the hash `fetch-assets.ps1` prints. `boot.ipxe.org` files have none.

| Release asset | Size | GitHub `digest` (sha256) |
|---|---|---|
| ipxe/shim `ipxe-16.1` `ipxe-shimx64.efi` (updated 2026-05-27) | 1048424 | `5eecca2780bd49c900565e124516a1bd666ec5e012825f34991b6ba1ef2fa6cf` |
| ipxe/shim `ipxe-16.1` `mmx64.efi` (updated 2026-05-27) | 876904 | `ccb0c430608f453398c8f97004a97aadbafeade952740822bee616fff2aa9b7f` |
| ipxe/wimboot `v2.9.0` `wimboot` (updated 2026-05-18, after the release) | 76064 | `5f067ccdc4d084d5bf77b6c853bd0f8402dfc2b4cd1b103d358993ae97fae8e3` |
| ipxe/ipxe `v2.0.0` `ipxeboot.tar.gz` (2026-03-06) | 12002760 | `01a526d4cc791fc30362259c609d6c506cc64a7bdff51b9a5eb788354e17eee1` |

Machinery: `assets.lock.json` (manifest, every `sha256` null and `pinned` false), `scripts/fetch-assets.ps1` (dry run by
default; `-Execute` downloads into the gitignored `assets/` directory). The related Hyper-V reasoning is in
`docs/research/hyperv-network-boot.md` sections 1.3, 4 and 5.

## Table

| Asset | Purpose | Hyper-V generation | Upstream (official page) | Licence | Published integrity data | Status |
|---|---|---|---|---|---|---|
| `undionly.kpxe` | Chainloadable iPXE for BIOS PXE; uses the UNDI stack the PXE ROM provides, keeps it present | Gen 1, legacy network adapter | `https://boot.ipxe.org/x86_64-pcbios/undionly.kpxe` (listing at `https://boot.ipxe.org/`); build: `make bin/undionly.kpxe` in `src/` of `https://github.com/ipxe/ipxe.git` (`https://ipxe.org/download`) | GPL-2.0-or-later, some parts GPL-compatible (BSD-2-clause); repository also carries `COPYING.UBDL` (below) | None published (no checksum or signature file in the `boot.ipxe.org` listing; none on `ipxe.org/download`). Owner pins after first verified fetch | Read: `ipxe.org/appnote/buildtargets`, `ipxe.org/download`, `boot.ipxe.org` listing, 2026-12-05. Whether it works on the Hyper-V legacy adapter: **unverified**, measured by run A |
| `ipxe.pxe` | All-in-one BIOS iPXE with native NIC drivers (not UNDI) | Gen 1 | `https://boot.ipxe.org/x86_64-pcbios/ipxe.pxe` (also `i386-pcbios/`, and a top-level `ipxe.pxe`) | as above | as above | Read: same pages. Native drivers cover the emulated NIC only if iPXE has a driver for it: **unverified** (run B) |
| `ipxe.efi` (unsigned) | UEFI iPXE with native NIC drivers | Gen 2, **Secure Boot off** | `https://boot.ipxe.org/x86_64-efi/ipxe.efi` | as above | None published | Read: `buildtargets`, listing. Works on Hyper-V synthetic NIC: **unverified** (run C). Native drivers need a driver for the NIC; the synthetic NIC is a VMBus device, so whether iPXE has one is **unverified** |
| `snponly.efi` (unsigned) | UEFI iPXE that uses the firmware's Simple Network Protocol (SNP/NII) and "should only find and boot the specific NIC device it was chained from" | Gen 2, Secure Boot off | `https://boot.ipxe.org/x86_64-efi/snponly.efi` | as above | None published | Read: `ipxe.org/appnote/buildtargets`. **Which of `ipxe.efi` and `snponly.efi` suits Hyper-V:** `snponly.efi` is the natural fit because it rides the firmware's own NIC driver and the Gen 2 firmware drives the synthetic adapter itself (`docs/research/hyperv-network-boot.md` 1.1); that is an inference, **unverified** until run D. Try both |
| Legacy adapter versus synthetic NIC, summarised | BIOS (Gen 1) PXE needs the legacy adapter; UEFI (Gen 2) uses the synthetic adapter | n/a | Microsoft Learn generation page, quoted in the research doc (S1) | n/a | n/a | Microsoft statement (`msdocs:hyperv-generation`, `docs/sources.md`) |
| `ipxe-shimx64.efi` (and `mmx64.efi`) | iPXE's shim: a Microsoft-signed first stage that loads the iPXE binary of the matching name, so iPXE can start under Secure Boot | Gen 2, Secure Boot **on**, template Microsoft UEFI Certificate Authority | `https://github.com/ipxe/shim/releases/tag/ipxe-16.1` (assets `ipxe-shimx64.efi`, `ipxe-shimaa64.efi`, `mmx64.efi`, `mmaa64.efi`). The manifest URL equals the asset's `browser_download_url` (GitHub API, 2026-12-14) | The ipxe/shim repository is a fork of `rhboot/shim`; its `COPYRIGHT` file is two-clause BSD-style text (copyright Red Hat, parts from TianoCore) | GitHub `digest` above; no project checksum or signature file. Release notes: "Based on upstream shim-16.1", an update dated 2026-05-27 says the binaries are dual-signed with the 2011 and 2023 Microsoft certificates; the repository README says signed binaries are on the releases page and prereleases are unsigned. Verification route: Authenticode signature (Windows file properties or `Get-AuthenticodeSignature`) plus owner-pinned SHA-256 | Read: the release page and `github.com/ipxe/shim`, 2026-12-05; release JSON, `COPYRIGHT` and README, 2026-12-14. Also present on `boot.ipxe.org` as top-level `shimx64.efi`, not compared with the release asset. The page does not name Hyper-V; boots on Hyper-V with the UEFI CA template: **unverified** (run E) |
| Signed `ipxe.efi` / `snponly.efi` and shim set | The signed iPXE binaries the shim loads | Gen 2, Secure Boot on | `https://github.com/ipxe/ipxe/releases/latest/download/ipxeboot.tar.gz` (per `https://ipxe.org/secboot`; unpacks to `x86_64-sb/` and `arm64-sb/`, with `ipxe.efi`, `snponly.efi`, `ipxe-shim.efi`, `snponly-shim.efi`, `shimx64.efi`). Latest release at the time of reading: v2.0.0 | as `ipxe.efi` | GitHub `digest` above. `ipxe.org/secboot` mentions no checksum or signature file. **Do not use `boot.ipxe.org/x86_64-efi-sb/`** as the Secure Boot lab loader: it ships a `testsign.crt`, which suggests a test signature (inference, **unverified**) | Read: `ipxe.org/secboot`, `github.com/ipxe/ipxe/releases/latest`, 2026-12-05. Signed builds omit features forbidden under Secure Boot and cannot be custom built (per `ipxe.org/secboot`). Not in `assets.lock.json` yet: the tarball is an archive, and the script never extracts |
| `wimboot` | Boots a Windows PE `.wim` over iPXE | Gen 1 (BIOS) and Gen 2 (64-bit UEFI) with the default hybrid binary; 32-bit UEFI needs `wimboot.i386` | `https://ipxe.org/wimboot`; releases `https://github.com/ipxe/wimboot/releases` (latest v2.9.0, 2025-11-17; assets `wimboot`, `wimboot.i386`, `wimboot.arm64`, source archives). Manifest URL `releases/download/v2.9.0/wimboot` equals the asset's `browser_download_url` (GitHub API, 2026-12-14) | GNU GPL, version 2 (`ipxe.org/wimboot`); the GitHub releases page states none | GitHub `digest` above; none on `ipxe.org/wimboot` | Read: both pages. `ipxe.org/wimboot` says the default binary works on 64-bit UEFI "including UEFI systems with Secure Boot enabled" and `ipxe.org/secboot` says wimboot is already signed; who signs it is **not stated**. Run F |
| Test NBP (`hv.nbp`) | A harmless program that prints a marker and halts | Both | built from source locally, see below | pxekit's own (the sources below are written for this repository) | The build's own SHA-256, recorded by the builder | Not shipped. Built from source under `nbp/` (`nbp/bios`, `nbp/uefi`); hashes in each README; no binary committed |
| Windows PE `boot.wim`, `boot.sdi`, `bootmgr`, BCD | Payload for run F | Both | the owner's own Windows ADK or media | Microsoft licence | the owner's media | Not fetched, never by this script |

## What redistributing implies

We do not redistribute anything: `assets/` is gitignored, the manifest holds URLs and hashes only, and the fetch script
pulls from upstream into an untrusted directory on the owner's machine. If someone later bundles these files in a release
or an image: iPXE and wimboot are GPL (iPXE: "GNU GPL version 2 or, at your option, any later version", per
`ipxe.org/licensing`), so passing on a binary carries the obligation to pass on the licence and offer the corresponding
source. `COPYING.UBDL` (Unmodified Binary Distribution Licence, read 2026-12-14) lets unmodified binaries built from
publicly available source be passed on without the GPL obligations, for programs that carry a notice permitting it, on
condition that the program announces at start where its source is published; it grants nothing broader. Which of the
binaries in the table carry that notice was not checked. The GPL's source-offer wording was not analysed here. A
custom-built iPXE has its own licence analysis (`make <target>.licence`, per `ipxe.org/licensing`). The signed shim is a
separate work under its own two-clause BSD-style terms. The iPXE wiki text itself is CC BY-SA 4.0 and the name must not be altered. None of this is
legal advice.

## Secure Boot and the Hyper-V Gen 2 template

- Gen 2 only, on by default. Templates named in the research doc (Microsoft Learn): Microsoft Windows, **Microsoft UEFI
  Certificate Authority**, Open Source Shielded VM.
- An unsigned `ipxe.efi` or `snponly.efi` will not start with Secure Boot on; the first lab pass runs with it off.
- The iPXE shim is a signed first stage. The shim signed by Microsoft carries a third-party (UEFI CA) signature, so the
  Microsoft UEFI Certificate Authority template is the one that matters: the Windows template is expected **not** to trust
  that signature (**unverified**; the template contents are not documented on the pages read). The iPXE shim then trusts
  iPXE's own Secure Boot CA (ipxe/shim README: the build "trusts the iPXE Secure Boot CA certificate") and loads the iPXE
  binary whose name it derives from its own filename.
- Signing relationship in one line: Microsoft signs the shim; the shim trusts iPXE's CA; iPXE's CA signs the iPXE binaries.
  This is the reading of the pages above, not independently checked.
- Naming the Microsoft signer: the ipxe/shim page says the binaries are dual-signed with the 2011 and 2023 certificates;
  whether a given Hyper-V template carries both is **unverified**.

## Test NBP from source, without shipping a binary (`hv.nbp`)

Two routes; each produces a file the builder hashes and keeps outside git. pxekit never runs the result (`PLAN.md`:
"nothing here runs, emulates or interprets a network boot program").

1. **iPXE with an embedded marker script (both generations, needs iPXE source and its build tools).** `ipxe.org/embed`
   gives `make bin/undionly.kpxe EMBED=myscript.ipxe` and says the method works for the formats iPXE builds. Make a script
   `marker.ipxe` containing `#!ipxe`, `echo PXEKIT-NBP-MARKER`, `sleep 3600` (`sleep <seconds>` is documented on
   `ipxe.org/cmd/sleep` and `echo` on `ipxe.org/cmd/echo`). Build `bin/undionly.kpxe` for Gen 1 and
   `bin-x86_64-efi/snponly.efi` for Gen 2 (the build-command shape is from `ipxe.org/download`; the SNP-only target name is
   from `buildtargets`). This proves the whole chain in a lab but the output is a modified third-party GPL program: its
   source offer is the builder's concern, and `hv.nbp` says "no third-party boot loader is vendored", which this route
   respects by never committing the result. Under Secure Boot it will not start (unsigned, per `ipxe.org/secboot`).
2. **A tiny first-party program (no third-party code).** BIOS: the Intel PXE specification, as recorded in
   `docs/research/intel-pxe-spec-notes.md`, has the x86 NBP loaded at 0:7C00h and far-called (spec 2.4.9.1, page 31 per
   those notes). A flat binary for that address that writes a string with BIOS teletype (`int 10h`, `ah=0Eh`) and ends in
   `cli` / `hlt` / `jmp $` can be assembled by `nasm -f bin` from a source kept in this repository's `docs` or a future
   `tools/` directory. Whether the Hyper-V Gen 1 PXE ROM runs a flat binary like that: **unverified**; measured in run A.
   UEFI: an `EFI_APPLICATION` PE built with `clang --target=x86_64-unknown-windows -ffreestanding -fuse-ld=lld-link
   -Wl,-subsystem:efi_application -Wl,-entry:efi_main` (flags from general toolchain knowledge, **unverified**), whose entry
   point calls `OutputString` on `ConOut` from the system table and then loops forever. The structures come from UEFI 2.11
   (a local copy at `D:\reference\uefi\pages\uefi-2.11` on the author's machine, not part of this repository). It is unsigned, so Gen 2 Secure Boot must be off. The sources now exist as `nbp/bios/nbp.S` and `nbp/uefi/nbp.c` (with a stdlib-only `nbp/uefi/build.py` that writes the PE header); `hv.nbp` is closed, and the READMEs there record how each was built and tested.

The marker string must be one the lab greps for on the console capture and in the TFTP or HTTP log, so a success is two
observations: the server log shows the file served, and the console shows the marker.

## Pinning

1. `powershell -File scripts\fetch-assets.ps1` lists the plan (dry run; no network).
2. The owner runs `... -Execute -TrustOnFirstUse` once, on a machine they trust, naming assets with `-Only`.
3. The script prints each SHA-256 and leaves the file in `assets/` untouched and unexecuted (it never extracts, opens or
   unblocks it).
4. Independent checks before pinning: for the shim, the Authenticode signature; for everything, a second fetch from a
   different network path or a local build from the pinned iPXE git commit giving the same hash. A hash of an unsigned
   iPXE binary built from a different commit will differ; `boot.ipxe.org` binaries move with upstream (`version.txt` and
   `relnotes.md` sit beside them), so a pinned hash expires when upstream rebuilds.
5. The owner pastes the hash into `assets.lock.json`, sets `pinned` true. From then on a mismatch is deleted and refused.

`assets.lock.json` entries the owner must pin: `undionly.kpxe`, `ipxe.pxe`, `ipxe.efi`, `snponly.efi`, `ipxe-shimx64.efi`,
`wimboot`.

## Not confirmed on any page read

- Any signature or checksum list published by the iPXE, ipxe/shim or wimboot projects (GitHub's digests are GitHub's).
- The GitHub redirect hosts the script allows (`objects.githubusercontent.com`, `release-assets.githubusercontent.com`):
  no asset was downloaded; the script follows redirects only to its fixed list, so a wrong guess fails closed.
- That `boot.ipxe.org` top-level `shimx64.efi` equals the release asset `ipxe-shimx64.efi`.
- Behaviour of any asset on Hyper-V; that is what runs A to F measure.
- Which iPXE binaries carry the notice `COPYING.UBDL` requires.
