# Hyper-V network boot: research for pxekit

**Local paths.** Paths that begin `D:\` in this file are on the author's machine and are not part of this repository. They are kept as a record of what was read.

Status: research, 2026-12-05. Nothing here was run on a Hyper-V host; no binary was downloaded or executed.

Every URL was accessed on 2026-12-05. RFC text was read through the `primarysource` MCP server (`rfc_read`, `rfc_grep`, `rfc_errata`, `rfc_info`). The Microsoft Open Specifications corpus (`openspecs_*`) was searched and holds nothing for the Hyper-V WMI v2 provider (the hit list was MS-WDSOSD, an unrelated WDS protocol), so all Hyper-V facts come from Microsoft Learn pages.

Re-read 2026-12-14 (`src.recheck`): the web sources below were fetched raw and the statements that did not hold were
corrected in place, each marked with that date. Hashes and key names are in `docs/sources.md`, "Web-read sources re-read
raw".

Marks used below:

- **Confirmed**: stated on the cited page or RFC text.
- **Unconfirmed**: inferred, from a secondary source, from a forum, or not found. These need a measurement on a real host before pxekit relies on them.

## Summary

| # | Finding | Mark |
|---|---------|------|
| 1 | Gen1 PXE needs the legacy (emulated) network adapter; Gen2 PXEs through the ordinary synthetic adapter. | Confirmed (S1) |
| 2 | Gen2 can network boot over IPv4 or IPv6; one VM-wide preference, default IPv4. | Confirmed (S1, S3, S5) |
| 3 | Gen2 boot order lives in `BootSourceOrder` (strings), Gen1 in `BootOrder` (uint16, PXE = 3). The old `BootOrder` is "not used by a generation 2 VM". | Confirmed (S6, S3) |
| 4 | DHCP option 93 value 7 is x64 UEFI (RFC 4578's own table is wrong; erratum 4624 verified). | Confirmed (R1, R2, IANA) |
| 5 | What option 93, 60 and 97 a Hyper-V Gen2 guest actually sends, and whether it does UEFI HTTP Boot. | **Unconfirmed**: no Microsoft source and no capture found |
| 6 | The upstream iPXE shim 16.1 is Microsoft-signed and boots on a Secure Boot VM with only the Microsoft certificates. | Confirmed by the iPXE announcement (S14), not by us; hypervisor not named |
| 7 | hyperward has no boot-order, network-boot-protocol or legacy-adapter operation. | Confirmed (local grep) |

## 1. Generation 1 versus Generation 2 network boot

### 1.1 What Microsoft says

Microsoft's generation comparison table (S1):

| Boot method | Gen 1 | Gen 2 |
|---|---|---|
| PXE boot by using a standard network adapter | no | yes |
| PXE boot by using a legacy network adapter | yes | no |

The device table on the same page maps the "Legacy network adapter" to the "Synthetic network adapter", with the enhancement "Network boot with IPv4 and IPv6" (S1).

- **Gen1.** BIOS firmware. PXE works from the **legacy network adapter** (emulated). `Add-VMNetworkAdapter -IsLegacy $true` adds one (S7). The synthetic adapter cannot PXE boot in Gen1 (S1). A legacy adapter is emulated, hence slow once an OS is running; John Howard's series says the usual fix is to add a synthetic adapter after boot (S3). Removing or adding a legacy adapter needs the VM off (S3, a 2013 blog post; still the only statement found, **unconfirmed** for current builds).
- **Gen2.** UEFI firmware. There is no legacy adapter ("go on, try it", S3). Hyper-V added boot support for the synthetic adapter inside the UEFI firmware stack (VMBus and the device) (S3). To network boot "ensure the network adapter is at the top of the list of firmware boot entries" (S3).
- **IPv4/IPv6.** Gen1 boots IPv4 only; Gen2 can do both. The preference is VM-wide, not per NIC, and the default is IPv4. WMI: `Msvm_VirtualSystemSettingData.NetworkBootPreferredProtocol`, 4096 = IPv4, 4097 = IPv6 (S6). PowerShell: `Set-VMFirmware -PreferredNetworkBootProtocol IPv4|IPv6` (S5). Hyper-V Manager does not expose it (S3).
- **Doc conflict to remember.** The generation page (S1) shows `Set-VMFirmware -VMName 'TestVM' -IPProtocolPreference IPv6`, but the cmdlet reference (S5) lists the parameter as `-PreferredNetworkBootProtocol` and no `-IPProtocolPreference`. Use the cmdlet reference. The type is named `IPProtocolPreference` in S5, which is probably the source of the confusion (**unconfirmed** cause). The 2013 blog uses a third name, `-NetworkBootPreferredProtocol` (2026-12-14).
- **PauseAfterBootFailure.** A VM-wide property that makes the firmware wait for a key after each failed boot entry (S6, S3). Leave it off for automated runs; turn it on if a capture shows the guest racing through entries.

### 1.2 What the guest firmware sends (DHCP options)

- Option 93 (client system architecture) is a 16-bit type (R1 §2.1). RFC 4578's table puts "EFI BC" at 7 and "EFI x86-64" at 9; the verified erratum 4624 swaps them: 7 is EFI x86-64 and 9 is EFI BC, "UEFI implementations use value 7" (R2). The IANA "Processor Architecture Types" registry agrees: 0 x86 BIOS, 6 x86 UEFI, 7 x64 UEFI, 9 EBC, 10 ARM 32-bit UEFI, 11 ARM 64-bit UEFI, 15 x86 UEFI boot from HTTP, 16 x64 UEFI boot from HTTP, 20 PC/AT BIOS boot from HTTP (S9).
- Option 94 (network interface identifier, UNDI) and option 97 (machine identifier, type 0 = a 16-byte GUID) are defined in R1 §2.2 and §2.3. Option 60's `PXEClient:Arch:xxxxx:UNDI:yyyzzz` string is the PXE specification's, which RFC 4578 only references (R1 reference list: `pxespec.pdf`). That specification had not been read when this was written (it has since, from a third-party mirror: `docs/research/intel-pxe-spec-notes.md`).
- **Expected for Gen1 (BIOS):** arch 0. **Expected for Gen2 PXE (UEFI x64):** arch 7. Both are **unconfirmed for Hyper-V specifically**: no Microsoft page and no capture was found. The one measured Hyper-V Gen2 report found (S10, syslinux list, 2014) has a dhcpd config that treats `00:07` and `00:09` as EFI x64 and shows "NBP Filename bootx64.efi", but the post does not say which value the guest sent. Treat it as weak evidence for 7.
- **UEFI HTTP Boot on Hyper-V Gen2: unconfirmed.** No Microsoft page says Gen2 supports (or does not support) HTTP Boot or HTTPS Boot from a DHCP-supplied URL, and the 2025 generation page lists PXE only (S1). A search for the vendor class `HTTPClient:Arch:00016` found nothing. The IANA entries 15/16/20 (S9) show what an HTTP-boot client would send if the firmware has it. Plan the lab so that HTTP Boot is a measured experiment with a recorded negative result as a valid outcome, not a requirement.
- **Option 97 and the VM identity.** `Msvm_VirtualSystemSettingData.BIOSGUID` is a "globally unique identifier for the BIOS of the virtual machine", read/write (S6). That it is the GUID the Gen2 firmware places in option 97 is the expected mapping but **unconfirmed**; verify from a capture (compare option 97 bytes with `BIOSGUID`, remembering that SMBIOS UUIDs are partly byte-swapped; the byte order on the wire is also unconfirmed).
- **Known Hyper-V Gen2 quirk (single report).** A Microsoft Q&A thread (S11) reports Gen2 UEFI PXE hanging in DHCP, with no ACK from the client, when a fourth PXE server answered on a flat network; the answer on that page gave no root cause (2026-12-14: the page does not say its author is Microsoft staff). Another thread says an AD-integrated WDS returned "PXE-16 No offer received" (S3 comments, 2013). Both are anecdotes, but they are the reason the lab uses one responder only.

### 1.3 Secure Boot

- Gen2 only; on by default (S1, S12). `Msvm_VirtualSystemSettingData.SecureBootEnabled` and `SecureBootTemplateId` (S6); `Set-VMFirmware -EnableSecureBoot On|Off -SecureBootTemplate <name>` (S5).
- Templates (S12): **Microsoft Windows** (Windows guests), **Microsoft UEFI Certificate Authority** (Linux guests; the generation page says Linux Secure Boot "need[s] ... the UEFI CA Secure Boot template", S1), **Open Source Shielded VM**.
- Microsoft does not support running a UEFI shell or other UEFI applications in Gen2; unsigned ones need Secure Boot off (S1). That statement applies to a custom `ipxe.efi` built by us.
- Which loaders pass, with the UEFI CA template (rows depend on S14 to S16):

| Loader | Template needed | Status |
|---|---|---|
| Windows `bootmgfw.efi` | Microsoft Windows | Microsoft-signed; expected to pass. **Unconfirmed** on our lab. |
| Upstream iPXE shim 16.1 (`ipxe-shimx64.efi`) + signed `ipxe.efi` or `snponly.efi` | Microsoft UEFI CA (needs the third-party CA) | iPXE list post says Microsoft signed it and shows it loading `snponly.efi` on a Secure Boot VM with only the standard Microsoft certificates (S14). The post does not name Hyper-V. **Unconfirmed on Hyper-V.** The Microsoft Windows template is expected **not** to carry the third-party CA (**unconfirmed**; the template contents are not documented on the pages read). |
| Unsigned `ipxe.efi` / `snponly.efi` / `undionly.kpxe` | n/a | Gen2 needs Secure Boot off. `undionly.kpxe` is BIOS only, so Gen1. |
| `wimboot` | iPXE page says it works on 64-bit UEFI "including UEFI systems with Secure Boot enabled" (S16); the secboot page says wimboot "already signed" (S15). | Unconfirmed on Hyper-V, and signer is not stated. |
| Linux shim (distribution) | Microsoft UEFI CA | The iPXE `shim` command exists for this (S17). Out of scope for the first lab. |

- The signed iPXE shim release assets are `ipxe-shimx64.efi`, `ipxe-shimaa64.efi`, `mmx64.efi`, `mmaa64.efi`; later dual-signed with the 2011 and 2023 certificates (S14b). The iPXE page says signed builds omit features not allowed under Secure Boot and cannot be custom built (S15).
- **Lab consequence.** Run the first Gen2 pass with Secure Boot **off**, to separate network behaviour from signing. Then repeat with the UEFI CA template and the signed shim.

## 2. Boot order in the WMI v2 provider

### 2.1 Representation

Namespace `root\virtualization\v2`.

| Item | Facts | Source |
|---|---|---|
| `Msvm_VirtualSystemSettingData.BootOrder` | `uint16[]`, read/write, **4 entries** (indexes 0..3), each unique; 0 floppy, 1 CD-ROM, 2 IDE hard drive, 3 **PXE boot**, 4 SCSI hard drive. Default `[0,1,2,3]`. This is the Gen1 (BIOS) mechanism. | S6 |
| `Msvm_VirtualSystemSettingData.BootSourceOrder` | `string[]`, read/write, "The boot source order for the virtual machine". Added in Windows 8.1 / Server 2012 R2. The page does not say what the strings are. Microsoft's blog says Gen2 "old properties such as BootOrder are not used by a generation 2 VM", because boot entries live in NVRAM. | S6, S3 |
| `Msvm_BootSourceSettingData` | `BootSourceType` (uint32: 0 Unknown, 1 Drive, 2 **Network**, 3 File), `BootSourceDescription` ("provided by the firmware"), `FirmwareDevicePath` ("native path that the firmware uses to describe the device"), `OtherLocation`, `OptionalData` (uint8[], Windows 10+), plus the inherited `InstanceID` key and `ElementName`. All read-only. | S8 |
| `Msvm_BootSourceComponent` | Association from the VSSD (`GroupComponent`) to each boot-source setting (`PartComponent`), both read-only (read raw 2026-12-14). | S18 |

- **Unconfirmed:** the page does not say that the `BootSourceOrder` strings are the `Msvm_BootSourceSettingData` object paths or `InstanceID`s, but that is the only reading consistent with S18 and with the blog's advice to read the order, reorder it, and write it back. It must be checked against the real provider before any code is written.
- **Reorder to network first, Gen2, expected WMI sequence (unconfirmed, nothing run):** get the VSSD; enumerate its `Msvm_BootSourceSettingData` through `Msvm_BootSourceComponent`; find the entry with `BootSourceType = 2` (if the VM has several NICs, discriminate by `FirmwareDevicePath`, which for a NIC ends in `\MAC(<12 hex digits>)` in the blog's example, S3); build a new `BootSourceOrder` with that entry first and all others after it in their old order; write it with `ModifySystemSettings` on `Msvm_VirtualSystemManagementService` (the service page lists it as modifying virtual machine settings; corrected 2026-12-14: the VSSD page names `ModifyVirtualSystem` for `SecureBootTemplateId`, a method the service page does not list, S6). Which exact method rewrites `BootSourceOrder` is not stated on the pages read: **unconfirmed**.
- **Hazard from Microsoft:** boot entries of type File ("any UEFI application running in the VM can create" them; Windows setup does) are lost if you write an order built only from devices. "Get-" the order, reorder it, "Set-" it; never build the array from scratch. There was no WMI method in Windows 8.1 to recreate a File entry from the parent side (S3, comment from the author, 2013; **unconfirmed** for later builds). `AddBootSourceSettings` is a method of `Msvm_VirtualSystemManagementService` (S27, read 2026-12-14): `AffectedConfiguration`, `BootSourceSettings[]`, out `ResultingBootSourceSettings[]` and `Job`; it returns 0 or 4096 and arrived in Windows 10 and Server 2016. It adds boot sources; the page does not say that it sets their order.
- **PowerShell.** `Set-VMFirmware -FirstBootDevice <obj>` bumps one device to the top and keeps the rest in order; `-BootOrder <objs>` replaces the whole order and "Any existing boot entries not specified by this command will be removed" (S5). Accepted device types: `VMBootSource`, `VMNetworkAdapter`, `HardDiskDrive`, `DVDDrive`. Cmdlet is Gen2 only (S5). Example: `Set-VMFirmware -VMName lab01 -FirstBootDevice (Get-VMNetworkAdapter -VMName lab01)` (adapted from S5 example 2; the VM must have exactly one NIC or the argument must be a single object). Inspect with `(Get-VMFirmware lab01).BootOrder | ft BootType,Device,FirmwarePath`.
- **Gen1.** No `Set-VMFirmware`. The PowerShell route is `Set-VMBios -StartupOrder @("LegacyNetworkAdapter","CD","IDE","Floppy")` (S28, read 2026-12-14; this note had `LegacyNIC`, which is not one of the values). Via WMI, `BootOrder` = `[3, ...]` with 3 = PXE (S6).

### 2.2 What hyperward has and lacks

Checked in `D:\code\hyperward` (main checkout, read only):

- `docs/provision-design.md` (line ~78) lists "modify VM (memory, CPUs, firmware, enhanced session transport)" as a **provision** tier operation. The patch accepted by `hw_vm_modify` is an allow-list of exactly `memory_mb`, `processors`, `secure_boot`, `secure_boot_template`, `enhanced_session_transport` (line ~296). `BIOSGUID`, serial numbers, `ConsoleMode` and others are deliberately excluded, "with the reason on the verified page".
- A grep of the hyperward docs and `src/HyperWard.Wmi` for `BootOrder`, `BootSource`, `BIOSGUID`, `set_boot` finds nothing implemented, only the exclusion line above. `NetworkBootPreferredProtocol` and `PauseAfterBootFailure` are not in the patch either.
- Adapters: `WmiBackend.Network.cs` notes "Legacy (emulated) adapters are not listed" and `docs/research/wmi-disks-and-adapters.md` (line ~124) records them as a design decision, not listed. So hyperward cannot add, list or boot from a Gen1 legacy adapter: **Gen1 PXE is not reachable through hyperward as it stands.**
- hyperward does have: create VM (generation chosen at creation), add/connect/disconnect/remove synthetic adapter (provision tier, switch policy), create/delete virtual switch including `internal` (docs say written, not verified on a host), power operations, VM settings read, `secure_boot` and `secure_boot_template` modify.

### 2.3 Design sketch: `set_boot_order` (provision tier)

Proposed for the hyperward owner, not built.

- **Name and tier.** `vm_set_boot_order`, provision tier. Boot order is a VM setting and never touches host or guest data, so it belongs beside `secure_boot` in the existing firmware modify family; it is also a way to point a VM at attacker-chosen boot media, which is why it is not read tier.
- **Scope.** Names a VM, so it is allowed under a VM scope if the VM is in scope (same rule as modify VM). It always names a VM, so it stays registered under a VM scope.
- **Arguments (strict JSON, allow-list style):**
  - `vm`: id.
  - `first`: one of `network`, `disk`, `dvd` (a role, not a device handle). Reorders only; entries not named keep their relative order and none is dropped (this is the hazard in 2.1).
  - `adapter` (optional): adapter id, required when the VM has more than one synthetic NIC and `first = network`; refuse otherwise with `INVALID_ARGUMENT`.
  - `expect_state`: required, `off` by default. Firmware settings should only change on an Off VM (consistent with how hyperward treats `secure_boot`); a mismatch is `INVALID_STATE`. **Unconfirmed**: whether `BootSourceOrder` may change while Running or Saved; test it with the state matrix the existing design already prescribes (`provision-design.md`, line ~325).
  - `network_protocol` (optional, Gen2): `ipv4` or `ipv6`, maps to `NetworkBootPreferredProtocol` 4096/4097 (S6).
  - `pause_after_boot_failure` (optional): bool.
- **Generation handling.** Read `VirtualSystemSubType`: `Microsoft:Hyper-V:SubType:1` is Gen1 and `...:2` is Gen2 (S6). For Gen2 write `BootSourceOrder`; for Gen1 write `BootOrder` (`pxe`/`network` maps to 3, S6, with four unique entries). Refuse mixed-up arguments.
- **Read-back.** Re-read the order after the write and fail with `BACKEND_FAILURE` if the first entry is not the requested one (hyperward's existing pattern for the switch and TPM paths).
- **Policy implications.**
  - `BIOSGUID` stays out of the patch (rationale already recorded). If pxekit needs it for reproducible option-97 tests, that is a separate allow-list decision for the owner.
  - Switch policy already controls which switch an adapter can join; the lab's internal switch must be in `HYPERWARD_POLICY_SWITCHES`.
  - An agent that can set `first=dvd` plus attach an ISO can boot arbitrary media. This is not new power, since attach is already provision tier with path policy. No new policy variable is needed.
- **Also missing, needed by pxekit:** set a **static MAC** on a synthetic adapter (property `StaticMacAddress` boolean and `Address`, S19; whether hyperward's add-adapter exposes this was not checked), and a **legacy adapter** for Gen1 (class `Msvm_EmulatedEthernetPortSettingData`, S29: the emulated adapter; `Address` and `StaticMacAddress` change through `ModifyResourceSettings`).
- **Verification plan** (same style as the existing design): on a scratch Gen2 VM set each order, read back through hyperward and through `(Get-VMFirmware).BootOrder`; repeat on Gen1; run the state matrix.

## 3. Host network setup for the lab

### 3.1 Switch choice

- **Use an Internal vSwitch** with a host-side address for the lab server (the host's `vEthernet (name)` adapter). `New-VMSwitch -Name pxelab -SwitchType Internal`, then `New-NetIPAddress -InterfaceAlias "vEthernet (pxelab)" -IPAddress 192.168.77.1 -PrefixLength 24`. Neither command was fetched from Microsoft Learn; the shape is **unconfirmed**. hyperward's `vswitch_create` with `internal` builds the same thing and is written but never run on a host, so first use may need PowerShell.
- **Private switch** also works if the lab server runs in a guest VM. It gives no host-side interface for captures, so prefer Internal.
- **Do not use the Default Switch.** It is created by Hyper-V with its own NAT and DHCP (ICS). Microsoft Tech Community threads (S20, not official documentation) report that the Default Switch changes its address range and addresses across reboots (172.x and 192.168.x are both mentioned) and is recreated; they disagree about its DHCP, so "no configurable DHCP" is weakly supported (2026-12-14). A second DHCP server on the same segment competes with it. This is **unconfirmed by Microsoft** documentation; the posts read are from 2018 to 2020.
- **Do not use an External switch** on a shared LAN for the first run: the lab's DHCP/ProxyDHCP answers would leak to real machines, and the real DHCP server would answer the VM.
- **Why ProxyDHCP on an internal switch.** ProxyDHCP (PXE spec, not an RFC; read since from a mirror, `docs/research/intel-pxe-spec-notes.md`) lets an existing DHCP server give the address while the PXE side adds only boot information, so the lab server never has to be the DHCP server. On a private internal switch there is no other DHCP server, so the lab either runs a real DHCP scope for the VM (simplest) or ProxyDHCP together with a tiny DHCP responder. pxekit should support both and default to a full lab DHCP scope on the internal switch only; ProxyDHCP is the mode for coexisting with a DHCP server (a real LAN, or the Default Switch). Its listener on UDP 4011 is the PXE specification's port (see 3.2).
- **DHCP Guard / Router Guard.** `Set-VMNetworkAdapter -DhcpGuard On` drops DHCP replies from a **VM** (S21). Not a problem when the lab server runs on the host. If it ever runs in a VM, DhcpGuard must be Off on that VM's adapter. The lab server does not need `MacAddressSpoofing`; the page does not state that it is off by default (2026-12-14).
- **`Set-VMNetworkAdapter -PortMirroring`** requires source and destination virtual network adapters on the same switch (S21): useful only if the capture tool runs in a VM.

### 3.2 Ports and firewall

| Port | Use | Source |
|---|---|---|
| UDP 67 (server), UDP 68 (client) | DHCP | RFC 2131 (R3: BOOTP/DHCP ports; `grep` hits on ports 67/68 not individually quoted, **cite when writing code**) |
| UDP 69 | TFTP initial request, "known TID 69" | RFC 1350 §4 (R4, quoted above) |
| UDP random high ports | TFTP data after the first packet | RFC 1350 §4 (the server picks its own TID) |
| UDP 4011 | ProxyDHCP / PXE boot server | PXE spec; **confirmed 2026-12-05** (Intel PXE 2.1 2.2.1, 2.2.3, 2.5.1.1; `docs/research/intel-pxe-spec-notes.md`) |
| TCP N (e.g. 8080) | HTTP boot payloads, iPXE script and wimboot files | lab choice |

- Windows Defender Firewall will drop unsolicited inbound UDP to the host-side listener. The Microsoft pages for `New-NetFirewallRule` were not fetched, so the exact rule syntax is **unconfirmed**. Design: scope the rules to the lab interface alias and local lab subnet only, `-Profile Any` because a new internal vEthernet often lands in the Public profile, name them `pxekit-*`, and remove them on teardown. Because TFTP replies come from a random UDP port, either allow the pxekit program rather than the port, or run the server so the data port is chosen from a configured range (TFTP tid is free to choose, R4).
- Binding: bind the DHCP, TFTP and HTTP sockets to the host-side lab address (not `0.0.0.0`), so the lab server cannot answer on the real LAN adapter. DHCP broadcasts need the interface binding rather than just the address; the Windows details (IP_PKTINFO or per-interface sockets) belong in pxeserve's design, **not researched here**.
- Both `DHCPOFFER` and `ACK` carry the next-server in `siaddr` and the boot file in `file`; options 66 (TFTP server name) and 67 (bootfile name) are in RFC 2132 §9.4 and §9.5 (R5).

### 3.3 Guest identity

- **MAC.** Set a static MAC on the synthetic adapter: `Add-VMNetworkAdapter -StaticMacAddress` (S7) / `Set-VMNetworkAdapter -StaticMacAddress` (S21). WMI: `Msvm_SyntheticEthernetPortSettingData.StaticMacAddress` boolean and `Address` (S19, both read-only on the class page, which names no method for them; `ModifyResourceSettings` is **unconfirmed** for the synthetic class). A dynamic MAC is assigned from the host pool and can change when the VM is moved or removed and re-added; lab configuration keyed on MAC (per-VM boot scripts) needs a static one. Gen1: the legacy adapter has its own MAC (the blog notes the NICs can have separate MACs, S3).
- **UUID / GUID.** `BIOSGUID` (S6). Option 97 (R1 §2.3) is 17 octets: type 0 plus 16 bytes. Expected to carry `BIOSGUID`; byte order and Gen1 behaviour are **unconfirmed**. pxeserve should log option 97 raw in hex and also its formatted GUID under both byte orders until a capture settles it.
- `BIOSSerialNumber`, `ChassisSerialNumber`, `BaseBoardSerialNumber`, `ChassisAssetTag` are other identity properties (S6); not used by PXE.

## 4. Lab test plan

Tools available: **pxeserve** (pxekit's lab server: DHCP, optional ProxyDHCP, TFTP, HTTP, with a log of every exchange) plus hyperward's existing operations (create VM, add and connect adapter, create internal switch, power, read settings, `secure_boot`, `secure_boot_template`) plus the new `vm_set_boot_order` once it exists. Until it exists, step "set boot order" is a manual PowerShell step, and is marked **[manual]**.

Common preparation (once per run):

1. Create an Internal switch `pxelab`; give the host adapter 192.168.77.1/24 (hyperward `vswitch_create internal`, or PowerShell). **[manual address assignment]** hyperward does not set a host IP.
2. Create firewall rules for pxeserve scoped to the interface (see 3.2). **[manual]**
3. Place assets (section 5) in the pxeserve root, verify their hashes (see section 5), and record the hashes in the run log.
4. Start packet capture (4.4) **before** starting the VM.
5. Start pxeserve bound to 192.168.77.1 with a DHCP scope 192.168.77.100 to .150, option 66/67 per test, and logging to a file outside the repository.

### 4.1 Gen1 BIOS PXE (TFTP, undionly.kpxe or ipxe.pxe)

1. Create a Gen1 VM with no disk. **Add a legacy network adapter** on `pxelab` with a static MAC `00:15:5D:AA:00:01`. **[manual]**: hyperward cannot add a legacy adapter (section 2.2). `Add-VMNetworkAdapter -VMName lab-g1 -IsLegacy $true -SwitchName pxelab -StaticMacAddress 00155DAA0001` (S7).
2. Boot order: legacy NIC first. **[manual]** `Set-VMBios` (S28) or WMI `BootOrder = [3,1,2,0]` (S6: 3 PXE, 1 CD-ROM, 2 IDE, 0 floppy; four unique entries).
3. pxeserve: offer next-server 192.168.77.1, bootfile `undionly.kpxe` (BIOS, arch 0). Do **not** hard-code arch from this document: let pxeserve log option 93 and pick by it.
4. Start the VM (hyperward power on). Expected exchange:
   - DHCPDISCOVER (client port 68 to 67, option 93 = 0, options 60/94/97 present) 
   - DHCPOFFER (siaddr, `file` or options 66/67)
   - DHCPREQUEST, DHCPACK
   - TFTP RRQ for `undionly.kpxe` from the client to UDP 69, then data from a server-chosen port; blocksize option negotiated if the client asks (RFC 2348, current DRAFT STANDARD, R6).
   - undionly.kpxe starts iPXE, which does its own DHCP; the second DHCP carries the iPXE user class. pxeserve then must return the real target (an iPXE script over HTTP, or a tiny payload over TFTP) and **not** `undionly.kpxe` again. The iPXE chainloading doc describes the same loop-avoidance: test the user class "iPXE" first (S13, which also shows the option-93 `00:00` test for BIOS).
5. Success: (a) the second DHCP exchange with the iPXE user class is seen, (b) the tiny payload is fetched (HTTP 200 or TFTP RRQ completes), (c) the VM console shows the payload's banner. Negative result: if (a) never happens, note the last packet seen and the console message.
6. Repeat with `ipxe.pxe` (an alternative that embeds iPXE with its own NIC drivers; behaviour on the legacy adapter is **unconfirmed**; check which of `undionly.kpxe` or `ipxe.pxe` works).

### 4.2 Gen2 UEFI PXE via TFTP (ipxe.efi, or snponly.efi)

1. Create a Gen2 VM, no disk, one synthetic adapter on `pxelab`, static MAC `00:15:5D:AA:00:02`. hyperward: create VM (gen 2), add adapter, connect adapter.
2. Secure Boot **off** for the first pass: hyperward `secure_boot=false` on the Off VM.
3. Boot order: network first: `vm_set_boot_order first=network` (proposed) or `Set-VMFirmware -FirstBootDevice` (S5). **[manual until built]**
4. pxeserve: bootfile `ipxe.efi` (or `snponly.efi`) for option 93 = 7 (x64 UEFI), with the logic keyed on the logged value. (`snponly.efi` uses the firmware's own network driver and is the natural fit for Hyper-V's synthetic adapter, since the guest firmware provides an SNP interface; **unconfirmed**, try both.)
5. Start the VM. Expected: DHCPDISCOVER with option 93 = 7 (**unconfirmed**), DHCPOFFER/ACK, TFTP RRQ for `ipxe.efi`, then iPXE's own DHCP carrying the iPXE user class, then the real payload fetch.
6. Record the observed option 93, 60, 94, 97 values in the capture. This is the measurement that closes the open items in section 1.2.
7. Repeat with `PreferredNetworkBootProtocol = IPv6` (S6) only if pxeserve supports DHCPv6 (RFC 5970 defines OPT_BOOTFILE_URL = 59 and the architecture option, R7; a DHCPv6 server is a separate scope; **optional second phase**).
8. Secure Boot pass: set template Microsoft UEFI Certificate Authority (hyperward `secure_boot_template`; see policy: needs the operator-pinned template ids), enable Secure Boot, serve `ipxe-shimx64.efi` as the bootfile with `ipxe.efi` beside it (the shim loads the iPXE binary of the matching name, S15). Success: iPXE banner appears. Failure signature: the firmware shows a security violation or silently moves on to the next boot entry (**unconfirmed** exact message).

### 4.3 Gen2 UEFI HTTP Boot (URL in DHCP option 67)

- **Hypothesis (unconfirmed):** the Hyper-V Gen2 firmware may support UEFI HTTP Boot. Nothing from Microsoft says so (section 1.2).
- Steps: pxeserve answers a client that sends vendor class beginning `HTTPClient` (or option 93 = 16) with the bootfile URL `http://192.168.77.1:8080/ipxe.efi`, and the vendor class `HTTPClient` echoed back in the offer (expected by UEFI HTTP Boot; **confirmed 2026-12-05** against UEFI 2.11 24.7.4.1.1, see `docs/research/uefi-network-boot-notes.md`). Also needs the VM to try HTTP before TFTP; there is no Hyper-V setting for this found, so it is purely firmware behaviour: watch the capture for any `HTTPClient` vendor class.
- Success: an HTTP GET for `/ipxe.efi` reaches pxeserve's TCP port. Recorded negative result: the VM never sends an HTTPClient class. Under that outcome, HTTP boot in the lab is done as iPXE's own HTTP (chain via TFTP, then iPXE fetches over HTTP), which is already exercised in 4.1 and 4.2.

### 4.4 What to capture and how

- **Capture point.** On the host: the `vEthernet (pxelab)` adapter sees everything the guest exchanges with the host on an Internal switch.
- **pktmon (in-box, Windows 10 1809+ and Server 2019+, S22):** `pktmon filter add -p 67` and `-p 68`, `-p 69`, `-p 4011`, and `-p 8080` (up to 32 filters; filter by port is supported, but the tool does not distinguish source from destination, S22); `pktmon start -c --comp nics` (components can be listed with `pktmon list`; IDs change across reboots, S22); `pktmon stop`; then `pktmon etl2pcap <file>` to get pcapng for Wireshark (the verb is confirmed in `docs/sources.md`). TFTP data after the first packet is on random ports, so filter by the guest MAC or the guest IP instead of ports: `pktmon filter add -m 00-15-5D-AA-00-02` (`-m` is the flag, `msdocs:pktmon-filter-add`; how the MAC is spelled is **unconfirmed**).
- **Wireshark** on the same adapter also works if Npcap is installed. Not verified here, and Npcap is a separate download (not fetched).
- **Port mirroring** to a monitoring VM is available (S21) but unnecessary with an internal switch.
- **Guest side.** The UEFI engine cannot be logged by us; a Microsoft Q&A poster says there is "no real way" (S11). The host capture and the VM console (hyperward thumbnail or Hyper-V console; text via `Get-VM` screenshot is not a feature we use) are the evidence.
- Save every capture and the pxeserve log under a per-run folder outside the repository (the workspace rule on scratch output), and record: host build, VM generation, firmware settings (read back from hyperward), MAC, BIOSGUID, hashes of served files.

### 4.5 Run matrix and success criteria

| Run | Gen | Secure Boot | Loader | Transport | Pass when |
|---|---|---|---|---|---|
| A | 1 | n/a | undionly.kpxe | TFTP then HTTP | iPXE reaches the payload |
| B | 1 | n/a | ipxe.pxe | TFTP | as A |
| C | 2 | off | ipxe.efi | TFTP then HTTP | as A |
| D | 2 | off | snponly.efi | TFTP then HTTP | as A |
| E | 2 | UEFI CA template | ipxe-shimx64.efi + signed iPXE | TFTP then HTTP | as A |
| F | 2 | Windows template | bootmgfw.efi via wimboot | HTTP | WinPE reaches its console (optional, large) |
| G | 2 | off | none: HTTPClient probe | HTTP boot | HTTPClient class seen or not (either is a result) |

Every run also passes only if the log shows the exact DHCP options measured (not assumed) and the file hash served equals the recorded hash.

## 5. Boot assets

No binary was downloaded or executed. Hash and signature facts come from the pages named. "No published hash" means that none was found on the fetched pages, not that none exists.

| Asset | Used for | Upstream source | Licence | Integrity |
|---|---|---|---|---|
| `undionly.kpxe` | Gen1 BIOS, iPXE with the NIC's UNDI driver | `https://boot.ipxe.org/undionly.kpxe` (S23, directory lists `undionly.kpxe`, also under `x86_64-pcbios/` and `i386-pcbios/`); or build from `https://github.com/ipxe/ipxe` (`make bin/undionly.kpxe`, S24) | GPL-2.0 and UBDL (S25) | No published hash or signature found; boot.ipxe.org page has none (S23). Prefer building from a pinned git commit and recording the SHA-256 of our own build, or record the hash of the download at fetch time. |
| `ipxe.pxe` | Gen1 BIOS, all-in-one | `https://boot.ipxe.org/ipxe.pxe` and `x86_64-pcbios/ipxe.pxe` (S23) | as above | as above |
| `ipxe.efi`, `snponly.efi` (unsigned) | Gen2, Secure Boot off | `https://boot.ipxe.org/x86_64-efi/ipxe.efi`, `.../snponly.efi` (S23) | as above | as above |
| `ipxe-shimx64.efi` | Gen2 Secure Boot | `https://github.com/ipxe/shim/releases/tag/ipxe-16.1` (S14b: assets `ipxe-shimx64.efi`, `mmx64.efi`; later dual-signed with 2011 and 2023 certificates) | two-clause BSD-style (`COPYRIGHT`, read 2026-12-14) | No project checksum on the release page (S14b); GitHub shows its own per-asset digest (`docs/assets.md`). Verification path: the Authenticode signature (Microsoft UEFI CA signing, announced in S14) plus recording the SHA-256 ourselves. |
| signed `ipxe.efi`, `snponly.efi`, `*-shim.efi` | Gen2 Secure Boot | in `ipxeboot.tar.gz` under `x86_64-sb/` per the secboot page (S15); `https://boot.ipxe.org/` also lists `x86_64-efi-sb/` with `testsign.crt` (S23). **Note:** `testsign.crt` suggests a test-signed build, not the Microsoft-signed one (**unconfirmed**; do not use as the lab's Secure Boot loader without checking the signer). The announcement says public signed binaries were expected "in January" (S14, written Nov 2025), so check the current release state. | as above | None published found. |
| `wimboot` | Windows PE over iPXE, runs `bootmgr`/`bootmgfw.efi` from a WIM | `https://github.com/ipxe/wimboot/releases` (v2.9.0, 2025-11-17: assets `wimboot`, `wimboot.i386`, `wimboot.arm64`, source archives; S26); `https://ipxe.org/wimboot` | GNU GPL per the iPXE page (S16); the releases page states none | No project checksum on the release page (S26); GitHub shows its own per-asset digest (`docs/assets.md`). |
| `boot.wim` / WinPE | Run F only | the user's own Windows ADK or media | Microsoft licence (own media) | Hash of the user's media. |
| Tiny test payload | proves "got the payload" | build by us: an iPXE script `#!ipxe` that prints a banner and `exit`, served over HTTP and TFTP; no binary needed (an `autoexec.ipxe` text file; S15 mentions `autoexec.ipxe` for the signed build) | pxekit's own | Hash recorded by pxeserve at serve time. |
| `ipxe.iso` | Not needed | `https://boot.ipxe.org/ipxe.iso` | as above | none found |

- Integrity approach for pxekit: no upstream signature or checksum list was found for any of these (GitHub's release digests are computed by GitHub); pxekit therefore records SHA-256 of each file at the time the human fetches it, stores the hash list in the repository (never the binaries), and pxeserve refuses to serve a file whose hash differs from the list. The TLS delivery of the file from the upstream host is the only upstream integrity guarantee found.
- Do not commit binaries. Keep `assets/` outside the working tree or gitignored, with a `hashes.txt` committed.
- A `.kpxe`/`.efi` fetched from the web counts as an untrusted download under the workspace rules; a human should fetch and approve each.

## 6. Owner decisions and risks

### 6.1 Decisions for the owner

1. **hyperward surface for boot control.** Build `vm_set_boot_order` (section 2.3), or run PowerShell steps in the lab until it lands? Related: allow `network_protocol` and `pause_after_boot_failure` in the same call, or keep the call to order only.
2. **Gen1 coverage.** Gen1 needs a legacy adapter, which hyperward does not list or add. Is Gen1 PXE in scope for pxekit's first release, or only Gen2 (which Microsoft recommends, S1)? Gen1 would need a new hyperward adapter kind and policy line.
3. **BIOSGUID and static MAC.** Is it acceptable to add `BIOSGUID` and static MAC to the hyperward allow-list? Both are identity fields; the existing design excluded `BIOSGUID`.
4. **Secure Boot scope.** First pass with Secure Boot off, then the signed shim: decide whether the signed-shim run (E) is a release gate or optional. Secure Boot template ids need the operator-pinned list in hyperward.
5. **Lab network mode.** Default full DHCP on a dedicated internal switch, with ProxyDHCP as an option? And who owns firewall rule creation: pxeserve, an installer script, or a manual step.
6. **Asset policy.** Who fetches the binaries, and is a hash list committed? Is building iPXE from a pinned commit preferred over downloading from `boot.ipxe.org`?
7. **IPv6.** DHCPv6 boot (RFC 5970) in the first release or deferred?
8. **Captures.** pktmon (in-box) as the documented default, Wireshark optional?

### 6.2 Risks

- **Unmeasured guest behaviour.** What Hyper-V sends in options 60, 93, 97 and whether HTTP Boot works are unconfirmed. Mitigation: the lab's first deliverable is the capture, and pxeserve selects boot files from logged values.
- **Competing DHCP.** The Default Switch's built-in DHCP and any real DHCP server on an external switch can answer first. Mitigation: dedicated Internal switch; refuse to start if another DHCP offer is seen on the interface (design item for pxeserve).
- **Rogue responder on a real LAN.** A DHCP server on a shared LAN is disruptive. Mitigation: bind to the lab interface only; never default to External.
- **Boot entries lost on rewrite.** Writing a Gen2 order built from devices alone removes File entries (S3). Mitigation: read-modify-write only.
- **Firewall exposure.** Inbound UDP rules on the host; keep them scoped, named, removed on teardown.
- **Unsigned binary supply chain.** No hash or signature published for most assets. Mitigation: hash list, pinned build, human fetch.
- **Secure Boot docs are third-party for the signed shim.** The Microsoft signing is stated by the iPXE maintainer, not by Microsoft, and on an unnamed hypervisor. Mitigation: run E and record the result.
- **Documentation drift.** The generation page and cmdlet reference disagree on a parameter name (section 1.1); the 2013 blog may not match current builds.
- **hyperward code is unverified on a host.** Internal switch creation, TPM, import are "written, not verified". Any pxekit run through hyperward is also a verification run for those.

## Sources

Microsoft Learn and Microsoft Open Specifications:

- S1 `https://learn.microsoft.com/en-us/windows-server/virtualization/hyper-v/plan/should-i-create-a-generation-1-or-2-virtual-machine-in-hyper-v` (page updated 2026-11-18)
- S3 `https://learn.microsoft.com/en-gb/archive/blogs/jhoward/hyper-v-generation-2-virtual-machines-part-2` (2013 blog, Hyper-V generation 2 part 2: networking and boot order)
- S5 `https://learn.microsoft.com/en-us/powershell/module/hyper-v/set-vmfirmware`
- S6 `https://learn.microsoft.com/en-us/windows/win32/hyperv_v2/msvm-virtualsystemsettingdata`
- S7 `https://learn.microsoft.com/en-us/powershell/module/hyper-v/add-vmnetworkadapter`
- S8 `https://learn.microsoft.com/en-us/windows/win32/hyperv_v2/msvm-bootsourcesettingdata`
- S11 `https://learn.microsoft.com/en-gb/answers/questions/287020/hyper-v-uefi-pxe-boot-response-limits`
- S12 `https://learn.microsoft.com/en-us/windows-server/virtualization/hyper-v/generation-2-virtual-machine-security-features`
- S18 `https://learn.microsoft.com/en-us/windows/win32/hyperv_v2/msvm-bootsourcecomponent`
- S19 `https://learn.microsoft.com/en-us/windows/win32/hyperv_v2/msvm-syntheticethernetportsettingdata`
- S21 `https://learn.microsoft.com/en-us/powershell/module/hyper-v/set-vmnetworkadapter`
- S22 `https://learn.microsoft.com/en-us/windows-server/networking/technologies/pktmon/pktmon-syntax` and `.../pktmon`
- S27 `https://learn.microsoft.com/en-us/windows/win32/hyperv_v2/msvm-virtualsystemmanagementservice-addbootsourcesettings` (read 2026-12-14)
- S28 `https://learn.microsoft.com/en-us/powershell/module/hyper-v/set-vmbios` (read 2026-12-14)
- S29 `https://learn.microsoft.com/en-us/windows/win32/hyperv_v2/msvm-emulatedethernetportsettingdata` (read 2026-12-14)
- Open Specifications search: `openspecs_search` "PXE boot network adapter DHCP option 93 client system architecture Hyper-V": no Hyper-V WMI document in the corpus.

RFCs (primarysource MCP, read 2026-12-05):

- R1 RFC 4578 §2.1 to §2.4 (INFORMATIONAL, current)
- R2 RFC 4578 erratum 4624 (verified): 7 = EFI x86-64, 9 = EFI BC
- R3 RFC 2131 (siaddr, file, sname fields; status DRAFT STANDARD, current per the search page)
- R4 RFC 1350 §4 (INTERNET STANDARD): initial request to TID 69
- R5 RFC 2132 §9.4 and §9.5 (options 66, 67)
- R6 RFC 2348 (TFTP blocksize option, DRAFT STANDARD)
- R7 RFC 5970 (DHCPv6 options for network boot, PROPOSED STANDARD; OPT_BOOTFILE_URL = 59)

Other:

- S9 `https://www.iana.org/assignments/dhcpv6-parameters/dhcpv6-parameters.xhtml` (Processor Architecture Types)
- S10 `https://www.syslinux.org/archives/2014-November/022854.html` (Hyper-V Gen2 PXE EFI64 report; no fix)
- S13 `https://ipxe.org/howto/dhcpd`
- S14 `https://lists.ipxe.org/pipermail/ipxe-devel/2025-November/007651.html` (iPXE 16.1 shim signed, announcement)
- S14b `https://github.com/ipxe/shim/releases/tag/ipxe-16.1`
- S15 `https://ipxe.org/secboot`
- S16 `https://ipxe.org/wimboot`
- S17 `https://ipxe.org/cmd/shim`
- S20 Microsoft Tech Community thread "Hyper-V Default switch IP address range change" `https://techcommunity.microsoft.com/t5/windows-insider-program/hyper-v-default-switch-ip-address-range-change-ver-1809-build/m-p/261431` (forum, not official)
- S23 `https://boot.ipxe.org/` (directory listing)
- S24 `https://ipxe.org/download`
- S25 `https://github.com/ipxe/ipxe` (licences shown: GPL-2.0, UBDL)
- S26 `https://github.com/ipxe/wimboot/releases`

Local files read: `D:\code\hyperward\docs\provision-design.md`, `docs\plan.md`, `docs\research\wmi-disks-and-adapters.md`, `src\HyperWard.Wmi\WmiBackend.Network.cs` (grep only).

### Pages tried that failed

- `.../msvm-virtualsystemmanagementservice-addbootsourcesettings` (two URL forms): HTTP 404 on 2026-12-05. The first of them answered on 2026-12-14 (S27).
- `https://forum.ipxe.org/printthread.php?tid=9950`: HTTP 503.
- `https://ipxe.org/appnote/uefi_secure_boot`: page does not exist (the real page is `https://ipxe.org/secboot`).
