# Hyper-V network-boot lab runbook

Status: written 2026-12-05, before any Hyper-V run; the account that wrote it lacked the Hyper-V Administrators group (owner decision D7 in `ROADMAP.md`). Lab runs on 2026-12-15 then booted a Generation 1 guest (BIOS PXE) and a Generation 2 guest (UEFI PXE over IPv4, Secure Boot off); UEFI HTTP Boot and IPv6 did not boot (section 2). `fixtures/hyperv/` holds the two PXE exchanges. The repository does not record that every step below was followed (the pktmon capture of section 7 was not), so a statement marked **[unverified]** is still an expectation. Marks used below: **[research]** stated in `docs/research/hyperv-network-boot.md` from a Microsoft page that note cites; **[hyperward]** stated in the docs of hyperward, a separate project that is not part of this repository (its `docs/mcp.md`, read on the author's machine); **[unverified]** inferred, from a forum, or not found; a run of this procedure is the first test of it. The Microsoft Learn pages themselves were not re-read for this runbook: the primarysource corpus offered here holds RFCs and Open Specifications, not Microsoft Learn, so the cmdlet and WMI facts rest on the research note's citations and must be checked against the pages (`Set-VMFirmware`, `Add-VMNetworkAdapter`, `Set-VMBios`, `New-VMSwitch`) before use.

Who does what. `pxeserve` serves the boot files and logs every decision (`docs/running.md`). `hyperward` creates and changes the switch and the VMs and powers them (`docs/hyperward-contract.md` for the server side of that hand-off). The operator does the things neither can: host IP address, firewall rules, packet capture, fetching boot assets. pxekit does not drive Hyper-V (`PLAN.md`).

## 0. Preconditions

1. A Windows host with Hyper-V and an operator who is in Hyper-V Administrators (or whose broker is). The account this runbook was written under is not.
2. hyperward's broker running with a policy that grants the provision and operate tiers, a switch policy that allows an internal switch (`HYPERWARD_POLICY_SWITCHES`), and a path policy that covers any disk hyperward must attach (none is needed here: the guests have no disk). Most of the provision tier is **written, never run on a host** [hyperward], so the first use of `create_vswitch`, `create_vm` and `add_vm_nic` is also a verification of those.
3. `pxeserve` built (`cargo build -p pxeserve --release`) and the boot assets fetched by a human (`docs/assets.md`): no binary is vendored here, and none is fetched by any script without `-Execute`. Hash each file and write the hash in the run notes.
4. A first-party marker boot program exists (`nbp/bios` for Generation 1, `nbp/uefi` for Generation 2; build with their `build.sh` in WSL, see their READMEs). It prints `PXEKIT-NBP-BIOS-OK` or `PXEKIT-NBP-UEFI-OK` on screen and COM1. Both booted on Hyper-V on 2026-12-15 (section 2). See "What pass means".
5. A per-run folder outside every git repository, for example `D:\temp\pxe-runs\2026-12-05-gen2-pxe\`. The log file, the pktmon capture, hashes and notes go there.

## 1. Switch choice

| Switch | Use | Why |
|---|---|---|
| **Internal**, dedicated, named for example `pxelab` | **Use this.** | The host gets a `vEthernet (pxelab)` adapter, so the server runs on the host, binds that address, and nothing on a real LAN can hear it or answer the guest. **[research]** |
| Private | Only if the server runs in a guest VM. | There is no host adapter, so no host capture. **[research]** |
| External | **Do not use** for these tests. | The lab's DHCP or ProxyDHCP answers would reach real machines and the real DHCP server would answer the guest. **[research]** |
| Default Switch | **Do not use.** | Hyper-V owns it with its own NAT and DHCP; reports (Microsoft Tech Community forum threads, not Microsoft documentation) say its range changes across reboots and it is recreated at boot. A second DHCP server there competes with it. **[unverified]** |

Steps:

1. hyperward `create_vswitch` with type `internal` and the name `pxelab`. This is a write operation that has never been run on a host. If it fails, the PowerShell fallback in the research note is `New-VMSwitch -Name pxelab -SwitchType Internal` (**[unverified]**, page not fetched).
2. The host-side address is **not** set by hyperward. The operator gives the `vEthernet (pxelab)` adapter a static address, for example `192.168.77.1/24` (research note: `New-NetIPAddress -InterfaceAlias "vEthernet (pxelab)" -IPAddress 192.168.77.1 -PrefixLength 24`; shape **[unverified]**). That address is the `--bind` address.
3. The operator adds firewall rules if the firewall would drop the traffic (`docs/running.md`, "Windows firewall"). pxeserve and hyperward do not.

Because an Internal switch has no DHCP server, the guest gets its address from pxeserve in **full DHCP** mode (`--mode dhcp --switch pxelab --i-am-the-only-dhcp-server no-other-dhcp-server-on-this-switch`). That is safe only because the switch is dedicated; confirm with `Get-VMNetworkAdapter -ManagementOS` or hyperward `list_vswitches` that no other VM is connected to it. ProxyDHCP mode is for the case where something else on the segment already supplies addresses.

`DhcpGuard` drops DHCP replies from a VM's adapter; it is irrelevant while the server runs on the host and would need to be Off on the server VM's adapter otherwise **[research]**.

**What the first real runs showed (2026-12-15).** A Generation 1 guest with the legacy adapter (ROM "Hyper-V PXE Network Boot 09.14.2011") DECLINEd every ACK from a full-DHCP `pxeserve` started without `--pxe-vendor-option` (run 5; the gaps between ACK and DECLINE doubled: 8, 16, 32 s) and booted `nbp/bios` when `--pxe-vendor-option` was given (run 6; option 43 `06 01 08 FF` in OFFER and ACK, both broadcast, flags 0x8000). So for a Generation 1 legacy guest in full DHCP mode, start with `--pxe-vendor-option`. A Generation 2 guest (UEFI PXE over IPv4, Secure Boot off) booted `nbp/uefi` with the option on (run 7); it was not run without it, so **whether Generation 2 needs the option is untested**, and Secure Boot on and IPv6 were not run. UEFI HTTP Boot was tried (run 8) and did not happen: the Generation 2 firmware sent no `HTTPClient` class (section 6). The option's default stays off. Both firmwares probed with a size-only request, aborted it and asked again; that is normal (`ROADMAP.md` `tftp.firmware-quirks`). The packets are in `fixtures/hyperv/gen1-legacy-pxe.fixture` and `fixtures/hyperv/gen2-pxe.fixture`.

## 2. Server configuration

Create `D:\temp\pxe-runs\<run>\pxeserve.conf` (the config format is in `docs/running.md`) with the root, the log file in the run folder and one entry per architecture you expect, then validate it with no sockets:

    pxeserve.exe --config <conf> --bind 192.168.77.1 --mode dhcp --switch pxelab --i-am-the-only-dhcp-server no-other-dhcp-server-on-this-switch --print-config

The boot-file table is keyed by the architecture number the guest sends in DHCP option 93. IANA values (the registry was read raw on 2026-12-05): 0 x86 BIOS, 6 x86 UEFI, 7 x64 UEFI, 15 x86 UEFI HTTP, 16 x64 UEFI HTTP **[research]**. The 2026-12-15 runs logged 0 from a Generation 1 legacy guest and 7 from a Generation 2 guest doing UEFI PXE; no HTTP Boot value was seen. Set the table from what the log shows, not from this paragraph. A client whose architecture is not in the table gets silence and a logged `dropped` line; that is the correct, visible signal.

Suggested first tables (the file names are the assets of `docs/assets.md`; whether each works on Hyper-V is exactly what the runs measure):

| Scenario | `[arch]` | `[http_boot]` |
|---|---|---|
| Gen 1, legacy adapter | `0 = undionly.kpxe` | none |
| Gen 2, UEFI PXE, Secure Boot off | `7 = snponly.efi` (try `ipxe.efi` second) | none |
| Gen 2, UEFI HTTP Boot | `16 = snponly.efi` (TFTP fallback entry, optional) | `16 = http://192.168.77.1:8080/snponly.efi` with `--http-port 8080` |

**Chain loop hazard.** iPXE, once started, runs DHCP again and, unmodified, would be offered the same boot file and reload itself forever. `pxeserve` now answers a request whose user class (option 77) is exactly `iPXE` with the `ipxe_script` file (or `ipxe_script_url` for HTTP boot) instead of the architecture's boot file, which breaks the loop when `ipxe_script` is set (`docs/running.md`, "Chainloading iPXE"). That rule is tested against synthetic requests only; **[unverified]** that a real iPXE on Hyper-V sends the class and follows the script. Without `ipxe_script`, or for a run that does not need the second stage, use an iPXE built with an embedded marker script that does not chain (`docs/assets.md`, "Test NBP from source"), or a first-party marker program (`nbp/`, `ROADMAP.md` `hv.nbp`).

## 3. Starting and stopping the server (what hyperward does)

Start `pxeserve.exe` as a child process with standard input piped, standard output piped and read line by line, standard error redirected to a file (or `--quiet`), and optionally `PXESERVE_STOP_FILE` set to a path in the run folder.

1. Read lines from standard output until the first one with `"event":"ready"` (success) or `"event":"error"` (the process exits with the stated code). Everything on standard output is one JSON object per line. Treat a missing line after 30 seconds as a failure and kill the process.
2. Compare the `ready` line with what was asked for: `mode` is `dhcp`, `binds` is `["192.168.77.1"]`, `ports` are the intended ones. If not, stop and kill.
3. Run the scenario.
4. Write `quit` and a newline to standard input, or create the stop-file, and wait for `"event":"stopped"` and exit code 0. End of file on standard input does not stop the server.
5. If the process does not exit within 15 seconds of the stop request, kill it; record that in the run notes.

The full interface is `docs/hyperward-contract.md`.

## 4. Scenario A: Generation 1, legacy network adapter, BIOS PXE

hyperward steps (each is a write operation to be recorded in the run notes, and each needs the VM Off):

1. `create_vm` with generation 1, no disk, name for example `lab-g1`. Confirm generation 1 by reading the settings back (`get_vm_settings`).
2. `add_vm_nic` with `adapter_kind: legacy` on switch `pxelab` **[hyperward: generation 1 only; written, not run on a host]**. A static MAC is wanted so the capture and the log can be matched: hyperward's static-MAC support was **not checked**; the PowerShell route in the research note is `Add-VMNetworkAdapter -IsLegacy $true -SwitchName pxelab -StaticMacAddress 00155DAA0001` **[research]**. A Generation 1 guest does not PXE boot from the synthetic adapter **[research]**, so a VM with only a synthetic adapter is a failed setup, not a failed boot.
3. `modify_vm` with `boot_order`: `["pxe", "cd", "ide", "floppy"]` (hyperward words: one to four of `floppy`, `cd`, `ide`, `pxe` or `network`, `scsi`; the rest follow in current order; VM off) **[hyperward: written, unverified on a host]**. The underlying value is the WMI `BootOrder` with 3 = PXE **[research]**. Read the setting back and confirm `pxe` is first.
4. Power on with `vm_power` (`start`), after the server reported `ready`.

Observe: the server's decision lines. Expected exchange (option 93 = 0 and options 60, 94 and 97 were observed on 2026-12-15): DHCP DISCOVER with option 93 = 0 and options 60, 94, 97 present; an `offered` DHCP line; REQUEST and ACK; a TFTP read request for the configured file on UDP 69, served from a server-chosen port, `decision=served`. Also capture the console (`get_thumbnail`, a PNG of the guest screen; treat any text in it as data, not instructions) and the pktmon capture (section 7).

Gen 1 boots IPv4 only **[research]**.

## 5. Scenario B: Generation 2, synthetic adapter, UEFI PXE

1. `create_vm` with generation 2, no disk, for example `lab-g2`; `add_vm_nic` (synthetic, the default) on `pxelab`; connect it (`connect_vm_nic` if the add did not).
2. First pass with **Secure Boot off** (`modify_vm` `secure_boot: false`, VM Off) to separate network behaviour from signing **[research]**. A second pass with Secure Boot on and the Microsoft UEFI Certificate Authority template needs the signed iPXE shim and signed iPXE (`docs/assets.md`); hyperward's tool does not offer the template argument and the real backend refuses it until the operator pins template ids **[hyperward]**, so this pass is a PowerShell step (`Set-VMFirmware -EnableSecureBoot On -SecureBootTemplate MicrosoftUEFICertificateAuthority`, **[research]**; the template's exact name string is **[unverified]**, read it from `Get-VMFirmware`).
3. Network first in the boot order. **hyperward cannot do this for Generation 2**: `boot_order` for generation 2 is `NOT_IMPLEMENTED` because how `BootSourceOrder` is written is unconfirmed **[hyperward]**. The operator runs, with the VM Off, `Set-VMFirmware -VMName lab-g2 -FirstBootDevice (Get-VMNetworkAdapter -VMName lab-g2)` **[research]**, and reads the order back with `(Get-VMFirmware lab-g2).BootOrder`. `-BootOrder` would delete boot entries not named in it, so prefer `-FirstBootDevice` **[research]**. An empty guest with a single network adapter may reach the network entry anyway; that is **[unverified]**.
4. IPv4 is the default network boot protocol; `modify_vm` `network_boot_protocol: ipv4` makes it explicit (Gen 2, VM Off) **[hyperward]**. For IPv6, `pxeserve` answers only the stateless DHCPv6 boot options (no address assignment, no proxy DHCPv6); see section 11.
5. Power on after `ready`.

Observe: option 93 value and option 60 string in the log (observed on 2026-12-15: 7 and `PXEClient:Arch:00007:UNDI:003000`), `offered`, TFTP `served` for the boot file. Under Secure Boot a rejected loader shows as a firmware security message or a silent move to the next boot entry (**[unverified]** wording).

## 6. Scenario C: Generation 2, UEFI HTTP Boot

No Microsoft page says whether the Hyper-V Generation 2 firmware attempts HTTP Boot **[research]**. Run 8 (2026-12-15, Secure Boot off, network adapter first) measured a negative: the firmware sent only the `PXEClient` class and booted over the TFTP fallback (`ROADMAP.md` `hv.gen2.http`). Whether another firmware setting turns HTTP Boot on is unknown. This scenario is a measurement and a recorded negative result is a result.

1. Same VM and switch as scenario B. Start `pxeserve` with `--http-boot-url 16=http://192.168.77.1:8080/snponly.efi --http-port 8080` (the architecture number to use is the one the log shows; 16 is the IANA value for x64 UEFI HTTP Boot) and the file present in the root.
2. HTTP Boot is not a Hyper-V setting. The guest tries it only if its firmware does so on its own; there is no switch for it in the research. Boot order and power-on are as scenario B.
3. Observe: a DHCP DISCOVER whose option 60 starts with `HTTPClient` (UEFI 2.11 section 24.7.4.1.1) and a `decision=offered` line carrying the URL, then an HTTP request for the path: `proto=http decision=served`.
4. If no `HTTPClient` class ever appears, record the negative result, with the option 60 and 93 values the guest did send (it will normally be the PXE class), in the run notes and in `docs/research/hyperv-network-boot.md`.

No real firmware has received `pxeserve`'s HTTP Boot answer. On loopback it is exercised in ProxyDHCP mode, where the simulated client of `crates/pxeserve/tests/simclient.rs` ends at the OFFER, and in full DHCP mode by `synthetic_uefi_http_boot_gets_the_url_in_full_dhcp_mode_and_downloads_the_file` in `crates/pxeserve/tests/simclient_fixtures.rs` (DISCOVER, OFFER, REQUEST, ACK and the download; synthetic: the real Generation 2 packets with options 60 and 93 changed). Whether a firmware accepts it is still unmeasured. A second attempt with ProxyDHCP needs some other DHCP server on the segment, which a dedicated Internal switch does not have.

## 7. Capture and fixtures

Use `scripts/capture-hyperv.ps1` (dry run by default; it changes pktmon state and writes under `-OutDir`, never Hyper-V configuration) and `scripts/capture-hyperv.md` for the checklist. It was parse-checked only and has never run; its first run tests it.

1. Per scenario, from an elevated prompt (pktmon's need for elevation is **[unverified]**):

        .\scripts\capture-hyperv.ps1 -Scenario Gen1Legacy -VmName lab-g1 -ClientMac 00-15-5D-AA-00-01 -GuestFirmware "BIOS, legacy adapter" -OutDir D:\temp\pxe-runs\<run>\capture

   Read the dry-run output, then add `-Execute`. Scenarios are `Gen1Legacy`, `Gen2Pxe`, `Gen2Http`. The script starts the capture, waits while **you** start the VM, stops the capture and converts to pcapng. Start the VM (hyperward `vm_power start`) only after it says capture is running and after pxeserve has reported `ready`.
2. Save the pxeserve log file, the captured `.etl` and `.pcapng`, the SHA-256 of every served file, the host build, the VM generation, the firmware settings read back, the adapter MAC and `BIOSGUID` (if readable) in the run folder.
3. Convert with the `pcap2fixture` command the script prints, with `--guest-generation 1 --nic-type legacy` or `--guest-generation 2 --nic-type synthetic` (`docs/fixtures.md`). Name files `gen1-legacy-pxe.fixture`, `gen2-pxe.fixture`, `gen2-http.fixture` (`-2`, `-3` for repeats), place them under `fixtures/hyperv/`, run `cargo test -p pxekit-fixtures`, and commit each fixture alone with the run folder's location in the message. A real fixture is never edited afterwards; a wrong one is deleted and recaptured with the reason in the commit. pcap, pcapng and etl files are never committed.
4. Only then update `docs/research/hyperv-network-boot.md` (option 93, 60, 94, 97 as observed, the byte order of option 97 against `BIOSGUID`, whether HTTP Boot is attempted, TFTP block sizes and retransmit timing the firmware shows) and the ROADMAP rows `hv.fixtures` and `hv.arch-observed`.

The simulated clients (`docs/simclient.md`) produce synthetic transcripts. They must never be filed under `fixtures/hyperv/`.

## 8. What pass means

Two levels, recorded separately.

**Level 1, network path (observable today).** All of:

- the `ready` line was seen and the server did not exit during the run;
- the log shows, in order for the scenario: DHCP `offered` for the guest's MAC, then `served` for the boot file over TFTP (Gen 1 and Gen 2 PXE) or HTTP (Gen 2 HTTP Boot), with the client's options 60 and 93 recorded as sent;
- the SHA-256 of the file on disk equals the recorded hash, and the transfer ended without a `refused` or `dropped` line for that MAC and file;
- the pktmon capture contains the exchange and converts to a fixture that `pxekit-fixtures` parses.

**Level 2, the guest ran the program (needs a marker NBP, `nbp/`).** The console shows the marker string and the guest halts or sleeps rather than reloading the boot file. The Generation 1 and Generation 2 PXE runs of 2026-12-15 reached this level with the programs under `nbp/`. Without a marker program level 2 is **not achievable**; the thumbnail may show iPXE's banner, and that is evidence but not a pass criterion, because the unmodified iPXE would then loop (section 2).

| Scenario | Pass at level 1 | Negative results that count as results |
|---|---|---|
| A, Gen 1 legacy | option 93 = 0 logged, `offered`, TFTP `served` of `undionly.kpxe` | no DISCOVER from the guest (wrong adapter kind or boot order); a DISCOVER with no offer (guard, firewall, wrong bind); an offer and no TFTP request |
| B, Gen 2 PXE | an architecture value logged and present in the table, `offered`, TFTP `served` | the architecture is not in the table (the log says so); the guest never asks; Secure Boot rejects an unsigned loader |
| C, Gen 2 HTTP Boot | an `HTTPClient` class logged, an offer carrying the URL, HTTP `served` | no `HTTPClient` class ever appears (the expected possibility **[research]**); HTTP requested but the firmware does not accept the ACK |

The roadmap rows `hv.gen1.legacy` and `hv.gen2.pxe` became `[ok]` on 2026-12-15 on the lab runs described in section 2 (scenarios A and B; the run folders are outside the repository, so those runs are not reproducible in CI). `hv.gen2.http` and `hv.bootorder` stay `[open]`: scenario C gave a negative (run 8, section 6) and the scripted boot-order step is not done.

## 9. Teardown

Stop pxeserve (section 3). Remove the firewall rules the operator created. hyperward `delete_vm` for the lab VMs (they are Off and diskless) and `delete_vswitch` for `pxelab`. Keep the run folder.

## 10. What remains unverified

- Any step above that the 2026-12-15 runs (section 2) do not show: teardown, the capture script, Secure Boot on, IPv6, and repeatability (those runs are not reproducible in CI).
- That hyperward's provision-tier operations (`create_vswitch`, `create_vm`, `add_vm_nic` including the legacy kind, `modify_vm` `boot_order` and `network_boot_protocol`) work on a real host; they were written and tested in memory only, and this repository does not record that the 2026-12-15 runs used them.
- Static MAC assignment through hyperward; Generation 2 `BootSourceOrder` through hyperward (`NOT_IMPLEMENTED`).
- What a Generation 2 guest sends for HTTP Boot, and the byte order of option 97 against `BIOSGUID` (options 93, 60, 94 and 97 for Generation 1 and Generation 2 PXE are recorded in `ROADMAP.md` `hv.arch-observed`).
- Whether any firmware setting makes Generation 2 attempt UEFI HTTP Boot (run 8 saw no attempt).
- Whether `undionly.kpxe`, `ipxe.pxe`, `ipxe.efi`, `snponly.efi` and the signed shim start on Hyper-V at all (`docs/assets.md`, runs A to F).
- Whether pxeserve's TFTP and DHCP behaviour satisfies real Hyper-V firmware beyond the two PXE boots of 2026-12-15 (small marker programs; retransmission never observed).
- Full DHCP mode with an HTTP Boot offer against real firmware; the full-DHCP address pool (a derived /24 block, no router, no DNS) being enough for more than the single guest of each run.
- Firewall behaviour for TFTP's ephemeral data ports; whether binding UDP 67 and 69 on the host adapter needs elevation; whether the host sees the guest's broadcasts on `vEthernet (pxelab)` in pktmon.
- The exact cmdlet and WMI spellings from Microsoft Learn, which were not re-read for this runbook.

## 11. IPv6 interface index for DHCPv6

Only if a Generation 2 guest is to boot over IPv6. DHCPv6 clients send to `ff02::1:2` (RFC 9915 section 5), so the server must join that group on the lab interface, and for that it needs the interface index of the host adapter on the lab switch (for a Hyper-V Internal switch, the `vEthernet (pxelab)` adapter). List the indexes as text for the operator to run in PowerShell, not executed by this repository:

    Get-NetAdapter | Select Name,ifIndex

Then name the IPv6 address on that adapter and the index, for example `bind = fd00:77::1` and `interface = 12` in the config file, or `--bind fd00:77::1 --interface 12`. A link-local bind (`fe80::...`) works the same way and needs the index. `docs/running.md` has the rules.

Unverified: that a Generation 2 guest on a Hyper-V switch sends a DHCPv6 Solicit or Information-request that `pxeserve` receives through the joined group. Delivery of `ff02::1:2` has been tested on loopback on Windows (a socket bound to `::1`) and on local or virtual interfaces on Linux, not across a Hyper-V switch.
