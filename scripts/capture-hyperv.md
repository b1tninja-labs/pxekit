# Capturing Hyper-V network-boot exchanges

Status: a checklist for a person with Hyper-V Administrators rights. Nothing here has been run; it was assembled from `docs/research/hyperv-network-boot.md` and from Microsoft Learn pages read on 2026-12-05. Marks: **[verified]** stated on a Microsoft page read for this checklist, **[unverified]** inferred or not found, check on the host.

Output is a fixture file under `fixtures/hyperv/` in the format of `docs/fixtures.md`. Real captures are never edited afterwards.

Pages read: `pktmon start`, `pktmon filter add`, `pktmon etl2pcap` and the pktmon command-formatting overview (all Microsoft Learn, `windows-server/administration/windows-commands/` and `windows-server/networking/technologies/pktmon/`).

## What the script changes

`scripts/capture-hyperv.ps1` changes **nothing** in the Hyper-V configuration: no switch, VM, adapter, firmware or boot-order setting. It changes pktmon state on the host (filters, a running capture) and writes files to an output folder you name outside the repository. It is a dry run unless `-Execute` is given. You start and stop the VM yourself.

Not changed by the script, and needed by you beforehand (research note section 3 and 4): the internal switch, host IP, firewall rules for pxeserve, the VM, its adapter, and the boot order.

## Common preparation

1. Read the research note sections 3 and 4.1 to 4.4. Create the Internal switch `pxelab` with host address 192.168.77.1/24 (**[unverified]** commands, research note 3.1), static MAC on the guest adapter (`Add-VMNetworkAdapter -StaticMacAddress` / `Set-VMNetworkAdapter -StaticMacAddress`, **[verified]** in research note S7, S21).
2. One DHCP responder only: pxeserve on 192.168.77.1, or the lab's chosen server. Never the Default Switch or an External switch (research note 3.1).
3. Pick the output folder outside the repository, one per run, for example `D:\temp\pxe-captures\2026-12-05-gen2-pxe`. The script refuses a folder inside the repository.
4. Record before starting: host build (`[Environment]::OSVersion.Version` and `(Get-CimInstance Win32_OperatingSystem).BuildNumber`), VM generation, firmware settings read back (`Get-VMFirmware`, Gen2), the adapter MAC, `BIOSGUID` if readable, and the hashes of every served file.
5. `pktmon` runs from an elevated prompt (**[unverified]**: the pages read do not state the requirement; an unelevated run will show it).
6. Dry run first: `.\capture-hyperv.ps1 -Scenario Gen2Pxe -VmName lab-g2 -ClientMac 00-15-5D-AA-00-02 -GuestFirmware "..." -OutDir <folder>`. Read what it prints.

## Capture method

Only pktmon is scripted, because it is in-box (Windows 10 1809 and later, Server 2019 and later, **[verified]**) and the research note names it the default (owner decision 6.1 item 8). The capture point is the host side of the internal switch (research note 4.4, **[unverified]**: that the host sees the guest's packets on `vEthernet (pxelab)` is the design, not a measurement).

Alternatives, **not scripted and not verified here**: Wireshark with Npcap on the `vEthernet (pxelab)` adapter (research note 4.4: not verified; Npcap is a separate download that needs a human decision), and port mirroring to a monitoring VM (`Set-VMNetworkAdapter -PortMirroring`, **[verified]** to exist, research note S21, needs the source and destination on the same switch with the destination a VM; this changes Hyper-V configuration and is out of this script's scope). `netsh trace` was not read for this work and is not used.

The commands the script runs, with what was verified:

| Command | Purpose | Status |
|---|---|---|
| `pktmon filter add -i 192.168.77.0/24` | frames to or from the lab subnet (CIDR is documented) | **[verified]** |
| `pktmon filter add -p 67`, `-p 68`, `-p 4011` | DHCP and ProxyDHCP, including the client's 0.0.0.0 broadcasts that the subnet filter misses | **[verified]** flag; 4011 per the PXE specification (research note, unread there) |
| `pktmon start --capture --comp nics --pkt-size 0 --file-name <etl>` | start; `--pkt-size 0` logs the whole packet, the default is 128 bytes | **[verified]** |
| `pktmon stop` | end the capture | **[verified]** (overview page) |
| `pktmon etl2pcap <etl> --out <pcapng>` | convert to pcapng | **[verified]**: output is pcapng; dropped packets are excluded unless `--drop-only`; timestamp fidelity is not stated (**[unverified]**) |
| `pktmon filter remove` | removes **all** filters, so it runs only with `-ResetPktmonFilters` | **[verified]** |

A filter on the guest MAC (`pktmon filter add -m <mac>`) exists (**[verified]** flag) but the accepted MAC spelling is not shown on the page; the script does not use it. TFTP data moves on a server-chosen port, which the subnet filter catches.

## Scenario A: Generation 1, legacy adapter, BIOS PXE (run A of the research note)

1. VM: Generation 1, no disk, a **legacy** network adapter on `pxelab` with a static MAC (`Add-VMNetworkAdapter -IsLegacy $true`, **[verified]** S7). hyperward cannot add a legacy adapter (research note 2.2): PowerShell only.
2. Boot order: legacy NIC first (`Set-VMBios -StartupOrder` takes `LegacyNetworkAdapter`, `CD`, `IDE`, `Floppy`, **[verified]** by its page, never run; WMI `BootOrder` with 3 = PXE, **[verified]** S6).
3. Server offers `undionly.kpxe` for architecture 0 and logs options 60, 93, 94, 97 as received.
4. `.\capture-hyperv.ps1 -Scenario Gen1Legacy ... -Execute`; when it says capture is running, start the VM; stop at the iPXE banner or after the timeout.
5. Convert (the script prints the command): `--guest-generation 1 --nic-type legacy`.

## Scenario B: Generation 2, synthetic adapter, UEFI PXE (run C)

1. VM: Generation 2, no disk, one synthetic adapter on `pxelab`, static MAC. Secure Boot **off** for this first pass.
2. Boot order: network first: `Set-VMFirmware -VMName <vm> -FirstBootDevice (Get-VMNetworkAdapter -VMName <vm>)` (**[verified]** S5; the VM must be Off).
3. Server offers `ipxe.efi` for the architecture it logs. Do not assume 7.
4. Capture as in A with `-Scenario Gen2Pxe`; conversion `--guest-generation 2 --nic-type synthetic`.

## Scenario C: Generation 2 UEFI HTTP Boot (run G)

Whether Hyper-V Gen2 firmware attempts HTTP Boot at all is **unconfirmed** (research note 1.2, 4.3). The VM, switch and boot order are as scenario B; the difference is the server, which answers a client that sends an `HTTPClient` vendor class with a URL, and the expectation that a negative result is a result. Capture with `-Scenario Gen2Http`. If no `HTTPClient` appears in the capture, commit the PXE-class fixture from the same run with a `source:` line saying so, and record the negative in `docs/research/hyperv-network-boot.md`.

## After the capture

1. `pktmon stop` ran and the `.etl` and `.pcapng` exist; the script prints their SHA-256. Keep both and the pxeserve log in the output folder.
2. Run the printed `pcap2fixture` command (needs a Rust toolchain; the pcapng can be copied to any machine). Fixes if it reports `SnapLengthTruncated`: the capture was started without `--pkt-size 0`; recapture.
3. If the fixture holds each packet twice, see "pktmon records a packet at several points" in `docs/fixtures.md`.
4. Put the fixture at `fixtures/hyperv/<name>.fixture`, run `cargo test -p pxekit-fixtures`, commit the fixture alone with the run notes' location in the message.
5. Never edit it afterwards.
