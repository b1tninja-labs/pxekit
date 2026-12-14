# QEMU capture notes: what firmware PXE under QEMU sent (and what it cannot tell us about Hyper-V)

Written 2026-12-06. Every measured value below comes from the committed files in `fixtures/qemu/` (provenance
`emulated`) and is asserted by `crates/pxekit-fixtures/tests/qemu.rs`. **None of this is Hyper-V firmware.** The Hyper-V
account used for this work lacks the Hyper-V Administrators group, so `hv.fixtures` and `hv.arch-observed` are still open
and this note does not close or change either of them.

Labels used: **qemu-seabios** is SeaBIOS 1.17.0-2 plus the iPXE option ROM QEMU 11.1.4 selects for a virtio-net-pci device
(the ROM carries the string `iPXE v1.0.0-591-g7aee315`, as printed by `strings`, not otherwise verified). **qemu-ovmf (EDK II)** is
OVMF from Arch `edk2-ovmf` 202611-1; it produced no capture (section 2).

## 1. Environment and method

- WSL2 distribution `archlinux` (kernel 6.6.87.2-microsoft-standard-WSL2), `/dev/kvm` available, run as root. QEMU
  `qemu-system-x86_64` 11.1.4, `tcpdump`, `nft` and `cargo`/`rustc` 1.100.1 are installed there; nothing was installed or downloaded.
- `lab/qemu/capture.sh MODE OUTDIR` (bash, in WSL as root) boots QEMU headless with no disk, a 30 to 60 second `timeout`, and
  a cleanup trap that kills only the QEMU, tcpdump and pxeserve processes it started and removes the `pxeqemu-*` tap and bridge and
  the `pxeqemu` nft table. Modes: `bios-user`, `uefi-user` (QEMU user-mode networking with `tftp=` and `bootfile=`, capture by `-object
  filter-dump`), `bios-pxeserve`, `uefi-pxeserve` (tap in an isolated bridge with no uplink, the real `pxeserve` in full DHCP mode
  built in WSL from this workspace, `tcpdump` on the tap). `lab/qemu/convert.sh RUNDIR` turns the pcaps into fixtures with
  `pcap2fixture --provenance emulated`.
- The network boot program is a locally generated 6300-byte dummy. The firmware cannot execute it; the capture is everything before that.
- Provenance `emulated` was added to `pxekit-fixtures` for this (separate commit): the `real` provenance demands `guest-generation` and
  `nic-type`, which are Hyper-V labels, and filling them in would have claimed something unmeasured.

## 2. Modes that did not work, and why

### 2.1 UEFI PXE with OVMF (EDK II): blocked, the firmware has no network stack

`uefi-user` boots OVMF (`OVMF_CODE.4m.fd` sha256 `cbabb20bb33d960f9106e0d76cd0668000ffc5bbcc2de3717eb4db7806532801`) with a virtio-net
NIC with `romfile=` (so only the firmware's own drivers could act). The result is `BdsDxe: No bootable option or device was found.`
and a 24-byte pcap (header only): no frame at all. With the default NIC ROM (`efi-virtio.rom`, iPXE as a UEFI driver) the result was the same.

Cause, measured from the firmware's own EFI shell (driven over the serial console): `drivers -b` lists `VirtioNetDxe` (the SNP
driver) and no `MnpDxe`, `ArpDxe`, `Ip4Dxe`, `Udp4Dxe`, `Dhcp4Dxe`, `UefiPxeBcDxe`, `Tcp4Dxe`, `HttpDxe` or TLS driver, `ifconfig` is
not a command there, and the Boot Manager menu holds only "EFI Firmware Setup" and "EFI Internal Shell". The Arch package is built
without the EDK II network stack. Booting from the network needs a different OVMF build (one with `-D NETWORK_DRIVER_ENABLE`
and the PXE and HTTP boot drivers, for example Debian or Ubuntu `ovmf`, or QEMU for Windows' `edk2-x86_64-code.fd`); none is on this machine
and a package install was out of scope. **The scripts take `OVMF_CODE=`/`OVMF_VARS=` so the UEFI modes run unchanged with such a build; that has not
been run.**

### 2.2 HTTP Boot: blocked, same cause

OVMF is the only EDK II firmware here and has no `HttpDxe`/`HttpBootDxe`, so no HTTP Boot entry exists and nothing was captured. iPXE (the
SeaBIOS ROM) can fetch over HTTP but only when scripted or when a DHCP reply carries an `http://` boot file, and that would be an iPXE HTTP request, not a UEFI HTTP Boot client; it was
not attempted and would not answer the question the UEFI HTTP Boot notes leave open. `pxeserve --http-boot-url 16=...` and
`15=...` exist and are covered by the simulated clients, not by firmware.

### 2.3 pxeserve on Linux does not hear DHCP broadcasts (finding, not fixed)

First `bios-pxeserve` run: four DISCOVERs at 0, 1.04, 3.07 and 7.1 s, no answer, empty decision log. A Linux UDP socket bound to a
unicast address never receives a datagram addressed to `255.255.255.255`; Windows delivers it. `pxeserve --mode dhcp` binds only the
address it is given (and refuses wildcards), so on Linux its DHCP responder is deaf to every DISCOVER. `crates/pxeserve/src/server.rs`
already says the Linux behaviour was "untested"; this is the test. Lab workaround in `capture.sh` (Linux only): an `nft` rule on the bridge's `prerouting`
that rewrites broadcast DHCP to `192.168.77.1` and its source from `0.0.0.0` to `192.168.77.254` (the kernel drops a zero-net source to a
unicast destination), plus a `/32` route for `255.255.255.255` out of the bridge so replies do not leave by the default route. The capture is taken on
the tap, before the rewrite. A proper fix would be a Linux-only second DHCP socket bound to `255.255.255.255:67` sharing the lease table of the
first; it was not made (the target is Windows and the change needs a decision about a shared pool).

Later: `--broadcast-listen` adds that socket (`docs/running.md`, "DHCP broadcasts on Linux"). `capture.sh` still uses the `nft` rule and was not
run again with the flag; the captures here were made as described above.
Capturing on the bridge device instead of the tap lost the guest's frames in one run (the bridge lists only what is passed up to the host,
and with `br_netfilter` loaded by Docker the rewrite is visible there), which is why the script captures on the tap.

## 3. Measured: qemu-seabios (iPXE) client

Both captures (`qemu-seabios-user`, `qemu-seabios-pxeserve`) show the same client bytes.

**DHCPDISCOVER** (397 bytes, broadcast flag clear, `chaddr` `52:54:00:12:34:56`), options in wire order: 53 (1 = DISCOVER), 57 (1472), 93
(`00 00`), 94 (`01 02 01`), 60, 77, 55, 175, 61, 97.

| Option | Measured | Compare |
|---|---|---|
| 60 | `PXEClient:Arch:00000:UNDI:002001`, 32 bytes, no NUL | matches Intel PXE 2.1 Table 2-1 form and length 32; UNDI 2.1 matches Note #1 |
| 93 | `00 00` (BIOS) | 2 bytes, not a list; IANA 0 = x86 BIOS |
| 94 | `01 02 01` (type 1 UNDI, 2.1) | UEFI 24.3.1 Table 24.1 layout; 2.1 is the 16-bit UNDI version |
| 97 | `00` + 16 zero bytes (17 bytes) | layout as Intel/RFC 4578; value says nothing: QEMU had no SMBIOS UUID, so byte order (`pxe.opt97`) is **still unmeasured** |
| 61 | `01` + MAC | |
| 77 | `iPXE` (user class, RFC 3004) | UEFI notes: option 77 is not in the HTTP Boot/PXE text; here the client does send it |
| 55 | 1 3 6 7 12 15 17 26 43 60 66 67 119 128 129 130 131 132 133 134 135 175 203 | asks for 43, 60 and **128 to 135** (all of Intel Table 2-1's minimum: 1, 3, 43, 60, 128 to 135) |
| 175 | 45 bytes of iPXE feature flags | iPXE specific, ignored |

**Retransmission** (user-mode run, where the OFFER carries no option 60): DISCOVER at 0.000, again at 1.037 s although an OFFER
had arrived 0.5 ms after the first, REQUEST at 3.069 s. So iPXE waits about 3 s for a PXE-capable (option 60 `PXEClient`) answer before taking a plain OFFER; the
Intel spec's DISCOVER timeouts (4, 8, 16, 32 s, section 7 of `intel-pxe-spec-notes.md`) are not what iPXE does. With the real `pxeserve` the OFFER carried `PXEClient`, the
REQUEST followed 0.47 ms after the DISCOVER, no retransmission. In the first (unanswered) run the DISCOVERs went out at 0, 1.04, 3.07 and 7.13 s: **1, 2 and 4 second gaps, not the Intel 4, 8, 16, 32**.

**REQUEST** (409 bytes) repeats the DISCOVER options and adds 54 (server id) and 50 (requested address).

**TFTP**: RRQ `nbp.kpxe` mode octet with exactly two options, `blksize 1432` and `tsize 0`; **no `timeout`, no `windowsize`**. The datagrams on the wire are 1436 bytes (1432 of data).
every DATA block with a lock-step ACK (no window), final short block of 576 bytes. The TFTP source is the usual new server port; the client source port is a high random port (53160, 54987, 59446 in three runs).
The client sends a gratuitous ARP for its own address (`who-has 192.168.77.100 tell 192.168.77.100`) before the TFTP request.

**IPv6**: none. No guest-originated IPv6, DHCPv6 or router solicitation frame was in either capture (the only non-IPv4 frames are ARP). Hosts on the bridge sent their own IPv6/mDNS chatter, skipped by the converter.

## 4. What pxeserve did against that client (our server vs firmware)

The full exchange is in `fixtures/qemu/qemu-seabios-pxeserve.fixture`. The decision log for it: `offered` ... `OFFER to 255.255.255.255:68 with boot file nbp.kpxe`, `ACK ...`,
`served nbp.kpxe` with the file size.

- OFFER and ACK (346 bytes) carry `yiaddr 192.168.77.100`, `siaddr 192.168.77.1`, `file nbp.kpxe`, option 66 `192.168.77.1`, option 67 `nbp.kpxe`, option 60 `PXEClient`, 93 and 94 echoed, 97 echoed, 61 echoed (RFC 6842, the server must return it), 51/58/59 leases, 1 mask, no router, no DNS, no option 43.
- The iPXE client accepted that OFFER at once, sent the REQUEST, got the ACK, and read the file: **our DHCP server and our TFTP server work against a real BIOS PXE firmware client** (iPXE), including `blksize` negotiation with `tsize` in the OACK.
- Not a discrepancy: option 61 in the OFFER. `intel-pxe-spec-notes.md` section 3 reads Table 2-3 as showing only 97 for an offer; the server echoes 61 as RFC 6842 requires and iPXE had no objection.
- Not exercised: UEFI (arch 7, 9, 16), ProxyDHCP and port 4011, option 43 boot menus, HTTP serving, DHCPv6. None of those was reached by any firmware here.

## 5. Comparison with the notes, and discrepancies

| Question in the notes | Result here |
|---|---|
| `uefi-network-boot-notes` 2: UEFI sends 60 `HTTPClient...`, 93 = 0x0F/0x10, 94, 97 | **Not observed.** No UEFI client ran (section 2). |
| `intel-pxe-spec-notes` 2: option 60 is 32 bytes `PXEClient:Arch:xxxxx:UNDI:yyyzzz` | Confirmed for iPXE (`...00000:UNDI:002001`). |
| `intel-pxe-spec-notes` 3: 93 is 2 bytes; 94 is `1,major,minor`; 97 is `0` + 16 | Confirmed for iPXE. Byte order of 97 unmeasured. |
| `intel-pxe-spec-notes` 3: client asks for 1, 3, 43, 60, 128 to 135 | Confirmed (plus 6, 7, 12, 15, 17, 26, 66, 67, 119, 175, 203). |
| `intel-pxe-spec-notes` 7: DISCOVER retried at 4, 8, 16, 32 s | **Differs for iPXE**: gaps of 1, 2 and 4 s observed; and a 3 s wait for a PXE offer. iPXE is not a reference implementation of that figure. |
| `uefi-network-boot-notes` 2: option 77 not expected | iPXE does send option 77 `iPXE`. A server must not treat 77 as proof of UEFI. |
| `tftp.firmware-quirks` | iPXE asks `blksize 1432` and `tsize 0` only, no `windowsize`/`timeout`. Our server answered with exactly `blksize`+`tsize`. |
| `pxeserve` Linux support | **Finding**: DHCP broadcasts are not received on Linux (2.3). Not fixed. |

No bug in `pxekit-dhcp`, `tftpkit` or `pxekit-http` was found; the decoders accepted every captured packet, and `classify` returns `Class::Bios` for the client with no disagreement.

## 6. What this cannot tell us about Hyper-V

- It is iPXE, not the Microsoft BIOS PXE ROM of the Generation 1 legacy adapter (an emulated DEC/Intel NIC with its own ROM) and not the Generation 2 UEFI network stack. Option order, option 55 list, retransmit timing, UNDI version, block size and the option 77 `iPXE` are all properties of iPXE.
- It is not EDK II: no UEFI client was captured at all, so arch 7, 9, 16 values, `HTTPClient`, the HTTP request headers, `Range`, `HEAD` use, and whether Generation 2 even attempts HTTP Boot stay unmeasured.
- The NIC was virtio-net; Hyper-V's legacy or synthetic adapters were not involved. The UUID was zero. The network was a private Linux bridge.
- It does show that the BIOS PXE path of our server is correct against one real client implementation, that a PXE `OFFER` must carry option 60 `PXEClient` to be taken at once by iPXE, and that the `pcap2fixture` + `emulated` pipeline works end to end. The same scripts run an EDK II client once an OVMF build with the network stack is supplied.

## 7. Reproducing

    wsl -d archlinux -u root -- bash /mnt/d/.../lab/qemu/capture.sh bios-user /tmp/out
    wsl -d archlinux -u root -- bash /mnt/d/.../lab/qemu/capture.sh bios-pxeserve /tmp/out      # needs a release pxeserve built in WSL
    wsl -d archlinux -u root -- bash /mnt/d/.../lab/qemu/convert.sh /tmp/out                      # from the workspace root

`PXESERVE` (default `/root/pxetarget/release/pxeserve`), `OVMF_CODE`, `OVMF_VARS`, `PXE_QEMU_NIC`, `PXE_QEMU_SECS`, `PXE_QEMU_WORK` override the defaults. Build pxeserve in WSL with
`CARGO_TARGET_DIR=/root/pxetarget cargo build --offline -p pxeserve --release` (the sibling checkouts `tftpkit`, `httpkit`, `dhcpkit` must sit beside the workspace). Run the tests with
`cargo test -p pxekit-fixtures --test qemu`.
