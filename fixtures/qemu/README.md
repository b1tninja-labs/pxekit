# fixtures/qemu: firmware captures under QEMU (NOT Hyper-V)

These fixtures are real client packets recorded from firmware running in QEMU inside WSL2. **They are not Hyper-V
captures** and say nothing about what Hyper-V Generation 1 or Generation 2 firmware sends. They have provenance
`emulated`, `guest-generation: none`, `nic-type: none`, and their firmware label starts `qemu-` and ends `NOT Hyper-V
firmware`. `hv.fixtures` and `hv.arch-observed` stay open.

| File | Client | Server | Observed |
|---|---|---|---|
| `qemu-seabios-user.fixture` | qemu-seabios: SeaBIOS 1.17.0-2 with the iPXE option ROM of a virtio-net-pci device | QEMU user-mode networking (SLIRP DHCP and TFTP) | DISCOVER x2, OFFER x2, REQUEST, ACK, TFTP read of 6300 bytes |
| `qemu-seabios-pxeserve.fixture` | the same | the real `pxeserve` (full DHCP mode, this workspace) on an isolated Linux bridge | DISCOVER, OFFER, REQUEST, ACK, TFTP read of 6300 bytes |

There is **no qemu-ovmf (EDK II) fixture**: the OVMF in this environment (Arch `edk2-ovmf` 202611-1) has no UEFI network
stack, so it never sends a DHCP packet. See `docs/research/qemu-capture-notes.md`.

## Provenance

- Date: 2026-12-06. Host: Windows 11, WSL2 distribution `archlinux`, kernel 6.6.87.2-microsoft-standard-WSL2.
- QEMU emulator version 11.1.4 (`/usr/sbin/qemu-system-x86_64`), KVM accelerated, machine `pc`, NIC
  `virtio-net-pci,mac=52:54:00:12:34:56`, no disk, headless, serial to a file.
- SeaBIOS 1.17.0-2 (the BIOS bundled with that QEMU) and the iPXE ROM QEMU picks for virtio-net (`pxe-virtio.rom`).
- Commands: `lab/qemu/capture.sh bios-user OUT` and `lab/qemu/capture.sh bios-pxeserve OUT`, then
  `lab/qemu/convert.sh OUT` (which calls `pcap2fixture --provenance emulated`). The exact QEMU command line and the pcap
  SHA-256 are in each file's `source:` lines and in `OUT/<mode>.meta`.
- pcap sizes and hashes of the runs the committed files were converted from: `qemu-seabios-user` 10577 bytes, sha256
  `5d2bf886c0e7fb36072ed7a65d3f2d026ce06021f5e980679acb4a8a2a62a29e`; `qemu-seabios-pxeserve` 14560 bytes, sha256
  `af434a8bf3f7f44823631b9935b0d747fd8e733bde1357b2407e4a2c5f4866dc`. A rerun gives different bytes (timestamps, transaction
  ids, ports) with the same shape; the pcaps are not committed (`docs/fixtures.md` rule 6).
- The network boot program is a 6300-byte locally generated dummy (150 lines of `PXEKIT-DUMMY-NBP-NOT-AN-EXECUTABLE-nnnnnn`).
  No third-party boot binary was downloaded or run. iPXE (the ROM) is what ships inside QEMU.
- `qemu-seabios-user`: capture is QEMU's `filter-dump` on the user-mode netdev, so frames are exactly what the guest and SLIRP
  exchanged. `qemu-seabios-pxeserve`: `tcpdump` on the tap device, i.e. the guest's own frames before any bridge or
  netfilter processing. On Linux the DHCP broadcasts only reach `pxeserve` through an `nft` rewrite in the lab script
  (see the notes); that rewrite happens after the tap, so these packets are unaltered, but the `pxeserve` decision log shows the
  rewritten source `192.168.77.254`.
- The client UUID (option 97) is all zeros: QEMU was given no SMBIOS UUID. Do not read byte order from it.

Never edit these files by hand; add a new capture instead (`docs/fixtures.md`).
