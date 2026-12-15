# nbp/uefi: a harmless UEFI x64 test network boot program

`hv.nbp` (UEFI half). A first-party UEFI application (PE32+, subsystem 10 EFI application, machine x86-64) for use as a
network boot program over UEFI PXE (TFTP) and UEFI HTTP Boot on Hyper-V Generation 2 with Secure Boot off (the image is
unsigned). It touches no disk and no network. `pxekit` never runs it; the lab serves it and watches the console.

## What it does

`efi_main(ImageHandle, SystemTable)` writes the line `PXEKIT-NBP-UEFI-OK` followed by CR LF

1. to COM1 (port 0x3F8, polled, inline `in`/`out`; the line status register 0x3FD is polled for a bounded time per byte), and
2. through `SystemTable->ConOut->OutputString` as UTF-16,

then loops forever on `BootServices->Stall(1000000)`. It never returns, so firmware does not fall through to the next
boot option. In a console capture or a serial capture the marker is the line `PXEKIT-NBP-UEFI-OK`; the lab should grep
for it, and for the served file in the pxeserve log.

Layouts used (UEFI 2.11, checked against the specification text, with `_Static_assert` in `nbp.c` pinning them):
`EFI_TABLE_HEADER` is 24 bytes (4.2.1); in `EFI_SYSTEM_TABLE` `ConOut` is at offset 64 and `BootServices` at 96 (4.3);
`OutputString` is at offset 8 of `EFI_SIMPLE_TEXT_OUTPUT_PROTOCOL` (12.4); `Stall` is at offset 248 of
`EFI_BOOT_SERVICES` (24 byte header plus 28 pointers, 7.1 and the structure in 4.3). The calling convention is the
Microsoft x64 one (2.3.4.2): arguments in RCX and RDX, 16-byte aligned stack, 32 bytes of shadow space; the C source uses
`__attribute__((ms_abi))`.

## Build

    wsl -d archlinux -- bash -lc 'cd /mnt/d/.../nbp/uefi && ./build.sh'

`build.sh` runs `gcc` (freestanding, `-mno-red-zone`, `-fPIE`, no SSE) and `ld -T link.ld` to a flat image linked at
address 0, checks that the object has no absolute relocations, `objcopy -O binary`, then `build.py` wraps the flat
image in a PE32+ header the script writes itself (stdlib Python, no packages). Nothing is downloaded. The image is
position independent (RIP-relative only; no writable data, no `.data`/`.bss`), so no base relocation is needed. A
`.reloc` section holding one empty block is still emitted for loaders that insist on the directory.

PE fields: `MZ` header with `e_lfanew` 0x80, `PE\0\0`, Machine 0x8664, 2 sections, TimeDateStamp 0 (reproducible),
optional header magic 0x20B, SectionAlignment 0x1000, FileAlignment 0x200, ImageBase 0, entry RVA 0x1000, SizeOfImage
0x3000, Subsystem 10, CheckSum 0 (not required), `.text` (code and read-only data, read and execute) and `.reloc`.
Output: `out/pxekit-nbp-uefi.efi` (git-ignored; never commit it).

## Reproducibility

Built twice, identical:

    SHA-256  77a9f0061844dd5fcd7ab4387322870d3c3c0a95b8754a5213a8ad31d30426f5   (1536 bytes)

Toolchain on the author's machine (WSL Arch): gcc 16.2.1 (package 16.2.1+r23+gd564253eb6c8-1), GNU binutils 2.47 (`ld`,
`objcopy`, `nm`), Python 3.14.10. A different gcc may emit different code bytes, so the hash is tied to these versions.

## Test

    wsl -d archlinux -- bash -lc 'cd /mnt/d/.../nbp/uefi && ./test.sh [fat|pxe|all]'

QEMU 11.1.4 with the installed OVMF (`/usr/share/edk2/x64`, Arch edk2-ovmf 202611-1), `-machine q35`, serial to a file,
a scratch copy of the variable store, and the marker asserted twice in the serial log (COM1 write plus the console
mirrored to serial). QEMU is killed by pid.

* `fat` (default): the image as `/EFI/BOOT/BOOTX64.EFI` on a FAT directory drive. **Not a network test**: it proves only
  that the image loads, runs, prints on both channels and stalls. Passes (marker at about 2 s).
* `pxe`: UEFI PXE over TFTP with QEMU user networking (`tftp=`, `bootfile=`). This is the network test, and **it cannot
  pass with the OVMF installed here**: that build has `VirtioNetDxe` and no MNP, IP4, UDP4, DHCP4, PxeBc or HTTP Boot
  drivers (listed with the internal shell's `drivers`), and the boot manager shows no network entry with an e1000 or a
  virtio NIC. The script is kept for a firmware that has a network stack.
* UEFI HTTP Boot is not tested: QEMU user-mode DHCP cannot send option 60 (HTTPClient) or a boot URI, and this OVMF has
  no HTTP Boot stack anyway. Nothing here simulates it.

Neither network path has run on Hyper-V; that is the lab's job (`docs/hyperv-runbook.md`).
