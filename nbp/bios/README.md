# nbp/bios: first-party BIOS test network boot program (`hv.nbp`)

A flat real-mode binary, written for this workspace (no third-party loader or code), for Hyper-V Generation 1
legacy-adapter PXE. The PXE ROM loads it at 0000:7C00 and far-calls it (Intel PXE 2.1, 2.4.9.1, as in
`docs/research/intel-pxe-spec-notes.md`). The specification states no register contents at entry, so the program
assumes none except CS=0 (it copies CS to DS, sets SS=0 and SP=7C00). It then:

1. prints `PXEKIT-NBP-BIOS-OK` + CRLF with INT 10h AH=0Eh teletype;
2. initialises COM1 (0x3F8, 115200 8N1, FIFO on) and writes the same line by polling the line status register (the wait
   is bounded, so a missing UART cannot hang it);
3. runs `cli`, then `hlt` in a loop.

It touches neither disk nor network. 121 bytes.

## Files

- `nbp.S`: the source (GNU as, AT&T syntax, `.code16`).
- `build.sh`: `as` + `ld -Ttext=0x7c00` + `objcopy -O binary`; writes `out/pxekit-nbp-bios.bin` (git-ignored, never
  committed) and prints the SHA-256. nasm is not needed.
- `test.sh`: boots it under QEMU's own NIC ROM and asserts the marker.

## Reproducibility

Two consecutive builds gave identical output. The hash is only for this toolchain (GNU as/ld/objcopy 2.47, from the
`archlinux` WSL distribution; gcc 16.2.1 is present but not used):

    305f21b5cb1f1676de488e5f647db2afb593a5be8024d9381ffbfe29ecee4227  pxekit-nbp-bios.bin   (121 bytes)

A different binutils may encode an instruction differently and give another hash; compare behaviour, not the hash.

## Test (no Hyper-V)

    wsl -d archlinux -- sh nbp/bios/test.sh

Needs `qemu-system-x86_64` (tested with 11.1.4) and `python3`. It serves the binary over QEMU's built-in TFTP
(`-netdev user,tftp=...,bootfile=...`, `-device e1000`, `-boot n`), so QEMU's own PXE option ROM downloads and runs it.
It passes only if the marker shows up both on the COM1 capture (`-serial file:`) and in text-mode video memory at
0xB8000, read through the QEMU monitor (`xp`). It was checked to fail when the marker in the source is changed. The
QEMU process is stopped by pid. This is QEMU's iPXE-based ROM, not the Hyper-V legacy-adapter ROM: whether the Hyper-V
Generation 1 ROM runs a flat binary like this is still to be measured in a lab run.
