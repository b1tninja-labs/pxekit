#!/bin/sh
# Build nbp/bios/out/pxekit-nbp-bios.bin from nbp.S with GNU as, ld and objcopy.
# No nasm, no downloads. Prints the SHA-256. Reproducible: no timestamps in a
# flat binary, and the object is not kept.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
out="$here/out"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
mkdir -p "$out"
as --32 -o "$tmp/nbp.o" "$here/nbp.S"
ld -m elf_i386 -static -nostdlib -Ttext=0x7c00 --build-id=none -o "$tmp/nbp.elf" "$tmp/nbp.o"
objcopy -O binary -j .text "$tmp/nbp.elf" "$out/pxekit-nbp-bios.bin"
size=$(wc -c < "$out/pxekit-nbp-bios.bin")
echo "size: $size bytes"
sha256sum "$out/pxekit-nbp-bios.bin"
