#!/usr/bin/env bash
# Build out/pxekit-nbp-uefi.efi. Needs gcc, ld, nm and python3 (nothing is downloaded).
set -euo pipefail
cd "$(dirname "$0")"
mkdir -p out
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
gcc -std=gnu11 -O2 -Wall -Wextra -Werror -ffreestanding -fno-stack-protector -mno-red-zone \
    -mno-sse -mno-mmx -fPIE -fno-asynchronous-unwind-tables -fno-ident -fno-builtin \
    -fvisibility=hidden -c nbp.c -o "$tmp/nbp.o"
ld -nostdlib -T link.ld --build-id=none -o "$tmp/nbp.elf" "$tmp/nbp.o"
# Fail if anything needs a base relocation or a GOT/dynamic section.
if readelf -r "$tmp/nbp.o" | grep -Eq 'R_X86_64_(64|32|32S|GOT|PLT)'; then
    echo "non-PC-relative relocation in nbp.o" >&2; exit 1
fi
objcopy -O binary "$tmp/nbp.elf" "$tmp/nbp.bin"
entry="$(nm "$tmp/nbp.elf" | awk '$3=="efi_main"{print $1}')"
python3 build.py "$tmp/nbp.bin" "$entry" out/pxekit-nbp-uefi.efi
sha256sum out/pxekit-nbp-uefi.efi
