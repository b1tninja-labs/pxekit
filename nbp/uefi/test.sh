#!/usr/bin/env bash
# Boot out/pxekit-nbp-uefi.efi under QEMU + OVMF and assert PXEKIT-NBP-UEFI-OK on COM1.
#   ./test.sh [pxe|fat|all]    (default fat; all = both)
# pxe : UEFI PXE over TFTP (QEMU user networking serves the file; OVMF's network
#       stack boots it). This is the network test.
# fat : the image as /EFI/BOOT/BOOTX64.EFI on a FAT directory drive. NOT a network
#       test; it only proves the image itself runs.
# UEFI HTTP Boot is not tested: QEMU's user-mode DHCP cannot supply option 60
# HTTPClient or a boot URI.
# The pxe test needs an OVMF built with the network stack. The Arch edk2-ovmf 202611
# installed here has VirtioNetDxe but no MNP/IP4/UDP4/PxeBc/HttpBoot drivers (checked
# with the internal shell: "drivers"), shows no PXE boot option, so pxe FAILS here.
# Needs qemu-system-x86_64 and OVMF (installed firmware, nothing is downloaded).
set -euo pipefail
cd "$(dirname "$0")"
efi="$PWD/out/pxekit-nbp-uefi.efi"
[ -f "$efi" ] || ./build.sh
code=/usr/share/edk2/x64/OVMF_CODE.4m.fd
vars=/usr/share/edk2/x64/OVMF_VARS.4m.fd
marker=PXEKIT-NBP-UEFI-OK
limit=${TEST_TIMEOUT:-120}
work="${TEST_WORK:-$(mktemp -d)}"
qpid=
cleanup() {
    [ -n "$qpid" ] && kill "$qpid" 2>/dev/null || true
    [ -n "${TEST_KEEP:-}" ] || rm -rf "$work"
}
trap cleanup EXIT

run() { # name, extra qemu args...
    local name=$1; shift
    local log="$work/$name.log"
    cp "$vars" "$work/$name.vars.fd"
    : >"$log"
    qemu-system-x86_64 -machine q35 -m 256 -display none -monitor none \
        -drive if=pflash,format=raw,readonly=on,file="$code" \
        -drive if=pflash,format=raw,file="$work/$name.vars.fd" \
        -serial "file:$log" "$@" >"$work/$name.qemu.out" 2>&1 &
    qpid=$!
    local i
    for ((i = 0; i < limit; i++)); do
        if [ "$(grep -ac "$marker" "$log")" -ge 2 ]; then # COM1 write + ConOut (mirrored to serial)
            echo "PASS $name: marker seen on COM1 after ~${i}s"
            kill "$qpid" 2>/dev/null || true; wait "$qpid" 2>/dev/null || true; qpid=
            return 0
        fi
        kill -0 "$qpid" 2>/dev/null || break
        sleep 1
    done
    echo "FAIL $name: marker not seen (qemu output follows)" >&2
    cat "$work/$name.qemu.out" >&2
    kill "$qpid" 2>/dev/null || true; wait "$qpid" 2>/dev/null || true; qpid=
    return 1
}

which=${1:-fat}
rc=0
if [ "$which" = pxe ] || [ "$which" = all ]; then
    mkdir "$work/tftp"; cp "$efi" "$work/tftp/pxekit-nbp-uefi.efi"
    run pxe -netdev "user,id=n0,tftp=$work/tftp,bootfile=pxekit-nbp-uefi.efi" \
        -device e1000,netdev=n0,bootindex=0 || rc=1
fi
if [ "$which" = fat ] || [ "$which" = all ]; then
    mkdir -p "$work/fat/EFI/BOOT"; cp "$efi" "$work/fat/EFI/BOOT/BOOTX64.EFI"
    run fat -drive "file=fat:rw:$work/fat,format=raw,if=none,id=d0" \
        -device ide-hd,drive=d0,bootindex=0 -nic none || rc=1
    echo "(fat is NOT a network test)"
fi
exit $rc
