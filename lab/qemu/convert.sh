#!/bin/bash
# Convert the pcaps made by capture.sh into fixtures/qemu/*.fixture with pcap2fixture, labelled `emulated`.
#
#   convert.sh RUNDIR            (RUNDIR holds <mode>.pcap and <mode>.meta from capture.sh)
#
# Run from the pxekit workspace root, in WSL (or anywhere with cargo and the sibling checkouts).
# Refuses to overwrite: fixtures are never edited, a wrong one is deleted and recaptured.
set -eu
RUN=${1:?run directory}
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
cd "$ROOT"
mkdir -p fixtures/qemu
export CARGO_TARGET_DIR=${CARGO_TARGET_DIR:-/tmp/pxekit-fixtures-target}
cargo build --offline -q -p pxekit-fixtures --bin pcap2fixture
BIN=$CARGO_TARGET_DIR/debug/pcap2fixture

meta() { grep "^$2:" "$RUN/$1.meta" | head -1 | sed "s/^$2: *//"; }

for mode in bios-user bios-pxeserve; do
  [ -f "$RUN/$mode.pcap" ] || continue
  case $mode in
  bios-user) name=qemu-seabios-user; net="QEMU user-mode networking (SLIRP DHCP and TFTP), filter-dump on the netdev" ;;
  bios-pxeserve) name=qemu-seabios-pxeserve; net="isolated tap and bridge, pxeserve full DHCP and TFTP, tcpdump on the tap" ;;
  esac
  date=$(meta "$mode" date-utc | cut -c1-10)
  qemu=$(meta "$mode" qemu)
  sha=$(sha256sum "$RUN/$mode.pcap" | cut -d' ' -f1)
  "$BIN" --in "$RUN/$mode.pcap" --out "fixtures/qemu/$name.fixture" \
    --client-mac 52:54:00:12:34:56 --name "$name" --provenance emulated \
    --capture-date "$date" \
    --host-os-build "WSL2 archlinux, kernel $(meta "$mode" kernel), $qemu" \
    --guest-firmware "qemu-seabios (SeaBIOS 1.17.0-2 with the iPXE option ROM of the virtio-net-pci device); NOT Hyper-V firmware" \
    --source "lab/qemu/capture.sh $mode: $net; pcap $(stat -c %s "$RUN/$mode.pcap") bytes, sha256 $sha" \
    --source "qemu-system-x86_64 -machine pc, NIC virtio-net-pci mac 52:54:00:12:34:56; locally generated dummy boot file, no third-party boot binary; see fixtures/qemu/README.md"
done
