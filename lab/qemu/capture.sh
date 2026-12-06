#!/bin/bash
# Capture a firmware PXE exchange with QEMU, headless, inside WSL2 as root. (HTTP Boot: blocked, see
# docs/research/qemu-capture-notes.md.)
#
#   capture.sh MODE OUTDIR
#
# MODE (the uefi-* modes need a firmware with the EDK II network stack: set OVMF_CODE; the Arch edk2-ovmf lacks it)
#   uefi-user    OVMF (EDK II) + QEMU user-mode networking (SLIRP DHCP + TFTP). No pxeserve.
#   bios-user    SeaBIOS + the iPXE option ROM + SLIRP DHCP + TFTP. No pxeserve.
#   uefi-pxeserve   OVMF on a tap in an isolated bridge; the real pxeserve (full DHCP mode) answers.
#   bios-pxeserve   SeaBIOS + iPXE ROM on the same isolated bridge.
#
# Output in OUTDIR: <mode>.pcap (the capture), <mode>.serial.log (guest console), <mode>.qemu.log, <mode>.meta
# (versions, command line, hashes) and, for the pxeserve modes, <mode>.pxeserve.log.
#
# Nothing is downloaded and no third-party boot binary is used. The network boot program served is a small
# locally generated dummy file that the firmware cannot execute; the capture is the exchange before that.
# Everything started here is started by this script and killed by it (timeouts plus a trap); the tap and the
# bridge are named pxeqemu-* and removed on exit. The bridge has no uplink: nothing leaves WSL.
set -u

MODE=${1:?mode}
OUT=${2:?outdir}
RUN_SECS=${PXE_QEMU_SECS:-60}
NIC=${PXE_QEMU_NIC:-virtio-net-pci}
WORK=${PXE_QEMU_WORK:-/root/pxe-qemu-lab}
OVMF_CODE=${OVMF_CODE:-/usr/share/edk2/x64/OVMF_CODE.4m.fd}
OVMF_VARS=${OVMF_VARS:-/usr/share/edk2/x64/OVMF_VARS.4m.fd}
PXESERVE=${PXESERVE:-/root/pxetarget/release/pxeserve}
MAC=52:54:00:12:34:56
BR=pxeqemu-br0
TAP=pxeqemu-tap0
BRIP=192.168.77.1

mkdir -p "$OUT" "$WORK/tftp" "$WORK/root"
OUT=$(cd "$OUT" && pwd)
PCAP=$OUT/$MODE.pcap
SERIAL=$OUT/$MODE.serial.log
QLOG=$OUT/$MODE.qemu.log
META=$OUT/$MODE.meta
rm -f "$PCAP" "$SERIAL" "$QLOG" "$META" "$OUT/$MODE.pxeserve.log"

# The dummy network boot programs: not executables of any kind, just a recognisable pattern, big enough
# to need several blocks at any block size the firmware negotiates.
make_nbp() {
  local f=$1 n=$2
  : >"$f"
  local i=0
  while [ $i -lt "$n" ]; do
    printf 'PXEKIT-DUMMY-NBP-NOT-AN-EXECUTABLE-%06d\n' "$i" >>"$f"
    i=$((i + 1))
  done
}
[ -f "$WORK/tftp/nbp.efi" ] || make_nbp "$WORK/tftp/nbp.efi" 150   # about 5.7 KB: four blocks at blksize 1432
[ -f "$WORK/tftp/nbp.kpxe" ] || make_nbp "$WORK/tftp/nbp.kpxe" 150
cp -f "$WORK/tftp/nbp.efi" "$WORK/root/nbp.efi"
cp -f "$WORK/tftp/nbp.kpxe" "$WORK/root/nbp.kpxe"

QPID=
PSPID=
TCPID=
cleanup() {
  for p in $TCPID $PSPID $QPID; do
    [ -n "$p" ] && kill "$p" 2>/dev/null
  done
  sleep 0.5
  for p in $TCPID $PSPID $QPID; do
    [ -n "$p" ] && kill -9 "$p" 2>/dev/null
  done
  ip link del "$TAP" 2>/dev/null
  ip link del "$BR" 2>/dev/null
  nft delete table ip pxeqemu 2>/dev/null
  rm -f "$WORK/stop.$MODE"
}
trap cleanup EXIT INT TERM

uefi_args() {
  cp -f "$OVMF_VARS" "$WORK/vars.$MODE.fd"
  UEFI=(-machine q35,accel=kvm:tcg -drive "if=pflash,format=raw,unit=0,readonly=on,file=$OVMF_CODE"
        -drive "if=pflash,format=raw,unit=1,file=$WORK/vars.$MODE.fd")
  # romfile= : no iPXE EFI option ROM, so the firmware's own EDK II network stack is what talks.
  NICDEV="$NIC,netdev=n0,mac=$MAC,romfile="
}
bios_args() {
  UEFI=(-machine pc,accel=kvm:tcg)
  # The default option ROM for the NIC model (iPXE) is what does the PXE boot under SeaBIOS.
  NICDEV="$NIC,netdev=n0,mac=$MAC"
}

COMMON=(-m 512 -display none -monitor none -serial "file:$SERIAL" -no-reboot
        -nodefaults -vga none)

case $MODE in
uefi-*) uefi_args ;;
bios-*) bios_args ;;
*) echo "unknown mode $MODE" >&2; exit 2 ;;
esac

case $MODE in
uefi-user | bios-user)
  BOOTFILE=nbp.efi
  [ "$MODE" = bios-user ] && BOOTFILE=nbp.kpxe
  NETDEV=(-netdev "user,id=n0,tftp=$WORK/tftp,bootfile=$BOOTFILE"
          -object "filter-dump,id=f0,netdev=n0,file=$PCAP")
  ;;
*-pxeserve)
  # Isolated bridge, no uplink, no other DHCP server: the only one is pxeserve's full DHCP mode.
  ip link del "$TAP" 2>/dev/null
  ip link del "$BR" 2>/dev/null
  ip link add "$BR" type bridge || exit 3
  ip tuntap add dev "$TAP" mode tap || exit 3
  ip link set "$TAP" master "$BR"
  ip addr add "$BRIP/24" dev "$BR"
  ip link set "$BR" up
  ip link set "$TAP" up
  # LINUX ONLY WORKAROUND. A Linux UDP socket bound to a unicast address never hears a datagram sent to the
  # limited broadcast 255.255.255.255, which is where every DHCPDISCOVER goes (Windows delivers it). pxeserve
  # binds only the address it is told to, so rewrite broadcast DHCP arriving on the lab bridge to its address
  # (and the source from 0.0.0.0, which the kernel refuses for a unicast destination), and route the limited
  # broadcast out of the bridge so a reply cannot leave by the default route. The capture is taken on the tap,
  # before this rewrite, so the recorded frames are the client's own.
  nft add table ip pxeqemu
  nft add chain ip pxeqemu pre "{ type filter hook prerouting priority -300 ; }"
  nft add rule ip pxeqemu pre iifname "$BR" udp dport 67 ip daddr 255.255.255.255 counter ip daddr set "$BRIP" ip saddr set 192.168.77.254
  ip route add 255.255.255.255/32 dev "$BR" src "$BRIP" 2>/dev/null
  # tcpdump on the TAP, not the bridge: it sees exactly the frames the guest sends and receives, before any
  # bridge or netfilter processing (a capture on the bridge device lists only what is passed up to the host,
  # and after the DNAT below would show rewritten headers). Whole frames, no name resolution.
  tcpdump -i "$TAP" -n -s 0 -U -w "$PCAP" >"$OUT/$MODE.tcpdump.log" 2>&1 &
  TCPID=$!
  sleep 1
  PSARGS=(--bind "$BRIP" --root "$WORK/root" --mode dhcp --switch "$BR"
          --i-am-the-only-dhcp-server no-other-dhcp-server-on-this-switch
          --arch 0=nbp.kpxe --arch 7=nbp.efi --arch 9=nbp.efi
          --log-file "$OUT/$MODE.pxeserve.log")
  case $MODE in
  esac
  PXESERVE_STOP_FILE="$WORK/stop.$MODE" "$PXESERVE" "${PSARGS[@]}" >"$OUT/$MODE.pxeserve.stdout" 2>"$OUT/$MODE.pxeserve.stderr" &
  PSPID=$!
  sleep 1
  kill -0 "$PSPID" 2>/dev/null || { echo "pxeserve did not start" >&2; cat "$OUT/$MODE.pxeserve.stderr" >&2; exit 4; }
  NETDEV=(-netdev "tap,id=n0,ifname=$TAP,script=no,downscript=no")
  ;;
esac

{
  echo "mode: $MODE"
  echo "date-utc: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
  echo "kernel: $(uname -r)"
  echo "qemu: $(qemu-system-x86_64 --version | head -1)"
  echo "ovmf-code: $OVMF_CODE sha256 $(sha256sum "$OVMF_CODE" | cut -d' ' -f1)"
  echo "ovmf-vars: $OVMF_VARS sha256 $(sha256sum "$OVMF_VARS" | cut -d' ' -f1)"
  echo "ovmf-package: $(pacman -Q edk2-ovmf 2>/dev/null)"
  echo "nic: $NICDEV"
  echo "run-secs: $RUN_SECS"
} >"$META"

CMD=(qemu-system-x86_64 "${UEFI[@]}" "${COMMON[@]}" "${NETDEV[@]}" -device "$NICDEV")
echo "cmdline: ${CMD[*]}" >>"$META"
timeout -k 5 "$RUN_SECS" "${CMD[@]}" >"$QLOG" 2>&1 &
QPID=$!
wait "$QPID"
echo "qemu-exit: $?" >>"$META"
nft list table ip pxeqemu >>"$META" 2>/dev/null
if [ -d "/sys/class/net/$TAP" ]; then echo "tap-rx-packets: $(cat /sys/class/net/$TAP/statistics/rx_packets) tx-packets: $(cat /sys/class/net/$TAP/statistics/tx_packets) carrier: $(cat /sys/class/net/$TAP/carrier 2>/dev/null)" >>"$META"; fi
QPID=
sleep 1
# Stop pxeserve politely so its log is flushed, then tcpdump flushes on SIGTERM.
if [ -n "$PSPID" ]; then
  : >"$WORK/stop.$MODE"
  sleep 1.5
fi
cleanup
TCPID=
PSPID=
trap - EXIT
echo "pcap-bytes: $(stat -c %s "$PCAP" 2>/dev/null)" >>"$META"
echo "pcap-sha256: $(sha256sum "$PCAP" 2>/dev/null | cut -d' ' -f1)" >>"$META"
cat "$META"
