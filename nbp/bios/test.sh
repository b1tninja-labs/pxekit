#!/bin/sh
# PXE-boot the NBP under QEMU's own NIC ROM and assert the marker on COM1 and on
# the text screen. Needs qemu-system-x86_64 and python3. Scratch goes to a mktemp
# directory outside the repository; only the qemu started here is killed, by pid.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
marker=PXEKIT-NBP-BIOS-OK
sh "$here/build.sh" >/dev/null
tmp=$(mktemp -d)
pid=
cleanup() { [ -n "$pid" ] && kill "$pid" 2>/dev/null || true; rm -rf "$tmp"; }
trap cleanup EXIT
cp "$here/out/pxekit-nbp-bios.bin" "$tmp/"
qemu-system-x86_64 -display none -m 64 -no-reboot -boot n \
  -serial "file:$tmp/serial.txt" -monitor "unix:$tmp/mon,server,nowait" \
  -netdev "user,id=n0,tftp=$tmp,bootfile=pxekit-nbp-bios.bin" \
  -device e1000,netdev=n0 &
pid=$!
i=0
while ! grep -q "$marker" "$tmp/serial.txt" 2>/dev/null; do
  i=$((i + 1))
  if [ "$i" -gt 60 ]; then echo "FAIL: no marker on serial within 30 s"; exit 1; fi
  sleep 0.5
done
echo "serial OK: $(tr -d '\r' < "$tmp/serial.txt" | grep "$marker")"
python3 - "$tmp/mon" "$marker" <<'PY'
import re, socket, sys, time
path, marker = sys.argv[1], sys.argv[2]
s = socket.socket(socket.AF_UNIX); s.connect(path); s.settimeout(2)
def rd():
    out = b""
    try:
        while True:
            c = s.recv(65536)
            if not c: break
            out += c
    except socket.timeout: pass
    return out
rd(); s.sendall(b"xp /4000xb 0xb8000\n"); time.sleep(0.5)
txt = rd().decode(errors="replace")
b = [int(x, 16) for l in txt.splitlines() if re.match(r"[0-9a-f]{8}:", l) for x in re.findall(r"0x([0-9a-f]{2})", l)]
chars = bytes(b[0::2]).decode("latin1")
rows = [chars[i:i+80].rstrip() for i in range(0, len(chars), 80)]
hit = [r for r in rows if marker in r]
if not hit: print("FAIL: marker not on text screen"); sys.exit(1)
print("screen OK: " + hit[0])
PY
echo PASS
