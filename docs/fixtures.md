# Packet-exchange fixtures

Status: format and tooling done 2026-12-05. **Update 2026-12-15: two real Hyper-V fixtures exist** (`fixtures/hyperv/gen1-legacy-pxe.fixture`, Generation 1 legacy adapter, BIOS PXE; `fixtures/hyperv/gen2-pxe.fixture`, Generation 2 UEFI PXE over IPv4, Secure Boot off). Both are the DHCP and TFTP datagrams from the `pxeserve --log-packets` log of a lab run, not a pcap, with the TFTP requests and the host build missing; Generation 2 HTTP Boot has no fixture. The sentence that follows describes the state before them: **no real Hyper-V capture existed** (owner decision D7, `ROADMAP.md` row `hv.fixtures`). The Hyper-V host account used for this work lacks the Hyper-V Administrators group, so nothing was captured. `fixtures/hyperv/` is empty on purpose. `fixtures/qemu/` holds captures of SeaBIOS with iPXE under QEMU (provenance `emulated`), which are not Hyper-V captures. The three files under `fixtures/synthetic/` are built from the specifications by the repository's own encoders and say nothing about what Hyper-V sends.

**Update 2026-12-16:** `--log-packets` now also logs the client's TFTP datagrams (RRQ, ACK, ERROR), so the RRQs in the two Hyper-V fixtures are still reconstructed but the next real Hyper-V run will record the true ones; replace them then (see "The log" in `docs/running.md`).

A fixture is one exchange: a few packets between a booting client and a server, kept as text so that a diff shows what changed and a person can read it. The parser and writer are the `pxekit-fixtures` crate (std only).

## Directories and the rules that go with them

| Directory | Holds | Provenance line | Who may change a file |
|---|---|---|---|
| `fixtures/hyperv/` | Captures from a real Hyper-V guest | `real` | Nobody, ever. Add a new file for a new capture. |
| `fixtures/synthetic/` | Packets built from a specification | `synthetic` | Regenerate with the test that owns them; never edit by hand. |
| `fixtures/qemu/` | Captures of real firmware (SeaBIOS/iPXE, EDK II) under QEMU, **not Hyper-V** | `emulated` | Nobody, ever. Requires capture-date, host-os-build and guest-firmware; refuses guest-generation and nic-type. See `fixtures/qemu/README.md`. |

1. **Never edit a real fixture by hand.** Not to fix a typo in a label, not to trim a packet. A wrong real fixture is deleted and recaptured, with the reason in the commit message. The format cannot detect a hand edit that keeps the lengths right, so the rule is the protection.
2. **A real fixture is fully labelled** or it does not parse: capture date, host OS build, guest generation, guest firmware, NIC type, and at least one `source:` line naming the tool and command. The parser and the writer both refuse a `real` file with any of these `none`.
3. **A synthetic fixture claims nothing.** Capture date, host build, generation, firmware and NIC type must all be `none`, and the writer and parser refuse otherwise. Its first `source:` line says in capitals that it is synthetic and that no value was observed. A test fails if a file under `fixtures/hyperv/` is not `real`, or a file under `fixtures/synthetic/` is not `synthetic`.
4. **Synthetic payloads come from the encoders** (`pxekit-dhcp`, the sibling crate `tftpkit`), as dev-dependencies of `pxekit-fixtures`, and a test compares each committed file with the encoder output byte for byte. They are never typed from memory. To regenerate after an encoder change: `PXEKIT_REGEN_FIXTURES=1 cargo test -p pxekit-fixtures --test synthetic`, then read the diff.
5. **Synthetic values are placeholders.** Addresses come from 192.0.2.0/24 (documentation range), the MAC is locally administered (02:...), the UUID is a counting pattern. Do not reuse a synthetic fixture to claim what a Hyper-V firmware sends in option 60, 93, 94 or 97 (`hv.arch-observed`).
6. **Do not commit pcap, pcapng or etl files.** Keep them with the run notes outside the repository and commit only the fixture and the capture hashes in its `source:` lines.
7. Files are UTF-8 with LF line ends (`.gitattributes` pins `*.fixture` to LF); the parser also reads CRLF.
8. Names: `gen1-legacy-pxe.fixture`, `gen2-pxe.fixture`, `gen2-http.fixture` for the three `hv.fixtures` scenarios; add `-2`, `-3` for repeat captures rather than replacing.

## The format

Line oriented, `key: value`. Blank lines and lines starting with `#` are ignored anywhere (a comment is the one place a person may write in a real file's neighbourhood, but see rule 1: do not).

```text
pxekit-fixture v1
name: toy-example
provenance: synthetic
capture-date: none
host-os-build: none
guest-generation: none
guest-firmware: none
nic-type: none
source: hand-made toy bytes, not a protocol message

packet
proto: tftp
dir: c2s
time: 0.000000
src: 192.0.2.10:49152
dst: 192.0.2.1:69
len: 5
0000  00 01 61 00 6f
```

**Header** (before the first `packet` line). Every key below except `source` appears exactly once; `source` appears one to 32 times.

| Key | Value |
|---|---|
| `name` | 1 to 64 characters of `a-z 0-9 . - _` |
| `provenance` | `real`, `synthetic` or `emulated` |
| `capture-date` | `YYYY-MM-DD`, or `none` |
| `host-os-build` | free text as the host prints it (for example from `[Environment]::OSVersion` and the Windows build number), or `none` |
| `guest-generation` | `1`, `2` or `none` |
| `guest-firmware` | free text, what is known about the guest firmware (VM firmware setting, UEFI or BIOS, any version the console shows), or `none` |
| `nic-type` | `legacy` (Generation 1 emulated adapter), `synthetic`, or `none` |
| `source` | how the bytes were obtained: for real, tool and command and the SHA-256 of the capture file; for synthetic, the encoder and the specification sections |

Free-text values are one line, 1 to 256 characters, no control characters, no leading or trailing space, and not the word `none`.

The metadata is per exchange, not per packet: one file is one capture of one guest in one configuration, so repeating it on every packet would only invite the copies to disagree.

**Packet** (a `packet` line, then these keys in any order, each once, then the hex lines):

| Key | Value |
|---|---|
| `proto` | `dhcp4`, `dhcp6`, `tftp` or `http`: what the payload is |
| `dir` | `c2s` (client to server) or `s2c` |
| `time` | seconds since the first packet of the capture, exactly six decimals (`1.500250`); packet times never decrease |
| `src`, `dst` | `address:port` (IPv6 as `[addr]:port`, without scope or flow label) |
| `len` | payload length in bytes, 1 to 65535; must equal the bytes that follow |

The payload is what sits above UDP (DHCP, TFTP) or above TCP (an HTTP segment); Ethernet, IP and UDP/TCP headers are not kept, only the addresses and ports. The client's MAC is inside the DHCP payload (`chaddr`), and the converter uses the frame MAC only to decide `dir`.

**Hex lines**: a four-digit lowercase hex offset, two spaces, then 1 to 16 bytes as two-digit hex separated by single spaces, 16 per line when written. The offset must equal the bytes already seen, so a deleted or pasted line is an error, not a shifted packet. A blank line, the next `packet`, or end of file ends the packet.

**Limits** (all in `pxekit_fixtures::limits`): input 4 MiB, line 512 bytes, 1024 packets, 65535 bytes per packet. Over any limit the parser returns an error before sizing an allocation by it. The parser takes bytes, opens no files and never panics; tests truncate a valid file at every length and flip every byte.

## Using a fixture in a test

```rust
let fx = pxekit_fixtures::parse(&std::fs::read(path)?)?;
for p in &fx.packets {
    // p.proto, p.direction, p.time_us, p.src, p.dst, p.data
}
```

Tests that assert what Hyper-V sends must load from `fixtures/hyperv/` and fail, not skip, when the file is missing. `hyperv_gen1.rs` and `hyperv_gen2.rs` do so for the two PXE captures; there are none for HTTP Boot, and `hv.arch-observed` stays open for it.

## From a capture to a fixture

`pcap2fixture` (a binary of `pxekit-fixtures`) reads a classic pcap or pcapng file of Ethernet frames and writes a fixture. It never guesses metadata: every label is a command-line argument.

```text
cargo run -p pxekit-fixtures --bin pcap2fixture -- --in cap.pcapng --out gen2-pxe.fixture \
  --client-mac 00-15-5D-AA-00-02 --name hyperv-gen2-pxe --provenance real \
  --capture-date 2026-12-05 --host-os-build "<as printed by the host>" \
  --guest-generation 2 --guest-firmware "<what is known>" --nic-type synthetic \
  --source "pktmon 2026-12-05, sha256 <capture file hash>"
```

Behaviour worth knowing:

- Only IPv4 over Ethernet (one 802.1Q tag tolerated), UDP and TCP. Everything else, IP fragments, TCP segments without payload and frames between other stations are skipped and counted on stderr.
- UDP 67, 68 and 4011 become `dhcp4`. A UDP packet from the client to port 69 starts a TFTP flow; every later UDP packet to or from that client address and port is `tftp` (the data comes from a port the server chose). TCP segments with payload become `http`. DHCPv6 is not converted yet.
- A capture whose frames were cut short (captured length below original length) is **refused**. pktmon logs only 128 bytes of each packet unless `--pkt-size 0` is given (Microsoft Learn, `pktmon start`), and a fixture with truncated payloads would be worse than none.
- It refuses to overwrite an existing output file.
- pktmon records a packet at several points of the network stack, so a conversion can contain each packet more than once. If it does, pick the component of the host `vEthernet` adapter (`pktmon list`) and convert again with `pktmon etl2pcap <etl> --component-id <id>`. This is a manual step: which component is the right one was not found in the documentation read (**unverified**).

The checklist and script that produce the capture are `scripts/capture-hyperv.md` and `scripts/capture-hyperv.ps1`.

## Blocked on real captures

- `hv.fixtures` itself: the Generation 2 HTTP Boot fixture (owner decision D7). Generation 1 and Generation 2 PXE exist.
- What rests on it or on better captures: `hv.arch-observed` (what Generation 2 sends for HTTP Boot), `tftp.firmware-quirks` (true TFTP requests, retransmit timing), the byte order of option 97, the HTTP Boot client of `srv.simclient`, and `hv.gen2.http`.
- Whether Generation 2 sends `HTTPClient` at all is an open question (`docs/research/hyperv-network-boot.md` section 1.2); a capture with no such class is a valid result and becomes a recorded negative. Run 8 (2026-12-15) saw none (`ROADMAP.md` `hv.gen2.http`); it left no fixture.
