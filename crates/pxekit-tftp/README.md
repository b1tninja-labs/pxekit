# pxekit-tftp

Sans-I/O TFTP for network booting. No sockets, no clocks, no files, no dependencies, no `unsafe`.
Server and client are state machines: feed them events, carry out the actions they return.

```text
ServerSession::start(cfg, peer, first_packet) -> (session, actions)
session.handle(ServerEvent) -> Vec<ServerAction>
    ServerEvent:  Packet{from,packet} | Malformed | FileOpened{size} | ReadDone(bytes)
                  | FileFailed(err) | Timeout | Cancel
    ServerAction: Send{to,packet} | SetTimer(d) | Open{name} | Read{offset,len} | Finish(outcome)
ClientSession::start(cfg, server_addr) -> (session, actions)   // same shape; Deliver{offset,data}
```

The caller owns the UDP sockets: it listens on 69, allocates a fresh port per request (the
server's TID, RFC 1350 section 4), routes datagrams from a client's address and port to its session,
and drops a retransmitted RRQ from a client that already has a session. `FileProvider`/`FileReader`
(`provider.rs`) are the file-system boundary; `MemoryFiles` implements them here. The directory-backed `DirFiles` is not
part of this crate: it touches the disk, so it lives in `pxeserve::files`.

## Behaviours

- Codec for RRQ, WRQ, DATA, ACK, ERROR, OACK; options appended to requests; option names
  lower-cased on decode; duplicate options rejected; requests over 512 octets rejected.
- Option negotiation (server, read requests): `blksize` (8..=65464), `tsize`, `timeout` (1..=255),
  `windowsize` (1..=65535). Invalid values are omitted, never errors. blksize/windowsize larger than
  the server limit are answered with the limit; `timeout` is echoed unchanged or omitted. With no
  option accepted there is no OACK and the transfer starts with DATA 1.
- Octet only. netascii and mail are refused with ERROR 4; WRQ is refused with ERROR 2.
- Windowed sender: a window of consecutive blocks, ACK inside the window moves the window start to
  the block after it; duplicate and unsent-block ACKs are ignored without any output (this is what
  prevents Sorcerer's Apprentice); a timeout resends the window from the last ACK; retries are
  capped and reset on progress. Final block is always short, possibly empty.
- Receiver (client): in-order delivery exactly once, ACK per window or on the short final block,
  one ACK for the last in-order block per gap, dallying after the final block, OACK validated
  (unrequested option, blksize/windowsize above the request, timeout mismatch -> ERROR 8).
- TID model: sessions are bound to the peer address and port; any other source gets ERROR 5 and
  does not disturb the transfer. The client locks to the first reply's source (same IP as the server).
- Limits: `max_blksize`, `max_windowsize`, `max_window_bytes` (bounds memory per read),
  `max_retries`, timeouts, `max_file_size` (ERROR 3), `max_name_len`.
- Block-number rollover: sessions count 64-bit logical blocks; the wire value is `n mod 65536`, so
  block 65536 is DATA 0 and ACKs are mapped back relative to the last acknowledged block.
  `Rollover::Refuse` instead refuses (ERROR 3) a transfer that needs more than 65535 blocks.
- Sandbox (`sandbox.rs`, a pure lexical policy used by the session before any file is touched, then again by
  `pxeserve`'s `DirFiles`):
  rejects empty, over-long, absolute, `..`, `.`, empty components, backslash, `:`, NUL, control
  characters, `<>"|?*`, non-ASCII, trailing dot/space, Windows device names (CON, PRN, AUX, NUL,
  COM1-9, LPT1-9, CONIN$, CONOUT$, CLOCK$, with or without an extension). The file-system half lives
  in `pxeserve::files`, not here: `DirFiles` and `resolve_under` refuse symlinks and Windows reparse
  points (junctions) component by component and check the canonical result is under the canonical
  root (`LinkPolicy::WithinRoot` allows in-root links). `SandboxError` is shared by both halves.

## RFC references (checked with the primarysource `rfc_*` tools, 2026-12-05)

| RFC | Status | Used for |
| --- | --- | --- |
| RFC 1350 (STD 33) | Internet Standard, current | packet formats (section 5, Appendix I), TIDs (section 4), termination (section 6), error codes 0-7 |
| RFC 2347 | Draft Standard, current, updates 1350 | option extension, OACK (opcode 6), error 8, request <= 512 octets, options once only |
| RFC 2348 | Draft Standard, current | blksize 8..=65464, extra empty block for exact multiples |
| RFC 2349 | Draft Standard, current | timeout 1..=255 must match, tsize (0 in RRQ, echoed in WRQ), error 3 |
| RFC 7440 | Proposed Standard, current | windowsize 1..=65535, traffic flow (section 4), retry limits and Ethernet example (section 6) |

Errata read: RFC 1350 eid 4971 and 7167 (section 6 "Datagram length" arithmetic; this crate
ends a transfer by data length < blksize, which is what the text says) and RFC 2347 eid 1258
(the write example is labelled RRQ, should be WRQ; the test uses opcode 2).

## Unverified or chosen without an RFC

- **Rollover past block 65535**: none of RFC 1350, 2347, 2348, 2349 or 7440 says what comes next
  (searched RFC 7440; read the relevant text of the others). Wrap-to-0 is a choice, not checked
  against other implementations; `Rollover::Refuse` is the strict alternative. A peer that treats
  65535 as the last block will not interoperate on files needing more than 65535 blocks.
- RFC 2347, 2348 and 2349 section numbers: the corpus presents these documents with unnumbered
  headings (everything under "Abstract"), so comments cite them by heading name, not number.
- RFC 7440 section 6 cites RFC 5405, which is obsolete (replaced by RFC 8085); RFC 8085 was not read.
- Policy where the RFCs leave a choice (clamping blksize to the server limit, omitting invalid
  option values, ERROR 4 for netascii/mail, ERROR 2 for WRQ, ERROR 3 for the size cap, ignoring an
  ACK beyond the window, one dup-ACK per gap) is mine and unverified against real boot ROMs.
- netascii translation is not implemented. Real PXE/UEFI client behaviour (Hyper-V included) was
  not tested; only the in-memory simulations here.
- TID randomness (RFC 1350 section 4: "randomly chosen") and the minimum inter-packet delay of
  RFC 7440 section 6 are the caller's job.
- Sandbox residual risk: time-of-check/time-of-use between `pxeserve::files::resolve_under` and `open`; the
  served root must not be writable by untrusted users. Symlink creation needs privilege on Windows, so
  the symlink test (now in `pxeserve/tests/sandbox_fs.rs`) skips itself there (the junction test runs).

## Tests

`cargo test -p pxekit-tftp`. `PXEKIT_FUZZ_ITERATIONS` scales the seeded (splitmix64) fuzz and
sandbox sweeps. `tests/common/mod.rs` is the lossy, duplicating, reordering in-memory network that
drives a real server session and a real client session together.
