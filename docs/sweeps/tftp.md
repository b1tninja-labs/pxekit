# pxekit-tftp: hostile-input and mutation sweep

**Local paths.** Paths that begin `D:\` in this file are on the author's machine and are not part of this repository. They are kept as a record of what was read.

Moved: `pxekit-tftp` is now the sibling crate `tftpkit`; the tests this sweep names live in `../tftpkit/crates/tftpkit/tests/` and the sweep record continues in `../tftpkit/docs/sweeps/pxekit-tftp-sweep.md`. The text below is the record as written and says `pxekit-tftp` throughout.

Status: done 2026-12-05 on branch `sweep-tftp`. It adds tests, three fixes and this document. Style follows the
hyperward mutation sweep: one source change at a time, the whole `pxekit-tftp` suite run, the source restored.

## What was found

Three real defects, each with a regression test, none a panic. No input made any entry point panic, allocate
unboundedly or loop.

| id | defect | fix | regression test |
|---|---|---|---|
| H1 | A session answered an ERROR from a stranger with ERROR 5. Two sessions fed one spoofed ERROR (source address set to the other session) bounced ERRORs at each other without end. RFC 1350 section 7: ERROR packets are not acknowledged or retransmitted. Server and client had the same code. | `server.rs` (`handle`) and `client.rs` (`on_packet`) no longer reply to a stray `Packet::Error` | `hostile_server::spoofed_error_cannot_make_two_sessions_ping_pong`, `stray_error_packets_are_never_answered`, `hostile_client::stray_error_packets_are_never_answered` |
| H2 | A session replied to a broadcast, multicast or unspecified source address and to port 0. A spoofed RRQ from 255.255.255.255 got a DATA block sent to the whole segment (`boot.hostile.amplify`: "no reply goes to a broadcast source address"). | `server.rs::is_replyable`: `ServerSession::start` refuses such a peer without sending or opening the file; strangers and malformed datagrams from such a source get no reply; the client applies it to stray replies | `hostile_server::unusable_source_addresses_get_no_reply`, `hostile_client::unusable_stray_sources_get_no_reply` |
| H3 | `negotiate_read` on an `Options` list built by hand with a repeated name (the decoder rejects this, the public type does not) answered the option twice in the OACK, which RFC 2347 forbids. | `options.rs`: first usable value wins, each option answered once | `hostile_options::repeated_names_never_produce_a_repeated_answer`, `first_usable_value_of_a_repeated_option_wins` |

H2 is a policy choice with a one-line test per address class; a directed broadcast (x.y.z.255) cannot be told from a
host address without the netmask and is the caller's to refuse.

## Hostile-input tests added

All under `crates/pxekit-tftp/tests/`, deterministic (xorshift64*, fixed seeds), no new dependencies, scaled by
`PXEKIT_FUZZ_ITERATIONS` where they loop. The shared rig is `common/hostile_rig.rs`.

| file | covers |
|---|---|
| `hostile_codec.rs` | every prefix and every single-bit flip of nine seed packets; 50 000 random multi-edits; all 65 536 opcodes; the 512 octet request limit at 511/512/513 both ways; strings that lie about framing (no NUL, embedded NUL, empty mode, invalid UTF-8, option name without value, duplicate names in any case, trailing garbage); exact ACK, DATA and ERROR lengths; encoder NUL refusal in every string field |
| `hostile_options.rs` | `blksize`, `timeout`, `windowsize`, `tsize` at every boundary (7/8/65464/65465, 2^32, u64 overflow, signs, hex, spaces, non-ASCII digits, leading zeros, 20/21 character cap); duplicates and case; 20 000 random requests against random policies checking the answer never exceeds what was asked, never exceeds the byte budget, repeats nothing and echoes `timeout` unchanged |
| `hostile_server.rs` | stray ERROR and ping-pong (H1); unusable sources (H2); strangers answered one for one with at most 32 bytes and no effect on the transfer; first flight bounded for 5 000 random requests (OACK at most 2x the request, otherwise one block of at most 512 data bytes, any request at most 516 bytes); refusals are one short ERROR; all 65 536 ACK values outside the window silent at seven positions including across 65535 to 0; ACKs and DATA during the OACK wait; out-of-order events in every state; lying provider (size u64::MAX, short read, events nobody asked for); bounded retransmission; rollover on the wire and `Refuse`; memory per transfer (no flight or read above `max(max_window_bytes, blksize)`); a 1 500 round event soup |
| `hostile_client.rs` | 22 forged OACKs (each must end with ERROR 8 or 3); accepted boundary values; case; tsize and data caps to the byte; oversize blocks; a server that ignores the options; lock-on rules; malformed datagrams; retry bounds; cancel; 600 rounds of reordered, duplicated, future and stale DATA asserting the delivered bytes are always a gap-free prefix of the file; wrap at 65535 and `Refuse`; a stale-DATA flood answered once |
| `hostile_sandbox.rs` | all 25 reserved device names in three casings and eight forms each; drive, UNC, device-path and stream vectors; percent escapes stay literal; length boundaries up to 100 000 bytes and a 128 component path; 200 000 seeded corruptions of good names. The file-system half of the original file (percent and `$` names under a real root, 8.3 short names, the root and dot names, junctions or symlinks in the middle, at the end, to the root, to a sibling whose name starts with the root's, and in a cycle, under both policies, deep directory chains) moved to `crates/pxeserve/tests/hostile_sandbox.rs` with `DirFiles` (see "Moved to pxeserve") |

## Moved to pxeserve

`DirFiles` (was `fs.rs`) and `resolve_under` with `LinkPolicy` (was in `sandbox.rs`) touched `std::fs`, which
PLAN.md reserves for `pxeserve`; they now live in `crates/pxeserve/src/files.rs` and `pxekit-tftp` keeps only the
lexical `validate_name`, `SandboxError` and the `FileProvider` trait. The tests that need a disk moved with them:
`sandbox_sweep.rs::{dir_files_serves_inside_root_and_refuses_the_rest, symlink_escape_is_refused,
junction_escape_is_refused, in_root_junction_follows_link_policy}` are now `crates/pxeserve/tests/sandbox_fs.rs`, and
`hostile_sandbox.rs::{literal_percent_and_dollar_names_stay_inside_the_root, short_name_aliases_cannot_leave_the_root,
root_itself_and_dot_names_are_never_files, links_in_every_position_obey_the_policy, link_cycles_terminate,
a_prefix_sibling_is_not_inside_the_root}` plus the real-root half of `name_length_boundary_and_very_long_names` (now
`very_long_and_deep_names_against_a_real_root`) are `crates/pxeserve/tests/hostile_sandbox.rs`. In the mutation tables
below, rows `X08` to `X11`, `X18` and `F01` to `F03` name the old locations: the mutated code is now
`pxeserve/src/files.rs` and the killing tests are the moved ones. They were re-run after the move (see "Mutation
re-run after the move").

## Mutation sweep

91 mutations of `block.rs`, `client.rs`, `fs.rs`, `options.rs`, `packet.rs`, `sandbox.rs` and `server.rs`, each applied
to a copy of the workspace outside the repository (`D:\temp\claude\mut-tftp1` to `mut-tftp9`), `cargo test -p
pxekit-tftp --no-fail-fast`, copy restored. Each mutation was also run against a copy with the new `hostile_*` tests
removed, to show what the earlier suite already pinned. The mutated source includes the H1 to H3 fixes, so mutations of
the fix itself (S01 to S06, S22, C13, C14, O09) are counted as survivors of the earlier suite by construction.

| | count |
|---|---|
| mutations run | 91 |
| killed by the tests that existed | 55 |
| survived the earlier suite | 36 |
| of those, killed by the new hostile tests | 28 |
| of those, survived the new hostile tests and got a further test | 4 (O11, O12, C09, S21) |
| equivalent or not observable on this host | 4 (C06, F01, X10, X18) |
| does not compile | 0 |

Final state: 87 killed, 4 equivalent, 0 surviving. Every survivor of the hostile tests was a missing test, none a
defect. The four extra tests are `hostile_options::first_usable_value_of_a_repeated_option_wins`,
`hostile_client::block_just_past_the_window_is_not_acknowledged_mid_window` and
`hostile_server::oack_retries_do_not_count_against_the_data_phase`.

Columns: "killed (existing)" names a test that already existed; "killed (new tests only)" names the new tests that
killed what the earlier suite let through (up to two); "equivalent" gives the reason.

| id | file:line | mutation | outcome | test |
|---|---|---|---|---|
| P01 | `packet.rs:361` | `if buf.len() > MAX_REQUEST_LEN {` -> `if buf.len() >= MAX_REQUEST_LEN {` | killed (existing) | `request_size_limit` |
| P02 | `packet.rs:361` | `if buf.len() > MAX_REQUEST_LEN {` -> `if false {` | killed (existing) | `request_size_limit` |
| P03 | `packet.rs:319` | `if opts.get(&name).is_some() {` -> `if false {` | killed (existing) | `duplicate_option_rejected_case_insensitively` |
| P04 | `packet.rs:315` | `if name.is_empty() { return Err(DecodeError::EmptyOptionName` -> `if false { return Err(DecodeError::EmptyOptionName);` | killed (existing) | `malformed_inputs` |
| P05 | `packet.rs:393` | `_ => Err(DecodeError::BadAckLength),` -> `_ => Ok(Self::Ack { block: u16::from_be_bytes([rest[0], rest` | killed (existing) | `malformed_inputs` |
| P06 | `packet.rs:49` | `bytes.eq_ignore_ascii_case(b"octet")` -> `bytes == b"octet"` | killed (existing) | `mode_is_case_insensitive` |
| P07 | `packet.rs:328` | `if s.as_bytes().contains(&0) {` -> `if s.as_bytes().contains(&1) {` | killed (existing) | `encode_rejects_embedded_nul` |
| P08 | `packet.rs:433` | `if out.len() > MAX_REQUEST_LEN {` -> `if out.len() >= MAX_REQUEST_LEN {` | killed (new tests only) | `encoder_enforces_the_same_limit_and_refuses_embedded_nul` |
| P09 | `packet.rs:399` | `.unwrap_or(msg.len());` -> `.unwrap_or(0);` | killed (existing) | `error_packet_leniency` |
| P10 | `packet.rs:154` | `.find(\|(n, _)\| n.eq_ignore_ascii_case(name))` -> `.find(\|(n, _)\| n == name)` | killed (existing) | `duplicate_option_rejected_case_insensitively` |
| P11 | `packet.rs:146` | `self.0.push((name.to_ascii_lowercase(), value.into()));` -> `self.0.push((name.to_owned(), value.into()));` | killed (existing) | `option_names_case_insensitive_any_order` |
| P12 | `packet.rs:437` | `Self::Data { block, data } => { out.extend_from_slice(&OP_DA` -> `Self::Data { block, data } => { out.extend_from_slice(&OP_AC` | killed (existing) | `block_numbers_wrap_after_65535` |
| P13 | `packet.rs:392` | `[_] \| [] => Err(DecodeError::Truncated),` -> `[_] \| [] => Ok(Self::Ack { block: 0 }),` | killed (existing) | `malformed_inputs` |
| O01 | `options.rs:24` | `s.len() > 20` -> `s.len() > 21` | killed (new tests only) | `blksize_edges` |
| O02 | `options.rs:54` | `v >= u64::from(MIN_BLKSIZE)` -> `v > u64::from(MIN_BLKSIZE)` | killed (existing) | `ack_arithmetic_across_wrap` |
| O03 | `options.rs:56` | `v.min(u64::from(cap))).unwrap_or(cap)` -> `v.max(u64::from(cap))).unwrap_or(cap)` | killed (existing) | `ack_arithmetic_across_wrap` |
| O04 | `options.rs:58` | `win.is_none() && v >= 1` -> `win.is_none() && v >= 0` | killed (existing) | `negotiation_policy` |
| O05 | `options.rs:62` | `(1..=u64::from(MAX_TIMEOUT_SECS)).contains(&v)` -> `(0..=u64::from(MAX_TIMEOUT_SECS)).contains(&v)` | killed (new tests only) | `random_requests_keep_the_invariants` |
| O06 | `options.rs:64` | `(cfg.min_timeout_secs..=cfg.max_timeout_secs).contains(&t)` -> `(cfg.min_timeout_secs..cfg.max_timeout_secs).contains(&t)` | killed (new tests only) | `timeout_edges` |
| O07 | `options.rs:73` | `.clamp(1, usize::from(u16::MAX))` -> `.clamp(0, usize::from(u16::MAX))` | killed (existing) | `window_is_limited_by_max_window_bytes` |
| O08 | `options.rs:74` | `win.map(\|w\| w.min(u16::try_from(fit).unwrap_or(u16::MAX)))` -> `win` | killed (existing) | `window_is_limited_by_max_window_bytes` |
| O09 | `options.rs:80` | delete `\|\| oack.get(name).is_some()` | killed (new tests only) | `random_requests_keep_the_invariants`, `repeated_names_never_produce_a_repeated_answer` |
| O10 | `options.rs:99` | `oack.push("tsize", file_size.to_string())` -> `oack.push("tsize", "0".to_string())` | killed (existing) | `negotiation_policy` |
| O11 | `options.rs:54` | `blk.is_none() && v` -> `v` | survived, now killed | `first_usable_value_of_a_repeated_option_wins` (new) |
| O12 | `options.rs:62` | `tmo.is_none() && (1` -> `(1` | survived, now killed | `first_usable_value_of_a_repeated_option_wins` (new) |
| S01 | `server.rs:34` | delete `a.port() != 0 &&` | killed (new tests only) | `unusable_source_addresses_get_no_reply`, `unusable_stray_sources_get_no_reply` |
| S02 | `server.rs:35` | delete `&& !ip.is_unspecified()` | killed (new tests only) | `unusable_source_addresses_get_no_reply`, `unusable_stray_sources_get_no_reply` |
| S03 | `server.rs:36` | delete `&& !ip.is_multicast()` | killed (new tests only) | `unusable_source_addresses_get_no_reply`, `unusable_stray_sources_get_no_reply` |
| S04 | `server.rs:37` | delete `&& ip != std::net::Ipv4Addr::BROADCAST` | killed (new tests only) | `unusable_source_addresses_get_no_reply`, `unusable_stray_sources_get_no_reply` |
| S05 | `server.rs:268` | `is_replyable(&from) && !matches!(packet, Packet::Error { .. ` -> `is_replyable(&from)` | killed (new tests only) | `spoofed_error_cannot_make_two_sessions_ping_pong`, `stranger_flood_is_answered_one_for_one_and_changes_nothing` |
| S06 | `server.rs:268` | `is_replyable(&from) && !matches!(packet, Packet::Error { .. ` -> `!matches!(packet, Packet::Error { .. })` | killed (new tests only) | `unusable_source_addresses_get_no_reply` |
| S07 | `server.rs:286` | `if from == self.peer { self.end(&mut acts, Outcome::Failed` -> `if true { self.end(&mut acts, Outcome::Failed` | killed (new tests only) | `malformed_peer_sends_ends_malformed_from_stranger_does_not`, `unusable_source_addresses_get_no_reply` |
| S08 | `server.rs:340` | `size > self.cfg.max_file_size` -> `size >= self.cfg.max_file_size` | killed (new tests only) | `lying_file_provider_cannot_cause_panic_or_oversized_reads` |
| S09 | `server.rs:352` | `total > MAX_UNWRAPPED_BLOCK` -> `total >= MAX_UNWRAPPED_BLOCK` | killed (new tests only) | `rollover_refuse_never_sends_a_wrapped_block` |
| S10 | `server.rs:351` | `let total = size / blk + 1;` -> `let total = size / blk;` | killed (existing) | `ack_arithmetic_across_wrap` |
| S11 | `server.rs:447` | `if l > self.acked && l <= self.window_last` -> `if l >= self.acked && l <= self.window_last` | killed (existing) | `duplicate_ack_is_ignored` |
| S12 | `server.rs:447` | `l <= self.window_last` -> `l <= self.total_blocks` | killed (existing) | `block_numbers_wrap_with_loss` |
| S13 | `server.rs:438` | `if wire == 0 {` -> `if true {` | killed (existing) | `oack_then_ack0_then_data` |
| S14 | `server.rs:465` | `self.retries > self.cfg.max_retries` -> `self.retries >= self.cfg.max_retries` | killed (existing) | `oack_retries_exhaust` |
| S15 | `server.rs:396` | `if data.len() != len {` -> `if data.len() > len {` | killed (existing) | `file_changing_underfoot_aborts` |
| S16 | `server.rs:449` | delete `self.retries = 0;` | killed (existing) | `block_numbers_wrap_with_loss` |
| S17 | `server.rs:384` | `.min(self.total_blocks);` -> `.min(u64::MAX);` | killed (existing) | `duplicated_acks_never_cause_retransmission` |
| S18 | `server.rs:386` | `self.size.min(last.saturating_mul(blk))` -> `last.saturating_mul(blk)` | killed (existing) | `ack_arithmetic_across_wrap` |
| S19 | `server.rs:230` | `if req.mode != Mode::Octet {` -> `if req.mode == Mode::Netascii {` | killed (existing) | `write_request_and_netascii_are_refused` |
| S20 | `server.rs:239` | `if validate_name(&req.filename, self.cfg.max_name_len).is_er` -> `if false {` | killed (existing) | `file_not_found_and_bad_names` |
| S21 | `server.rs:439` | delete `self.retries = 0;` | survived, now killed | `oack_retries_do_not_count_against_the_data_phase` (new) |
| S22 | `server.rs:168` | `if is_replyable(&peer) {` -> `if true {` | killed (new tests only) | `unusable_source_addresses_get_no_reply` |
| S23 | `server.rs:221` | `Packet::Wrq(_) => self.refuse(` -> `Packet::Wrq(_) if false => self.refuse(` | killed (existing) | `write_request_and_netascii_are_refused` |
| B01 | `block.rs:26` | `logical % 65536` -> `logical % 65535` | killed (existing) | `ack_arithmetic_across_wrap` |
| B02 | `block.rs:33` | `(u64::from(wire) + 65536 - r) % 65536` -> `(u64::from(wire) + 65535 - r) % 65536` | killed (existing) | `ack_arithmetic_across_wrap` |
| X01 | `sandbox.rs:104` | `name.len() > max_len` -> `name.len() >= max_len` | killed (existing) | `hostile_names_are_refused` |
| X02 | `sandbox.rs:118` | `if name.starts_with('/') {` -> `if false {` | killed (existing) | `hostile_names_are_refused` |
| X03 | `sandbox.rs:114` | delete `c if !c.is_ascii() => return Err(SandboxError::InvalidChar),` | killed (existing) | `hostile_names_are_refused` |
| X04 | `sandbox.rs:126` | `".." => return Err(SandboxError::ParentDir),` -> `".." => {}` | killed (existing) | `hostile_names_are_refused` |
| X05 | `sandbox.rs:129` | `if p.ends_with('.') \|\| p.ends_with(' ') {` -> `if p.ends_with('.') {` | killed (existing) | `hostile_names_are_refused` |
| X06 | `sandbox.rs:89` | delete `.trim_end_matches(' ')` | killed (existing) | `hostile_names_are_refused` |
| X07 | `sandbox.rs:86` | `.split('.')` -> `.split('/')` | killed (existing) | `hostile_names_are_refused` |
| X08 | `sandbox.rs:194` | `if canon.starts_with(root) && canon != root {` -> `if canon.starts_with(root) {` | killed (new tests only) | `root_itself_and_dot_names_are_never_files` |
| X09 | `sandbox.rs:194` | `if canon.starts_with(root) && canon != root {` -> `if canon != root {` | killed (existing) | `junction_escape_is_refused` |
| X10 | `sandbox.rs:176` | `if policy == LinkPolicy::Refuse && (md.file_type().is_symlin` -> `if policy == LinkPolicy::Refuse && md.file_type().is_symlink` | equivalent | equivalent here: std reports a junction and a symlink as `is_symlink`, so `is_reparse` adds only other reparse tags (cloud placeholders, app-exec links), which cannot be made without privilege |
| X11 | `sandbox.rs:110` | delete `'\\' => return Err(SandboxError::Backslash),` | killed (existing) | `dir_files_serves_inside_root_and_refuses_the_rest` |
| X12 | `sandbox.rs:111` | delete `':' => return Err(SandboxError::Colon),` | killed (existing) | `hostile_names_are_refused` |
| X13 | `sandbox.rs:112` | delete `c if c.is_control() => return Err(SandboxError::ControlChar)` | killed (existing) | `hostile_names_are_refused` |
| X14 | `sandbox.rs:78` | delete `"CLOCK$",` | killed (new tests only) | `every_reserved_device_name_in_every_spelling_is_refused` |
| X15 | `sandbox.rs:113` | `'<' \| '>' \| '"' \| '\|' \| '?' \| '*'` -> `'<' \| '>' \| '"' \| '\|' \| '?'` | killed (existing) | `hostile_names_are_refused` |
| X16 | `sandbox.rs:124` | `"" => return Err(SandboxError::EmptyComponent),` -> `"" => {}` | killed (existing) | `hostile_names_are_refused` |
| X17 | `sandbox.rs:125` | `"." => return Err(SandboxError::CurrentDir),` -> `"." => {}` | killed (existing) | `hostile_names_are_refused` |
| X18 | `sandbox.rs:176` | `is_reparse(&md))` -> `false)` | equivalent | equivalent here: same as X10, second spelling of the same removal |
| F01 | `fs.rs:75` | `if !md.is_file() {` -> `if false {` | equivalent | equivalent on this host: `File::open` on a directory already fails on Windows (denied); the `is_file` check only matters on Unix, where a directory opens; not run here |
| F02 | `fs.rs:27` | `max_name_len: 255,` -> `max_name_len: 256,` | killed (new tests only) | `very_long_and_deep_names_against_a_real_root` (moved, `pxeserve/tests/hostile_sandbox.rs`) |
| F03 | `fs.rs:63` | `SandboxError::NotFound => FileError::NotFound,` -> `SandboxError::NotFound => FileError::AccessDenied,` | killed (existing) | `dir_files_serves_inside_root_and_refuses_the_rest` |
| C01 | `client.rs:250` | `if from.ip() != self.server.ip() {` -> `if false {` | killed (existing) | `replies_from_other_hosts_are_ignored_before_lock` |
| C02 | `client.rs:254` | `Packet::Data { block: 1, .. } \| Packet::Oack(_)` -> `Packet::Data { .. } \| Packet::Oack(_)` | killed (new tests only) | `only_the_first_server_ip_is_believed_and_only_for_valid_first_replies` |
| C03 | `client.rs:314` | `"blksize" => (u64::from(MIN_BLKSIZE)..=r).contains(&v),` -> `"blksize" => (u64::from(MIN_BLKSIZE)..r).contains(&v),` | killed (existing) | `block_numbers_wrap_after_65535` |
| C04 | `client.rs:316` | `"windowsize" => (1..=r).contains(&v),` -> `"windowsize" => (0..=r).contains(&v),` | killed (new tests only) | `lying_oacks_are_refused_with_error_8_or_3` |
| C05 | `client.rs:318` | `"timeout" => v == r,` -> `"timeout" => v <= r,` | killed (new tests only) | `lying_oacks_are_refused_with_error_8_or_3` |
| C06 | `client.rs:320` | `_ => false, };` -> `_ => true, };` | equivalent | equivalent: every name in an OACK is first looked up in the requested set, which holds only the four known names, so the `_` arm is unreachable |
| C07 | `client.rs:336` | `if v > self.cfg.max_file_size {` -> `if v >= self.cfg.max_file_size {` | killed (new tests only) | `tsize_over_the_cap_is_refused_with_error_3` |
| C08 | `client.rs:359` | `if data.len() > usize::from(self.blksize) {` -> `if data.len() >= usize::from(self.blksize) {` | killed (existing) | `block_numbers_wrap_after_65535` |
| C09 | `client.rs:379` | `if d < self.windowsize \|\| self.since_ack == 0 {` -> `if d <= self.windowsize \|\| self.since_ack == 0 {` | survived, now killed | `block_just_past_the_window_is_not_acknowledged_mid_window` (new) |
| C10 | `client.rs:402` | `.saturating_add(len) > self.cfg.max_file_size` -> `.saturating_add(len) >= self.cfg.max_file_size` | killed (new tests only) | `data_cap_holds_exactly` |
| C11 | `client.rs:397` | `self.next > MAX_UNWRAPPED_BLOCK` -> `self.next >= MAX_UNWRAPPED_BLOCK` | killed (new tests only) | `rollover_refuse_client_does_not_deliver_past_65535` |
| C12 | `client.rs:232` | `if self.retries > self.cfg.max_retries {` -> `if self.retries >= self.cfg.max_retries {` | killed (existing) | `timeout_resends_last_packet_then_fails` |
| C13 | `client.rs:262` | `if is_replyable(&from) && !matches!(packet, Packet::Error { ` -> `if !matches!(packet, Packet::Error { .. }) {` | killed (new tests only) | `unusable_stray_sources_get_no_reply` |
| C14 | `client.rs:262` | `if is_replyable(&from) && !matches!(packet, Packet::Error { ` -> `if is_replyable(&from) {` | killed (new tests only) | `error_before_and_after_lock_ends_with_peer_error_only_from_the_right_source`, `stray_error_packets_are_never_answered` |
| C15 | `client.rs:406` | `let fin = data.len() < usize::from(self.blksize);` -> `let fin = data.len() <= usize::from(self.blksize);` | killed (existing) | `block_numbers_wrap_after_65535` |
| C16 | `client.rs:386` | delete `if self.suppress { return; }` | killed (existing) | `duplicate_blocks_are_not_delivered_twice_and_gap_acks_once` |
| C17 | `client.rs:207` | `if Some(from) == self.peer {` -> `if true {` | killed (new tests only) | `malformed_datagrams_only_matter_from_the_locked_peer`, `unusable_stray_sources_get_no_reply` |
| C18 | `client.rs:213` | `if self.state == State::Dally { self.end(&mut acts, Outcome:` -> `if false { self.end(&mut acts, Outcome::Completed);` | killed (new tests only) | `cancel_in_every_state` |
| C19 | `client.rs:350` | `self.state == State::Dally { // The final ACK` -> `false { // The final ACK` | killed (existing) | `dallies_and_reacknowledges_a_retransmitted_final_block` |
| C20 | `client.rs:332` | `"windowsize" => self.windowsize = u16::try_from(v).unwrap_or` -> `"windowsize" => self.windowsize = 1,` | killed (existing) | `duplicate_blocks_are_not_delivered_twice_and_gap_acks_once` |

## Mutation re-run after the move

15 mutants of the moved code (`pxeserve/src/files.rs`) and of the lexical policy that stayed, applied one at a time to
a copy outside the repository (`D:	emp\claude\mut-fsmove`), `cargo test -p pxeserve` or `-p pxekit-tftp`
`--no-fail-fast` on Windows, where junctions are created and symlinks are skipped for lack of privilege.

| id | change | result | killed by |
|---|---|---|---|
| X08 | `canon.starts_with(root) && canon != root` -> `canon.starts_with(root)` | killed | `root_itself_and_dot_names_are_never_files` |
| X09 | same condition -> `canon != root` | killed | `a_prefix_sibling_is_not_inside_the_root`, `junction_escape_is_refused`, `links_in_every_position_obey_the_policy` |
| M03 | same condition -> `true && canon != root` | killed | same three |
| M04 | `policy == LinkPolicy::Refuse` -> `!=` | killed | `in_root_junction_follows_link_policy`, `links_in_every_position_obey_the_policy` |
| M05 | `policy == LinkPolicy::Refuse &&` -> `false &&` | killed | same two |
| F02 | `max_name_len: 255` -> `256` | killed | `very_long_and_deep_names_against_a_real_root` |
| F03 | `SandboxError::NotFound => FileError::NotFound` -> `AccessDenied` | killed | `dir_files_serves_inside_root_and_refuses_the_rest` and others |
| M08 | name refusal `AccessDenied` -> `NotFound` | killed | `dir_files_serves_inside_root_and_refuses_the_rest`, `root_itself_and_dot_names_are_never_files` |
| M10 | `SeekFrom::Start(offset)` -> `Start(0)` | killed | the `pxeserve` loopback downloads |
| M12 | `_ => AccessDenied` in the `SandboxError` mapping -> `NotFound` | killed | `junction_escape_is_refused`, `links_in_every_position_obey_the_policy` |
| X01 | `name.len() > max_len` -> `>=` | killed | `hostile_names_are_refused`, `name_length_boundary_and_very_long_names` |
| X14 | delete `"CLOCK$",` | killed | `every_reserved_device_name_in_every_spelling_is_refused` |
| X05 | `p.ends_with('.') \|\| p.ends_with(' ')` -> `p.ends_with('.')` | killed | `hostile_names_are_refused`, `random_fragment_names_never_escape_lexically` |
| M09 | `Err(_) => Io` in the lstat walk -> `NotFound` | survived | no test can make `symlink_metadata` fail with anything but not-found; this was not in the original sweep |
| F01 | `if !md.is_file()` -> `if false` | survived | equivalent on Windows, as recorded above |

## Equivalent mutants

- C06: unreachable arm, see the table.
- F01: `DirReader` is only built after `File::open`, which refuses a directory on Windows. On Unix the check is the
  only thing refusing a directory; `pxeserve/tests/sandbox_fs.rs::dir_files_serves_inside_root_and_refuses_the_rest` asserts it
  and will kill this mutant there. Not run on Unix here.
- X10, X18 (now in `pxeserve/src/files.rs`): `is_reparse` is redundant for junctions and symlinks because std already reports both through
  `FileType::is_symlink`. It still guards other reparse tags; no test can create one without privilege.

## Not covered, and why

- Time of check against time of use between `resolve_under` and `File::open`: stated in the `sandbox` module doc and in `pxeserve/src/files.rs`, the
  root must not be writable by untrusted users. Not testable deterministically.
- A root that is a volume root: names such as `$MFT` pass the lexical check and rely on the file system refusing an
  unprivileged read. `pxeserve/tests/hostile_sandbox.rs::literal_percent_and_dollar_names_stay_inside_the_root` checks they are not
  served from a sub-directory root only.
- First-reply capture: a host that answers the client's RRQ first from the right IP is believed (inherent to TFTP,
  RFC 1350 section 4). `only_the_first_server_ip_is_believed_and_only_for_valid_first_replies` pins which replies can
  lock the client.
- Amplification stated: an RRQ can be as short as 10 bytes and the first flight is one 516 byte DATA, about 52 times;
  with any option the first flight is one OACK of at most twice the request. The tests pin "one datagram of at most 516
  bytes, whatever the request"; the multiple itself is TFTP's and cannot be lowered without refusing plain RFC 1350
  clients. Windows of DATA are only sent after the peer's ACK 0 or ACK n.
- Long paths: Windows `MAX_PATH` behaviour of a 255 byte name under a deep root is exercised only to the depth the
  temporary directory allows.

## ROADMAP rows the evidence supports

Not flipped here.

- `boot.hostile.truncate`: TFTP part is fully covered (every prefix of nine seed packets). DHCP and HTTP are other crates.
- `boot.hostile.alloc`: TFTP part covered (`memory_per_transfer_is_bounded_by_policy`, the 65 000 byte decode tests, the
  provider-lies test); the codec allocates in proportion to the datagram only.
- `boot.hostile.fuzz`: TFTP part covered by seeded bit flips and edits (`hostile_codec`, `hostile_sandbox` lexical half,
  `codec_fuzz`); no `cargo fuzz` target set exists.
- `boot.hostile.amplify`: TFTP part covered after H2 (no reply to broadcast, multicast, unspecified or port 0) and H1
  (no ERROR for ERROR); the DHCP and HTTP parts are other crates.
- `srv.sandbox`: the TFTP file provider part is covered (lexical and resolved-path checks, junction and symlink
  policy); the HTTP part and the lab binary are not.
- `tftp.packets`, `tftp.options`, `tftp.blksize`, `tftp.timeout-tsize`, `tftp.windowsize`, `tftp.tid`, `tftp.read`,
  `tftp.wrq.refused`: already `[ok]`; the mutation table gives their branches independent evidence. `tftp.tid` gained
  a defect fix (H1).
- `tftp.rollover`: behaviour is pinned both ways (server and client, wrap and refuse, to the exact block), the owner
  decision D4 is still open.
