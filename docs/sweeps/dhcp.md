# Sweep of `pxekit-dhcp`: hostile input and mutation

Status: done 2026-12-05 on branch `sweep-dhcp`. It adds tests, and four small production changes that the hostile tests
forced (listed first, each with its regression test).

Two passes over `crates/pxekit-dhcp`. The first throws deterministic hostile input at every public parse entry point and
at the server handlers. The second changes one expression at a time in the source, runs the crate's tests, and records
whether any test noticed.

## Result

| | count |
|---|---|
| real defects found by the hostile tests | 4 (none was a panic) |
| tests added | 51 (43 in `hostile_*.rs`, 8 in `sweep_*.rs`); the crate went from 119 to 170 |
| mutants run | 89 |
| killed by the tests that existed before the sweep | 60 |
| survived the earlier tests, killed by the new `hostile_*` tests | 16 |
| survived those too, killed by a test written for the survivor (`sweep_*.rs`) | 11 |
| equivalent (no observable change) | 2 |
| mutants that did not compile | 0 (the first M02 had a typo and was redone) |

Nine of the 89 mutants (M37, M42 to M44, M53, M54, M83, M85, and M84) are of the code the four fixes added, so the
"earlier tests" column cannot have covered them; they are in the table because the fixes are as security relevant as
anything else.

**No panic, no out-of-bounds index and no unbounded loop was found in any decoder.** Every prefix, every single-bit flip
and every value of every length field of the seed packets ends in `Ok` or in a typed `DecodeError`. What the sweep did
find is four places where the server answered a hostile request with something it should not have sent or stored.

## Defects found and fixed

| # | Where | What a hostile input did | Fix | Regression test |
|---|---|---|---|---|
| 1 | `v4/server.rs` `Server::handle` | Option 61 may be concatenated (RFC 3396) to about 64 KiB; the lease table keeps the identifier twice per lease (`by_ip` and `by_key`). A pool of 65 536 addresses times 64 KiB times two is 8 GiB of state from datagrams that cost the attacker nothing. The comment "memory is bounded by the pool size" was false. | requests whose option 61 is over 255 octets (the one-octet maximum) are ignored | `hostile_v4.rs::oversize_client_identifier_is_refused` |
| 2 | `v4/server.rs` `send` and `boot_service_ack` | `giaddr` or `ciaddr` set to the limited broadcast or a multicast group made the reply a broadcast or multicast datagram to port 67 or 68; a port 4011 REQUEST or INFORM whose source was broadcast, multicast, unspecified or port 0 was ACKed to that source (`boot.hostile.amplify`: "no reply goes to a broadcast source address"). | those requests get no reply | `hostile_amplify.rs::a_4011_ack_never_goes_to_a_broadcast_group_or_unspecified_source`, `a_request_cannot_name_a_broadcast_or_group_reply_target`, `v4_replies_to_hostile_requests_only_use_expected_destinations` |
| 3 | `v6/server.rs` `Server::handle` | The Client Identifier is echoed, so a SOLICIT carrying one of 65 503 octets drew a reply of about the same size plus the server id, over the 65 507 octets a UDP datagram holds. A flood of 16-octet empty `IA_NA` options draws 43 octets each (2.7 times), so a 65 507-octet request drew 175 KB. | Client Identifier over 130 octets (2-octet type plus 128, RFC 9915 section 11.1) is ignored; a reply over 65 507 octets is not built | `hostile_amplify.rs::v6_reply_to_every_size_of_client_id_is_bounded`, `v6_reply_to_an_ia_na_flood_is_bounded_by_a_multiple_and_by_one_datagram`; boundary: `sweep_v6.rs::the_reply_size_cap_is_exactly_one_udp_payload` |
| 4 | `v6/server.rs` `Server::handle` | A source address that is multicast or unspecified was answered, reflecting the reply to a group. | ignored | `hostile_amplify.rs::v6_reply_never_goes_to_a_group_or_unspecified_source` |

Each regression test was checked to fail on the unfixed source (`git stash` of `src/`, run, `git stash pop`).

### Seen and not changed

- `v4/lease.rs` `Leases::expire` scans the whole map on every packet, so a pool of 65 536 addresses costs 65 536
  comparisons per datagram. It is a CPU cost, not a memory or correctness one, and the pool cap bounds it. Not changed.
- A DHCPv4 reply to a unicast `ciaddr` (renewing, INFORM) goes to whatever `ciaddr` the request names, at a ratio of about
  1.2 to 1 (300 octet reply for a request of 240 to 250). That is the protocol (RFC 2131); a sans-I/O server
  cannot check the source. It is bounded and documented here rather than hidden.
- A DHCPv6 Client Identifier of zero octets is answered. RFC 9915 section 11.1 says a DUID is at least one octet. It is
  not an amplification (the reply is smaller than the request), so it was left alone.
- DHCPv6 relay messages (types 12 and 13) are not decoded: `Message::decode` returns `Unsupported`, so the "nested relay
  depth bomb" costs one byte of parsing. The test wraps relay headers until the 16-bit option length is full (about 1 700 levels, over 60 000 octets) and checks the decoder returns at once
  and the server stays silent.
- `Message::decode` of a DHCPv4 packet can hold a 64-octet `sname` or a 128-octet `file` with no NUL, which `encode` then
  refuses (`FieldTooLong`). The server never echoes them, and the existing round-trip fuzz only re-encodes when it can.

## Hostile-input tests

All use `Xorshift64` (a seeded xorshift64* in `tests/common/mod.rs`) or exhaustive enumeration; there is no new dependency
and no wall clock. "Bounded" means: every collection in a successful result is no larger than the input could hold
(options total at most the datagram, `sname` at most 64, `file` at most 128, at most 255 options in v4, at most `len / 4`
options in v6), checked after each decode.

| File | Entry points | Cases |
|---|---|---|
| `hostile_v4.rs` | `v4::Message::decode`, `encode`, `Options`, `Server::handle` (full, proxy, menu proxy, ports 67, 4011 and 1) | every prefix and every single-bit flip of five seeds (plain, option 43, overloaded, 600-octet option split across pieces, BOOTP without cookie); every value 0 to 255 of every option length field; a claim longer than the data for every length; every `op`, every `hlen`, every cookie byte; the 235, 236, 239 and 240 octet boundaries; overload value 0 to 255, overload of length 0, 2, 3, 10 and 255, two overload pieces; overload that names itself in `file` and `sname`; a truncated option inside an overloaded area; 250 pieces of 255 octets concatenated; 60 000 PAD octets; 30 000 zero-length options; zero and 255-octet options; encode against every `max_len` from 0 to `usize::MAX`; pool of four against 2000 clients; option 57 across the whole `u16` range |
| `hostile_pxe.rs` | `PxeVendorOptions::decode` and `encode`, `VendorClass::parse`, `parse_arch_list`, `Ndi::parse`, `ClientUuid::parse` | every prefix, single-bit flip and sub-option length value of a vendor blob that carries every sub-option; every inner count of `PXE_BOOT_SERVERS` and every `desclen` of `PXE_BOOT_MENU`; every wrong length of every fixed-size sub-option; repeated sub-options; 100 unknown sub-options; a nested option 43; encode limits (255 octets exactly, 256 not); every value length 0 to 600 for options 93, 94, 97; every type octet of option 97; option 60 prefixes and flips, the width of `Arch` and `UNDI`, a 65 000-digit run, 65 000 colons |
| `hostile_v6.rs` | `v6::Message::decode`, `IaNa`, `IaAddr`, `StatusCode`, `parse_bootfile_params`, `Server::handle` | every prefix and single-bit flip of three seeds; every message type octet; every `u16` value of the first option's length; length lies in every top-level and nested option; 65 536 zero-length options; a 65 535-octet option in a 65 507-octet datagram; a relay depth bomb of about 1 700 levels; `IA_NA` nested to the 16-bit limit (about 4 000 deep); every length of `IA_NA`, `IAADDR`, status code, ORO, option 61, option 62; the server's validation table over every message type, with and without a Client Identifier and with three Server Identifier cases |
| `hostile_amplify.rs` | server handlers, v4 and v6 | reply size against a stated multiple (3 times the request, floor 300, for v4; 3 times plus 64 octets for v6) for valid, minimal and 3000 corrupted requests; reply size against `max_reply_len` and option 57; no reply to a broadcast, group or unspecified source or a `giaddr` or `ciaddr` of the same kind; every reply destination is the limited broadcast only on port 68 and never a group |
| `sweep_v4.rs`, `sweep_v6.rs` | the survivors of the first mutation pass | see the table below |

## Mutation sweep

### Method

- A script replaced one exact text in one source file (the text had to occur once), ran `cargo test -p pxekit-dhcp
  --no-fail-fast`, recorded the failing tests and put the file back. It ran in a copy of the workspace outside the
  repository, with its own `CARGO_TARGET_DIR`; no mutation was ever in the worktree.
- A mutant is killed if at least one test fails or the run hangs. A mutant that survives gets a test, which must fail with
  the mutation applied and pass without it; the survivors were rerun against the new tests to confirm.
- "Killed" with the earlier tests means at least one test that existed before this sweep failed (the test named in the
  last column is the first such one). "Killed (not by the earlier tests)" means only a `hostile_*` test failed.
- The 89 mutants were chosen by reading each file for the comparison, length check or cap that a wrong value would turn
  into a security or correctness fault: framing in `parse_area`, the overload values, the `pack` capacities and splits,
  the header checks, the `file` and `sname` caps, the reply addressing, the lease table, the client key, the option 57
  clamp, the config limits, the PXE sub-option sizes and digit widths, and the DHCPv6 validation rules. M01 to M29 are the
  codec, M30 to M55 the v4 server, M56 to M61 the lease table, M62 to M74 `pxe.rs`, M75 to M89 DHCPv6.

### Equivalent mutants

- **M25** (`out.len() < MIN_PACKET` to `<=`): at equality `resize` to the same length is a no-op.
- **M29** (`options.remove(OVERLOAD)` to a `get` copy): the option is removed again after the overload areas are parsed,
  and a 52 inside `file` or `sname` is appended to the same entry before that removal. The decoded message is identical.

### Table

Line numbers are those of the source on this branch (after the four fixes). Test names are the function names; the files
are `v4_flows.rs`, `v6_flows.rs`, `fuzz.rs`, the unit tests in `src/` (shown as `module::tests::name`), and the new
`hostile_*.rs` and `sweep_*.rs`.

| id | file:line | mutation | outcome | test |
|---|---|---|---|---|
| M01 | `src/v4/options.rs:199` | `code::END => break,` to `code::END => {}` | killed | pxe::tests::option43_without_end_is_accepted_and_always_encoded_with_end |
| M02 | `src/v4/options.rs:198` | `code::PAD => {}` to `code::PAD => break,` | killed | pxe::tests::option43_without_end_is_accepted_and_always_encoded_with_end |
| M03 | `src/v4/options.rs:203` | `let end = i + len;` to `let end = i + len + 1;` | killed | ack_carries_boot_info_for_pxe_clients |
| M04 | `src/v4/options.rs:205` | `.get(i..end)` to `.get(i..end.min(buf.len()))` | killed | pxe::tests::option43_without_end_is_accepted_and_always_encoded_with_end |
| M05 | `src/v4/options.rs:228` | `3 => Ok(Self::Both)` to `3 => Ok(Self::File)` | killed | v4::message::tests::encode_overloads_when_options_field_is_small |
| M06 | `src/v4/options.rs:238` | `matches!(self, Self::Sname \| Self::Both)` to `matches!(self, Self::Sname)` | killed | v4::message::tests::encode_overloads_when_options_field_is_small |
| M07 | `src/v4/options.rs:234` | `matches!(self, Self::File \| Self::Both)` to `matches!(self, Self::File)` | killed | v4::message::tests::encode_overloads_when_options_field_is_small |
| M08 | `src/v4/options.rs:96` | `if code == code::PAD \|\| code == code::END` to `if code == code::PAD && code == code::END` | killed (not by the earlier tests) | encode_refuses_oversize_without_panicking |
| M09 | `src/v4/options.rs:251` | `v.chunks(255)` to `v.chunks(254)` | killed | v4::options::tests::pack_splits_long_option_into_255_pieces |
| M10 | `src/v4/options.rs:264` | `if room >= 2 + data.len()` to `if room > 2 + data.len()` | survived; killed after | an_option_that_fills_the_options_field_exactly_needs_no_overload (sweep_v4.rs) |
| M11 | `src/v4/options.rs:269` | `} else if room >= 3 {` to `} else if room >= 4 {` | survived; killed after | a_piece_is_split_when_exactly_one_data_octet_fits (sweep_v4.rs) |
| M12 | `src/v4/options.rs:315` | `usable.checked_sub(3)` to `usable.checked_sub(2)` | killed | v4::message::tests::encode_overloads_when_options_field_is_small |
| M13 | `src/v4/options.rs:321` | `fill(&mut file, 127, &mut q)` to `fill(&mut file, 128, &mut q)` | killed | v4::message::tests::encode_overloads_when_options_field_is_small |
| M14 | `src/v4/options.rs:325` | `fill(&mut sname, 63, &mut q)` to `fill(&mut sname, 64, &mut q)` | killed (not by the earlier tests) | every_value_of_every_option_length_field_is_safe |
| M15 | `src/v4/options.rs:311` | `if !file_free && !sname_free` to `if !file_free \|\| !sname_free` | survived; killed after | overload_uses_the_one_spill_area_that_is_free (sweep_v4.rs) |
| M16 | `src/v4/options.rs:299` | `main_cap.checked_sub(1)` to `main_cap.checked_sub(0)` | killed | v4::message::tests::encode_overloads_when_options_field_is_small |
| M17 | `src/v4/message.rs:177` | `if buf.len() < HEADER_LEN` to `if buf.len() <= HEADER_LEN` | killed | v4::message::tests::every_truncation_is_handled |
| M18 | `src/v4/message.rs:182` | `if hlen > 16` to `if hlen >= 16` | killed (not by the earlier tests) | header_boundaries_and_every_op_and_hlen |
| M19 | `src/v4/message.rs:205` | `buf.len() >= FIXED_LEN &&` to `buf.len() > FIXED_LEN &&` | killed (not by the earlier tests) | header_boundaries_and_every_op_and_hlen |
| M20 | `src/v4/message.rs:224` | `m.sname.clear();` to (line deleted) | killed | v4::message::tests::option_overload_file_and_sname_decode |
| M21 | `src/v4/message.rs:32` | `2 => Ok(Self::Reply)` to `2 => Ok(Self::Request)` | killed | discover_gets_offer_with_bios_boot_file |
| M22 | `src/v4/message.rs:241` | `self.sname.len() > 63` to `self.sname.len() > 64` | killed | v4::message::tests::encode_rejects_oversize_fields |
| M23 | `src/v4/message.rs:244` | `self.file.len() > 127` to `self.file.len() > 128` | killed | v4::message::tests::encode_rejects_oversize_fields |
| M24 | `src/v4/message.rs:247` | `let max_len = max_len.max(MIN_PACKET);` to `let max_len = max_len.min(MIN_PACKET);` | killed | over_long_boot_file_name_goes_to_option_67_and_is_not_truncated |
| M25 | `src/v4/message.rs:273` | `if out.len() < MIN_PACKET` to `if out.len() <= MIN_PACKET` | equivalent | equivalent: `resize` to the length the vector already has is a no-op, so `<` and `<=` build the same bytes |
| M26 | `src/v4/message.rs:288` | `self.flags & 0x8000 != 0` to `self.flags & 0x4000 != 0` | killed | discover_gets_offer_with_bios_boot_file |
| M27 | `src/v4/message.rs:302` | `let mut k = vec![1];` to `let mut k = vec![0];` | survived; killed after | client_identifier_keys_do_not_collide_with_hardware_keys (sweep_v4.rs) |
| M28 | `src/v4/message.rs:294` | `self.hlen.min(16)` to `self.hlen.min(15)` | killed (not by the earlier tests) | header_boundaries_and_every_op_and_hlen |
| M29 | `src/v4/message.rs:210` | `if let Some(v) = m.options.remove(code::OVERLOAD) {` to `if let Some(v) = m.options.get(code::OVERLOAD).map(<[u8]>::to_vec) {` | equivalent | equivalent: the option is removed again after the overload areas are parsed, and a repeated 52 inside `file` or `sname` is appended to the entry before that removal, so the decoded message is identical |
| M30 | `src/v4/server.rs:185` | `cfg.max_reply_len < 300` to `cfg.max_reply_len < 299` | survived; killed after | config_boundaries_are_exact (sweep_v4.rs) |
| M31 | `src/v4/server.rs:191` | `if f > l {` to `if f >= l {` | killed | decline_quarantines_the_address |
| M32 | `src/v4/server.rs:194` | `u64::from(l - f) + 1 > MAX_POOL` to `u64::from(l - f) + 1 >= MAX_POOL` | survived; killed after | config_boundaries_are_exact (sweep_v4.rs) |
| M33 | `src/v4/server.rs:214` | `m.menu_text.len() > 252` to `m.menu_text.len() > 253` | survived; killed after | config_boundaries_are_exact (sweep_v4.rs) |
| M34 | `src/v4/server.rs:217` | `m.prompt.len() > 254` to `m.prompt.len() > 255` | survived; killed after | config_boundaries_are_exact (sweep_v4.rs) |
| M35 | `src/v4/server.rs:233` | `if msg.op != Op::Request \|\| !msg.has_cookie` to `if msg.op != Op::Request && !msg.has_cookie` | killed | other_servers_ids_and_junk_are_ignored |
| M36 | `src/v4/server.rs:251` | `sid != self.cfg.server_ip && mt != MessageType::Request` to `sid != self.cfg.server_ip \|\| mt != MessageType::Request` | killed | decline_quarantines_the_address |
| M37 | `src/v4/server.rs:245` | `.is_some_and(\|id\| id.len() > MAX_CLIENT_ID)` to `.is_some_and(\|id\| id.len() >= MAX_CLIENT_ID)` | killed (not by the earlier tests) | oversize_client_identifier_is_refused |
| M38 | `src/v4/server.rs:321` | `.map_or(576, \|v\| usize::from(v).max(576))` to `.map_or(576, \|v\| usize::from(v).max(300))` | survived; killed after | a_client_maximum_message_size_below_576_is_ignored (sweep_v4.rs) |
| M39 | `src/v4/server.rs:322` | `asked.min(self.cfg.max_reply_len)` to `asked.max(self.cfg.max_reply_len)` | killed (not by the earlier tests) | v4_reply_is_bounded_by_the_configured_and_requested_maximum |
| M40 | `src/v4/server.rs:336` | `if nak {                 reply.flags \|= 0x8000;` to `if !nak {                 reply.flags \|= 0x8000;` | killed | nak_via_relay_sets_broadcast_flag_and_goes_to_giaddr |
| M41 | `src/v4/server.rs:347` | `req.broadcast() \|\| reply.yiaddr.is_unspecified()` to `req.broadcast() && reply.yiaddr.is_unspecified()` | killed | discover_gets_offer_with_bios_boot_file |
| M42 | `src/v4/server.rs:631` | `a.is_broadcast() \|\| a.is_multicast()` to `a.is_broadcast()` | killed (not by the earlier tests) | a_4011_ack_never_goes_to_a_broadcast_group_or_unspecified_source |
| M43 | `src/v4/server.rs:573` | `rx.src.port() == 0` to `rx.src.port() == 1` | killed (not by the earlier tests) | a_4011_ack_never_goes_to_a_broadcast_group_or_unspecified_source |
| M44 | `src/v4/server.rs:573` | `\|\| rx.src.ip().is_unspecified()` to `\|\| false` | killed (not by the earlier tests) | a_4011_ack_never_goes_to_a_broadcast_group_or_unspecified_source |
| M45 | `src/v4/server.rs:596` | `if item.kind != m.boot_server_type` to `if item.kind == m.boot_server_type` | killed | two_step_proxy_offers_a_menu_then_acks_the_file |
| M46 | `src/v4/server.rs:420` | `(Some(h), Some(r)) if Ipv4Addr::from(h) == r` to `(Some(h), Some(r)) if Ipv4Addr::from(h) != r` | killed | ack_carries_boot_info_for_pxe_clients |
| M47 | `src/v4/server.rs:636` | `u32::from(a) & m == u32::from(b) & m` to `u32::from(a) & m != u32::from(b) & m` | killed | init_reboot_cases |
| M48 | `src/v4/server.rs:459` | `if ours {` to `if !ours {` | killed | decline_quarantines_the_address |
| M49 | `src/v4/server.rs:467` | `== Some(u32::from(req.ciaddr))` to `!= Some(u32::from(req.ciaddr))` | killed | release_frees_the_address |
| M50 | `src/v4/server.rs:370` | `p.lease_secs / 8 * 7` to `p.lease_secs / 8 * 6` | killed | discover_gets_offer_with_bios_boot_file |
| M51 | `src/v4/server.rs:497` | `ci.kind == ClientKind::Http && !pc.answer_http` to `ci.kind == ClientKind::Http \|\| !pc.answer_http` | killed | boot_server_ack_carries_boot_item_and_both_uuid_options |
| M52 | `src/v4/server.rs:430` | `None if !same_subnet(` to `None if same_subnet(` | killed | init_reboot_cases |
| M53 | `src/v4/server.rs:330` | `if group_address(req.giaddr) {` to `if false {` | killed (not by the earlier tests) | a_request_cannot_name_a_broadcast_or_group_reply_target |
| M54 | `src/v4/server.rs:343` | `if group_address(req.ciaddr) {` to `if false {` | killed (not by the earlier tests) | a_request_cannot_name_a_broadcast_or_group_reply_target |
| M55 | `src/v4/server.rs:591` | `if item.layer != 0 {` to `if item.layer > 1 {` | killed | boot_server_stays_silent_for_layers_and_credentials_it_does_not_have |
| M56 | `src/v4/lease.rs:43` | `l.expires <= now` to `l.expires < now` | killed | decline_quarantines_the_address |
| M57 | `src/v4/lease.rs:36` | `(self.first..=self.last).contains(&ip)` to `(self.first..self.last).contains(&ip)` | killed | v4::lease::tests::honours_free_requested_address_only_in_pool |
| M58 | `src/v4/lease.rs:129` | `if self.by_key.get(key) == Some(&ip) {` to `if self.by_key.get(key) != Some(&ip) {` | killed | decline_quarantines_the_address |
| M59 | `src/v4/lease.rs:113` | `if l.key.as_deref() == Some(key) {` to `if l.key.as_deref() != Some(key) {` | killed | renewing_request_is_acked_unicast_to_ciaddr |
| M60 | `src/v4/lease.rs:71` | `if !l.bound {` to `if l.bound {` | survived; killed after | a_repeated_discover_does_not_shorten_a_bound_lease_or_lose_an_offer (sweep_v4.rs) |
| M61 | `src/v4/lease.rs:77` | `let wanted = requested.filter(\|ip\| self.in_pool(*ip) && !self.by_ip.contains_key(ip));` to `let wanted = requested.filter(\|ip\| !self.by_ip.contains_key(ip));` | killed | requested_ip_is_honoured_when_free |
| M62 | `src/pxe.rs:82` | `if v.is_empty() \|\| v.len() % 2 != 0 {` to `if v.len() % 2 != 0 {` | killed | pxe::tests::arch_list_rfc4578_values |
| M63 | `src/pxe.rs:155` | `if v[0] != 0 {` to `if v[0] > 1 {` | killed | pxe::tests::uuid_rfc4578_type_zero_guid |
| M64 | `src/pxe.rs:239` | `ClientKind::Pxe => 5..=5,` to `ClientKind::Pxe => 4..=5,` | killed | pxe::tests::vendor_class_http_arch_accepts_the_four_digit_form_uefi_prints |
| M65 | `src/pxe.rs:248` | `digits(val, 6..=6)` to `digits(val, 5..=6)` | killed (not by the earlier tests) | option_60_prefixes_flips_and_long_inputs_are_safe |
| M66 | `src/pxe.rs:240` | `ClientKind::Http => 4..=5,` to `ClientKind::Http => 5..=5,` | killed | pxe::tests::vendor_class_http_arch_accepts_the_four_digit_form_uefi_prints |
| M67 | `src/pxe.rs:475` | `if n == 0 {                             // Table 2-1` to `if n == 1 {                             // Table 2-1` | killed | pxe::tests::boot_menu_description_cannot_be_empty |
| M68 | `src/pxe.rs:498` | `if d.len() % 4 != 0 {` to `if d.len() % 4 > 1 {` | killed (not by the earlier tests) | option_43_fixed_size_sub_options_reject_every_wrong_length |
| M69 | `src/pxe.rs:523` | `if want.is_some_and(\|w\| w != d.len())` to `if want.is_some_and(\|w\| w > d.len())` | killed | pxe::tests::fixed_size_sub_options_are_checked |
| M70 | `src/pxe.rs:549` | `b & discovery::RESERVED != 0` to `b & 0x80 != 0` | killed | pxe::tests::discovery_control_reserved_bits_are_not_encoded |
| M71 | `src/pxe.rs:573` | `if m.desc.is_empty() {` to `if m.desc.len() > 300 {` | killed | pxe::tests::boot_menu_description_cannot_be_empty |
| M72 | `src/pxe.rs:385` | `(9..=32767).contains(&t)` to `(9..32767).contains(&t)` | killed | menu_server_type_must_be_usable_in_a_menu |
| M73 | `src/pxe.rs:71` | `0x0F..=0x14 \|` to `0x0F..=0x13 \|` | killed | pxe::tests::arch_numbers_above_nine_match_the_iana_registry |
| M74 | `src/pxe.rs:454` | `let n = usize::from(hdr[2]);` to `let n = usize::from(hdr[2]).min(1);` | killed | pxe::tests::pxe_vendor_options_round_trip_all |
| M75 | `src/v6/message.rs:189` | `let h = v.get(..12)` to `let h = v.get(..11)` | killed | solicit_gets_advertise_with_no_addresses_status |
| M76 | `src/v6/message.rs:229` | `let h = v.get(..24)` to `let h = v.get(..23)` | killed | v6::message::tests::ia_na_round_trip_and_truncation |
| M77 | `src/v6/message.rs:395` | `if v.len() % 2 != 0 {             return None;` to `if v.len() % 2 > 1 {             return None;` | killed | boot_options_only_when_requested |
| M78 | `src/v6/message.rs:84` | `11 => Self::InformationRequest,` to `12 => Self::InformationRequest,` | killed | boot_options_only_when_requested |
| M79 | `src/v6/message.rs:137` | `.get(4..4 + len)` to `.get(4..(4 + len).min(buf.len()))` | killed | other_message_types_and_garbage_are_ignored |
| M80 | `src/v6/server.rs:113` | `if msg.client_id().is_none() \|\| msg.server_id().is_some()` to `if msg.client_id().is_none() && msg.server_id().is_some()` | killed | solicit_validation |
| M81 | `src/v6/server.rs:119` | `msg.server_id() != Some(&self.cfg.server_duid[..])` to `msg.server_id() == Some(&self.cfg.server_duid[..])` | killed | request_gets_reply_only_when_addressed_to_us |
| M82 | `src/v6/server.rs:127` | `.is_some_and(\|s\| s != &self.cfg.server_duid[..])` to `.is_some_and(\|s\| s == &self.cfg.server_duid[..])` | killed | information_request_validation |
| M83 | `src/v6/server.rs:108` | `c.len() > MAX_DUID_OPTION` to `c.len() >= MAX_DUID_OPTION` | killed (not by the earlier tests) | v6_reply_to_every_size_of_client_id_is_bounded |
| M84 | `src/v6/server.rs:145` | `payload.len() > MAX_REPLY` to `payload.len() >= MAX_REPLY` | survived; killed after | the_reply_size_cap_is_exactly_one_udp_payload (sweep_v6.rs) |
| M85 | `src/v6/server.rs:103` | `src.ip().is_multicast() \|\| src.ip().is_unspecified()` to `src.ip().is_multicast() && src.ip().is_unspecified()` | killed (not by the earlier tests) | v6_reply_never_goes_to_a_group_or_unspecified_source |
| M86 | `src/v6/server.rs:185` | `if oro.contains(&code::BOOTFILE_URL)` to `if !oro.contains(&code::BOOTFILE_URL)` | killed | boot_options_only_when_requested |
| M87 | `src/v6/server.rs:131` | `code::IA_NA \| OPT_IA_TA \| OPT_IA_PD` to `code::IA_NA \| OPT_IA_TA` | killed | information_request_validation |
| M88 | `src/v6/server.rs:166` | `if req.msg_type != MessageType::InformationRequest {` to `if req.msg_type == MessageType::InformationRequest {` | killed | solicit_gets_advertise_with_no_addresses_status |
| M89 | `src/v6/server.rs:188` | `if oro.contains(&code::BOOTFILE_PARAM) && !self.cfg.params.is_empty()` to `if oro.contains(&code::BOOTFILE_PARAM) \|\| !self.cfg.params.is_empty()` | killed | boot_options_only_when_requested |

## What the sweep says about the ROADMAP

Evidence only; no row was flipped here.

- `boot.hostile.truncate`: DHCPv4, DHCPv6 and the PXE parsers now have every-prefix tests (`hostile_v4.rs`,
  `hostile_v6.rs`, `hostile_pxe.rs`). The TFTP and HTTP halves are other crates.
- `boot.hostile.alloc`: v4 and v6 decoders are shown bounded by the input for every seed, flip and lie; the one
  allocation that was not (defect 1) is fixed. DHCPv6 reply size is now capped (defect 3). This covers `pxekit-dhcp` only.
- `boot.hostile.fuzz`: deterministic prefix, bit-flip, length-lie and seeded-corruption corpora run in the normal test run
  for every parser in the crate (the `cargo fuzz` target set still does not exist).
- `boot.hostile.amplify`: stated multiples are asserted for DHCPv4 (3 times, floor 300) and DHCPv6 (3 times plus 64), and
  no reply goes to a broadcast, group or unspecified destination the request chose (defects 2 and 4). TFTP and HTTP are
  other crates.
- `dhcp4.options.overload`, `dhcp4.options.long`, `dhcp4.header`, `pxe.opt43.codec`, `pxe.opt60`, `pxe.opt93`,
  `pxe.opt94`, `pxe.opt97`: boundary and typed-error behaviour is pinned by the tests above and by mutants M01 to M29,
  M62 to M74.
