# pxekit-http: hostile-input and mutation sweep

**Local paths.** Paths that begin `D:\` in this file are on the author's machine and are not part of this repository. They are kept as a record of what was read.

Status: done 2026-12-05 against `main` at `aeb4fdf`, on branch `sweep-http`. It adds tests, fixes
three small real bugs in `crates/pxekit-http/src/` (each with a regression test) and changes nothing
else. Protocol rules were taken from the RFC text through the `primarysource` tools (RFC 9110, RFC 9112),
not from memory; the section is cited in the comment of the test that pins it.

Pointer note (2026-12-05, branch `switch2`): the code this sweep mutated and the tests it names moved to the sibling repository [`httpkit`](https://github.com/b1tninja-labs/httpkit) (`crates/httpkit/src/` and `crates/httpkit/tests/`; `docs/layout.md`). Where this file says `crates/pxekit-http/src/<module>.rs` or `tests/<file>.rs`, read `../httpkit/crates/httpkit/src/<module>.rs` or `../httpkit/crates/httpkit/tests/<file>.rs`; the file names are unchanged. `crates/pxekit-http` now holds only `bootfile.rs` and `content_type.rs`, so the one sweep row in the boot URL composer (`O02`, `boot_url_name_length_limit_is_inclusive`) is still run by `cargo test -p pxekit-http`; every other row is re-run in `httpkit` (`httpkit/docs/evidence.md`: 77 of 83 mutants killed, the six survivors being this sweep's equivalent mutants). The tables below are the original record, unedited. After the move `httpkit` answers an endless over-limit request line of token characters with `501`, not `414`.

## Result

| | count |
|---|---|
| real bugs found and fixed | 3 |
| hostile-input tests added | 39 in `tests/hostile_{split,smuggling,range,limits}.rs`, 13 in `tests/hostile_sweep.rs` |
| mutants run (one expression each, whole `pxekit-http` suite per mutant) | 87 |
| killed by the suite as it was before this sweep | 61 |
| survived the old suite, killed by the new `hostile_*` suites | 6 |
| survived everything, killed by a test written for it (`hostile_sweep.rs`) | 14 |
| equivalent (cannot be killed) | 6 |
| mutants that did not compile | 0 |

One in four mutants (20 of 87) survived the suite that existed, and every survivor was a missing
test or an equivalent mutant: the exact boundary of a limit (`>` against `>=` on the head, the request
line, a field count, a path of 2048 bytes, a host name of 253), the case of a token (`Connection: Close`),
the tchar table, the one empty line tolerated before *each* pipelined request, and the way a refused
request is answered (HEAD, HTTP/1.0). The final column of the table says which test pins each one.

## Bugs found

1. **A refusal of a HEAD request carried a body.** `Session::fail` always queued the text body
   (`400 Bad Request\n`), so `HEAD /x HTTP/1.1` with a bad `Content-Length`, `Transfer-Encoding`, a missing
   `Host`, a bare LF, an over-long line and so on was answered with a head that promises 16 bytes and then
   sends them. RFC 9110 section 9.3.2 paragraph 1: "the server MUST NOT send content in the response to
   HEAD". The sandbox refusal (400 for a bad path) and the 404 already did this correctly; only the
   errors raised before the request was parsed did not. Fixed in `session.rs`: the method is read from the
   first bytes of the request line (`HEAD `) at the point of refusal. A refusal where the method is not
   known yet (a second empty line, an unparseable first line) is still a GET-shaped answer, which is
   correct because nothing says it was a HEAD. Regression tests:
   `hostile_smuggling.rs::error_responses_to_head_carry_no_content`,
   `head_and_get_error_responses_differ_only_by_the_body`. Mutants S21 and S22 pin the fix.
2. **A 404 for an HTTP/1.0 keep-alive request did not say `Connection: keep-alive`** although the server
   kept the connection open (the README already promised the header on every persistent answer). RFC 9112
   section 9.3 paragraph 6: the client treats an HTTP/1.0 response without the option as the end of the
   connection, so it closes and the server holds a half-dead connection until a timeout. 200 and 206 and
   416 sent it; 404 did not. Fixed in `session.rs`. Regression test:
   `hostile_smuggling.rs::http_1_0_keep_alive_is_confirmed_on_every_persistent_answer`.
3. **The status of an over-long request line depended on how the bytes arrived.** `parse_head` checked the
   whole head against `max_head` before it checked the request line, while the session checks the
   unterminated request line first. A head of exactly `max_head + 1` bytes (the largest the session ever
   holds) with a request line over 8192 got 414 when it arrived byte by byte and 431 when it arrived in
   one read. Both refuse and close, so this is a consistency fault, not a hole, but "same bytes, same
   answer" is the property the split tests exist for. Fixed in `request.rs`: the request line is checked
   first, and the later, now unreachable, check was removed. Regression test:
   `hostile_split.rs::an_overlong_request_line_gets_the_same_status_however_the_bytes_arrive`.

## Observations that are not bugs

* **Saturating numbers in `Range`.** `bytes=18446744073709551620-18446744073709551616` is reversed
  (last below first), which RFC 9110 section 14.1.1 makes an invalid spec to ignore, but both numbers
  saturate to `u64::MAX` (section 14.1.2 paragraph 13 requires overflow not to be a parse error) and are
  then equal, so the answer is 416 instead of 200. Either is permitted for a server that may ignore
  `Range`; nothing is served wrongly. Pinned by `hostile_range.rs::overflow_and_reversed_values_through_the_session`
  only for the equal case.
* **Amplification (`boot.hostile.amplify`, HTTP part).** Every error response is a fixed head plus a
  one-line body: 111 bytes of head and 16 bytes of body for a 400 (127 in all), at most 260 for any error
  (asserted), and the size does not depend on the size of the request (asserted for a 30-byte and an
  8000-byte offender). The smallest request that provokes one is a single bare `\n` (1 byte in, 127 out),
  so the ratio is large for tiny inputs and bounded in absolute terms, and the connection is closed after
  it. HTTP rides TCP, where the reply goes to an address that completed a handshake, so this is not a
  reflection vector; the stated bound is the 260 bytes.
* **No clock.** A client that sends half a head and stops is waited for; the session reports "need more"
  by silence (no output, not closing) and holds at most `max_head + 1` bytes
  (`hostile_limits.rs::a_half_head_that_stops_is_waited_for_with_no_output_and_no_close`). Timing it out is
  the caller's job (README), so there is no time-based test.
* **`feed` after a refusal** returns the full length (the input is discarded and counted as taken), as its
  documentation says; this was unpinned until mutant S01.

## Method

### Hostile input

The tests run the whole `Session` (and `parse_head` where the session would hide the answer), take
their randomness from a small xorshift64* generator in `tests/hostile_common/mod.rs`, add no dependency,
and scale with `PXEKIT_FUZZ_ITERATIONS` like the existing fuzz tests.

| File | What it throws at the crate |
|---|---|
| `hostile_split.rs` | 19 requests (valid, refused, pipelined, with leading empty lines) cut at every byte, at every 2-way split, at every pair of cut points in the first 36 bytes, at random points with random output buffer sizes (1 to 200 bytes): output bytes, close flag and bytes taken must equal the one-shot answer. Every prefix of every request: only whole responses, `parse_head` accepts only a prefix that ends in CRLF CRLF, and a proper prefix of a valid head produces no output and no close. Seeded bit flips (2500 random, plus every single bit of one request) through the session split and whole. The 414/431 consistency case. |
| `hostile_smuggling.rs` | 75 refusal shapes, each followed by a hidden second request that must never be answered: CL.TE and TE.CL, identity, empty, repeated and obfuscated Transfer-Encoding (VT, NUL, tab before the colon, 8-bit name), repeated or differing or signed or huge or unicode-digit Content-Length, obs-fold, bare LF, bare CR, CR CR LF, space and tab before the colon, NUL and ESC and DEL and non-ASCII everywhere, missing and repeated and malformed Host, HTTP/0.9, HTTP/2 preface, a TLS ClientHello, asterisk-form and authority-form and `https` absolute-form targets. 52 hostile targets (dot segments, `%2e`, `%2f`, `%5c`, double encoding, NUL, drive letters, alternate data streams, device names, controls, invalid escapes): none served. Query and absolute-form resolve to the same single file. HEAD refusals carry no body. Absurd counts and sizes (64 and 65 fields, 50 000 field lines, 8192 and 8193 byte lines, 64 KiB and 1 MiB URI). |
| `hostile_range.rs` | 46 `Range` forms through the session (overlap, reversal, overflow past `u64`, `-0`, many ranges, 8000-byte range lists, 60 `Range` lines, `If-Range`, HEAD), a file of `u64::MAX` bytes served through a provider that stores nothing, a 60 000 iteration seeded evaluator run that checks `Partial` is always inside the file, and a reference model of every well-formed single range. |
| `hostile_limits.rs` | Bounded buffering to the byte: endless request line (refused at the 129th byte of a 128 limit), endless valid field lines and an endless field line (refused at `max_head + 1`), CR runs, repeated empty lines, a 1 MiB feed, input pipelined behind an unread 100 KB response (at most `max_head + 1` bytes taken). Pipelining 4000 deep with output buffers of 1, 7 and 4096 bytes; a bad request inside a pipeline ends it; `Connection: close` in a pipeline. Error response sizes. Random hostile streams through tiny limits. |
| `hostile_sweep.rs` | The tests written for surviving mutants, one per survivor family. |

### Mutation sweep

For each row below one expression of `crates/pxekit-http/src/` was changed, in a copy of the workspace
outside the repository (`D:\temp\claude\mut-http-*`, never in the worktree), and `cargo test -p pxekit-http`
was run; the file was put back before the next mutant. Outcome: *killed* (a test failed), *survived* (the
whole suite passed) or *equivalent* (survived, and no input can tell the mutant from the original; the
reason is in the last column). Every survivor that is not equivalent got a test, and the table names it.
The sweep ran three times. The first pass used the old suite plus the four `hostile_{split,smuggling,range,limits}`
suites; whatever survived it got a test in `hostile_sweep.rs`. A pass with every `tests/hostile_*` file removed
from the copy says what the suite that existed before this sweep killed on its own (61 mutants; the other
6 killed ones are credited to the new suites). The last pass ran all 87 against the final tree (after
bug 3 was fixed, which added R25 and R33). No mutation was ever committed.

The mutants are the security- and correctness-relevant branches: the tchar table, percent-escape
validation, host and port validation, absolute-form detection, Content-Length and Transfer-Encoding
framing, version and method classification, persistence, every limit (head, request line, field line,
field count, path, segment, host name), the byte filter, Host handling, the session's input cap and
early refusals, the leading empty line, what closes the connection, the range evaluator, response header
safety, and the sandbox's refusals.

## Mutants

| id | file:line | mutation | outcome | test or reason |
|---|---|---|---|---|
| R01 | `request.rs:186` | `b"!#$%&'*+-.^_`\|~"` -> `b"!#$%&'*+-.^_`~"` | survived the suites; killed by a new test | `hostile_sweep.rs`: field_name_and_method_accept_exactly_the_tchar_set |
| R02 | `request.rs:190` | `!s.is_empty() && s.bytes().all(is_tchar)` -> `s.bytes().all(is_tchar)` | killed by the existing suite | invalid_heads |
| R03 | `request.rs:208` | `if i + 2 >= b.len() {` -> `if i + 2 > b.len() {` | killed by the existing suite | parser_never_panics_and_accepted_heads_hold_invariants, session_output_is_independent_of_fragmentation |
| R04 | `request.rs:211` | `if !b[i + 1].is_ascii_hexdigit() \|\| !b[i + 2].is_ascii_hexdigit() {` -> `if !b[i + 1].is_ascii_hexdigit() && !b[i + 2].is_ascii_hexdigit() {` | survived the suites; killed by a new test | `hostile_sweep.rs`: percent_escape_needs_two_hex_digits_not_one |
| R05 | `request.rs:251` | `if h.is_empty() \|\| !h.bytes()` -> `if !h.bytes()` | killed by the existing suite | invalid_heads |
| R06 | `request.rs:262` | `p.is_empty() \|\| p.len() > 5 \|\|` -> `p.len() > 5 \|\|` | equivalent | an empty port is rejected by `"".parse::<u16>()` two lines later with the same error |
| R07 | `request.rs:287` | `t.len() > 7 &&` -> `t.len() >= 7 &&` | equivalent | `http://` alone gives an empty authority, refused as `BadHost` and mapped to `BadTarget`; the unmutated path also returns `BadTarget` |
| R08 | `request.rs:287` | `t.as_bytes()[..7].eq_ignore_ascii_case(b"http://")` -> `t.as_bytes()[..7] == *b"http://"` | killed by the existing suite | absolute_form_wins_over_host |
| R09 | `request.rs:310` | `if !path.starts_with('/') \|\| !valid_pct_string(path, b"/")` -> `if !valid_pct_string(path, b"/")` | equivalent | unreachable guard: both callers pass a path that already begins with `/` |
| R10 | `request.rs:314` | `valid_pct_string(q, b"/?")` -> `valid_pct_string(q, b"/")` | survived the suites; killed by a new test | `hostile_sweep.rs`: query_may_contain_question_mark_and_slash |
| R11 | `request.rs:330` | `if item.is_empty() \|\| !item.bytes()` -> `if !item.bytes()` | killed by the existing suite | invalid_heads |
| R12 | `request.rs:336` | `Some(s) if s == canon => {}` -> `Some(_) => {}` | killed by the existing suite | invalid_heads |
| R13 | `request.rs:346` | `unwrap_or(u64::MAX)` -> `unwrap_or(0)` | killed by the existing suite | invalid_heads |
| R14 | `request.rs:355` | `parts.iter().any(\|p\| p.is_empty())` -> `false` | survived the suites; killed by a new test | `hostile_sweep.rs`: empty_request_line_parts_are_reported_as_a_bad_request_line, field_name_and_method_accept_exactly_the_tchar_set |
| R15 | `request.rs:275` | `"POST", "PUT", "DELETE", "CONNECT",` -> `"POST", "PUT", "DELETE",` | killed by the existing suite | invalid_heads |
| R16 | `request.rs:375` | `&& b[5].is_ascii_digit()` -> `&& true` | survived the suites; killed by a new test | `hostile_sweep.rs`: version_with_a_non_digit_is_malformed_not_unsupported |
| R17 | `request.rs:385` | `if target_s.len() > limits.max_request_line {` -> `if target_s.len() >= limits.max_request_line {` | equivalent | redundant: the target is a part of the request line, whose length is checked against the same limit before |
| R18 | `request.rs:406` | `\|\| version == Version::Http10 {` -> `\|\| false {` | killed by the existing suite | invalid_heads |
| R19 | `request.rs:411` | `if cl > 0 {` -> `if cl > 1 {` | killed by the new `hostile_*` suites only | a_bad_request_inside_a_pipeline_ends_it_and_the_rest_is_never_answered |
| R20 | `request.rs:436` | `Version::Http10 => keep_alive,` -> `Version::Http10 => false,` | killed by the existing suite | valid_heads |
| R21 | `request.rs:425` | `if tok.eq_ignore_ascii_case("close") {` -> `if tok == "close" {` | survived the suites; killed by a new test | `hostile_sweep.rs`: connection_close_is_case_insensitive |
| R22 | `request.rs:456` | `if head.len() > limits.max_head {` -> `if head.len() >= limits.max_head {` | survived the suites; killed by a new test | `hostile_sweep.rs`: head_and_request_line_limits_are_inclusive |
| R23 | `request.rs:464` | `b == b'\t' \|\| b == b'\r'` -> `b == b'\r'` | killed by the existing suite | invalid_heads, valid_heads |
| R24 | `request.rs:464` | `(0x20..0x7f).contains(&b)` -> `(0x20..=0x7f).contains(&b)` | killed by the existing suite | invalid_heads |
| R25 | `request.rs:453` | `if first_line > limits.max_request_line {` -> `if first_line >= limits.max_request_line {` | survived the suites; killed by a new test | `hostile_sweep.rs`: head_and_request_line_limits_are_inclusive |
| R33 | `request.rs:452` | `.unwrap_or(head.len());` -> `.unwrap_or(0);` | equivalent | unreachable: a head that does not end in CRLF CRLF is refused on the next lines, so a CRLF always exists |
| R26 | `request.rs:479` | `if field_lines.len() > limits.max_headers {` -> `if field_lines.len() >= limits.max_headers {` | killed by the new `hostile_*` suites only | absurd_header_counts_and_sizes_are_refused_by_the_session |
| R27 | `request.rs:484` | `if line.len() > limits.max_header_line {` -> `if line.len() >= limits.max_header_line {` | killed by the existing suite | limits_are_enforced |
| R28 | `request.rs:487` | `if line.starts_with([' ', '\t']) {` -> `if line.starts_with([' ']) {` | killed by the existing suite | invalid_heads |
| R29 | `request.rs:506` | `if host_values.len() > 1 {` -> `if host_values.len() > 2 {` | killed by the existing suite | invalid_heads |
| R30 | `request.rs:511` | `None if version == Version::Http11 => return Err(ParseError::BadHost),` -> `None if false => return Err(ParseError::BadHost),` | killed by the existing suite | absolute_form_wins_over_host, invalid_heads |
| R31 | `request.rs:514` | `let authority = target.authority.or(host_auth);` -> `let authority = host_auth.or(target.authority);` | killed by the existing suite | absolute_form_wins_over_host |
| R32 | `request.rs:491` | `if !is_token(name) {` -> `if false {` | killed by the existing suite | invalid_heads |
| S01 | `session.rs:87` | `if self.closed \|\| self.close_after { return data.len();` -> `if self.closed { return data.len();` | survived the suites; killed by a new test | `hostile_sweep.rs`: input_after_a_refusal_is_discarded_even_before_the_answer_is_written |
| S02 | `session.rs:90` | `let cap = self.cfg.limits.max_head.saturating_add(1);` -> `let cap = self.cfg.limits.max_head;` | killed by the existing suite | oversize_heads_get_414_and_431_and_unterminated_input_is_bounded |
| S03 | `session.rs:104` | `if self.skipped_blank {` -> `if false {` | killed by the existing suite | byte_at_a_time_split_inside_crlf_and_blank_line |
| S04 | `session.rs:121` | `if b == b'\n' && (i == 0 \|\| self.inbuf[i - 1] != b'\r') {` -> `if b == b'\n' && (false \|\| self.inbuf[i - 1] != b'\r') {` | killed by the existing suite | session_output_is_independent_of_fragmentation |
| S05 | `session.rs:119` | `let scope = term.map_or(self.inbuf.len(), \|p\| p + 4);` -> `let scope = self.inbuf.len();` | killed by the existing suite | session_output_is_independent_of_fragmentation |
| S06 | `session.rs:134` | `if line_len > l.max_request_line {` -> `if line_len >= l.max_request_line {` | killed by the new `hostile_*` suites only | an_endless_request_line_is_refused_at_the_line_limit_plus_one, trickled_cr_and_lf_bytes_cannot_hold_the_buffer_open_forever |
| S07 | `session.rs:136` | `} else if self.inbuf.len() > l.max_head {` -> `} else if self.inbuf.len() >= l.max_head {` | killed by the new `hostile_*` suites only | a_field_line_that_never_ends_costs_at_most_the_head_limit, an_endless_stream_of_valid_field_lines_is_refused_at_the_head_limit_plus_one |
| S08 | `session.rs:145` | `self.skipped_blank = false;` -> `(deleted)` | survived the suites; killed by a new test | `hostile_sweep.rs`: each_pipelined_request_may_be_preceded_by_one_empty_line |
| S09 | `session.rs:161` | `if status == Status::MethodNotAllowed {` -> `if false {` | killed by the existing suite | method_and_version_errors_have_allow_and_close |
| S10 | `session.rs:237` | `&& req.header_count("range") == 1` -> `&& req.header_count("range") >= 1` | killed by the existing suite | range_ignored_for_head_if_range_duplicates_and_empty_files |
| S11 | `session.rs:238` | `&& req.header_count("if-range") == 0` -> `&& true` | killed by the existing suite | range_ignored_for_head_if_range_duplicates_and_empty_files |
| S12 | `session.rs:236` | `let range_hdr = if req.method == Method::Get` -> `let range_hdr = if true` | killed by the existing suite | range_ignored_for_head_if_range_duplicates_and_empty_files |
| S13 | `session.rs:215` | `let keep_alive_hdr = !close && req.version == Version::Http10;` -> `let keep_alive_hdr = !close && req.version == Version::Http11;` | killed by the existing suite | keep_alive_and_close_semantics |
| S14 | `session.rs:261` | `let n = end - start + 1;` -> `let n = end - start;` | killed by the existing suite | session_206_forms |
| S15 | `session.rs:202` | `self.body = body.filter(\|b\| b.remaining > 0);` -> `self.body = body;` | killed by the existing suite | range_ignored_for_head_if_range_duplicates_and_empty_files |
| S16 | `session.rs:338` | `if !self.sending() && !self.closed {` -> `if false {` | killed by the existing suite | response_ending_exactly_at_buffer_end_still_starts_the_next_one, any_fragmentation_and_output_buffer_gives_identical_bytes |
| S17 | `session.rs:212` | `self.simple(Status::BadRequest, &[], true, head_only);` -> `self.simple(Status::BadRequest, &[], close, head_only);` | killed by the existing suite | hostile_paths_get_400_and_close |
| S18 | `session.rs:229` | `self.simple(Status::InternalServerError, &[], true, head_only);` -> `self.simple(Status::InternalServerError, &[], close, head_only);` | killed by the existing suite | provider_faults |
| S19 | `session.rs:203` | `if close { self.close_after = true; }` -> `(deleted)` | killed by the existing suite | session_output_is_independent_of_fragmentation |
| S20 | `session.rs:81` | `self.closed \|\| (self.close_after && !self.sending())` -> `self.closed \|\| self.close_after` | survived the suites; killed by a new test | `hostile_sweep.rs`: should_close_waits_for_the_pending_output |
| S21 | `session.rs:143` | `let head_only = self.inbuf.starts_with(b"HEAD "); self.inbuf.drain(..end);` -> `let head_only = false; self.inbuf.drain(..end);` | killed by the new `hostile_*` suites only | error_responses_to_head_carry_no_content, head_and_get_error_responses_differ_only_by_the_body |
| S22 | `session.rs:225` | `self.simple(Status::NotFound, &extra, close, head_only);` -> `self.simple(Status::NotFound, &[], close, head_only);` | killed by the new `hostile_*` suites only | http_1_0_keep_alive_is_confirmed_on_every_persistent_answer |
| G01 | `range.rs:49` | `if len == 0 {` -> `if false {` | killed by the existing suite | evaluator_table, range_ignored_for_head_if_range_duplicates_and_empty_files |
| G02 | `range.rs:57` | `if !unit.eq_ignore_ascii_case("bytes") {` -> `if unit != "bytes" {` | killed by the existing suite | evaluator_table |
| G03 | `range.rs:62` | `if set.contains(',') {` -> `if false {` | equivalent | redundant: a `,` is not a digit, so `digits` refuses every such range and the result is `Full` anyway |
| G04 | `range.rs:69` | `Some(0) => RangeOutcome::Unsatisfiable,` -> `Some(0) => RangeOutcome::Full,` | killed by the existing suite | evaluator_table |
| G05 | `range.rs:71` | `start: len.saturating_sub(n),` -> `start: len - n,` | killed by the existing suite | evaluator_table, session_206_forms |
| G06 | `range.rs:90` | `last.is_some_and(\|l\| l < first)` -> `last.is_some_and(\|l\| l <= first)` | killed by the existing suite | evaluator_table, session_206_forms |
| G07 | `range.rs:93` | `if first >= len {` -> `if first > len {` | killed by the existing suite | evaluator_table, session_416_and_ignored_forms |
| G08 | `range.rs:98` | `end: last.map_or(len - 1, \|l\| l.min(len - 1)),` -> `end: last.map_or(len - 1, \|l\| l),` | killed by the existing suite | evaluator_table, session_206_forms |
| G09 | `range.rs:36` | `v.saturating_mul(10)` -> `v.wrapping_mul(10)` | survived the suites; killed by a new test | `hostile_sweep.rs`: range_numbers_saturate_instead_of_wrapping |
| G10 | `range.rs:61` | `let set = set.trim_matches([' ', '\t']);` -> `let set = set;` | killed by the existing suite | evaluator_table |
| P01 | `response.rs:106` | `b == b'\t' \|\| (0x20..0x7f).contains(&b)` -> `(0x20..0x7f).contains(&b)` | killed by the existing suite | encodes_and_refuses_injection |
| P02 | `response.rs:105` | `\|\| b == b'-'` -> `(deleted)` | killed by the existing suite | session_416_and_ignored_forms, session_206_forms |
| P03 | `response.rs:74` | `414 => Self::UriTooLong,` -> `(deleted)` | killed by the existing suite | status_table |
| B01 | `sandbox.rs:186` | `if raw.len() > MAX_PATH_LEN {` -> `if raw.len() >= MAX_PATH_LEN {` | survived the suites; killed by a new test | `hostile_sweep.rs`: path_length_limit_is_inclusive |
| B02 | `sandbox.rs:202` | `if segments.len() >= MAX_SEGMENTS {` -> `if segments.len() > MAX_SEGMENTS {` | killed by the existing suite | hostile_corpus |
| B03 | `sandbox.rs:206` | `if seg.len() > MAX_SEGMENT_LEN {` -> `if seg.len() >= MAX_SEGMENT_LEN {` | killed by the existing suite | hostile_corpus |
| B04 | `sandbox.rs:156` | `b'%' => return Err(PathError::DoubleEncoding),` -> `(deleted)` | killed by the existing suite | refusals |
| B05 | `sandbox.rs:154` | `b'/' => return Err(PathError::EncodedSlash),` -> `(deleted)` | killed by the existing suite | seeded_random_sweep, hostile_corpus |
| B06 | `sandbox.rs:166` | `0x01..=0x1f \| 0x7f =>` -> `0x01..=0x1f =>` | killed by the existing suite | hostile_corpus |
| B07 | `sandbox.rs:168` | `b':' => return Err(PathError::Colon),` -> `(deleted)` | killed by the existing suite | refusals |
| B08 | `sandbox.rs:212` | `\|\| seg.ends_with('.')` -> `(deleted)` | killed by the existing suite | hostile_corpus, seeded_random_sweep |
| B09 | `sandbox.rs:121` | `rest.len() == 1 &&` -> `rest.len() >= 1 &&` | killed by the existing suite | accepted_paths |
| B10 | `sandbox.rs:114` | `.trim_end_matches(' ');` -> `;` | killed by the existing suite | hostile_corpus |
| B11 | `sandbox.rs:119` | `for prefix in ["COM", "LPT"] {` -> `for prefix in ["COM"] {` | killed by the existing suite | hostile_corpus |
| B12 | `sandbox.rs:107` | `"CONOUT$", "CLOCK$"]` -> `"CONOUT$"]` | killed by the existing suite | hostile_corpus |
| B13 | `sandbox.rs:155` | `b'\\' => return Err(PathError::EncodedBackslash),` -> `(deleted)` | killed by the existing suite | hostile_corpus |
| B14 | `sandbox.rs:199` | `if raw_seg.is_empty() {` -> `if false {` | killed by the existing suite | hostile_corpus |
| B15 | `sandbox.rs:209` | `if seg.bytes().all(\|b\| b == b'.') {` -> `if seg == "." \|\| seg == ".." {` | killed by the existing suite | hostile_corpus |
| O01 | `bootfile.rs:134` | `if url.len() > 255 {` -> `if url.len() >= 255 {` | killed by the existing suite | option_lengths |
| O02 | `bootfile.rs:98` | `&& n.len() <= 253` -> `&& n.len() < 253` | survived the suites; killed by a new test | `hostile_sweep.rs`: boot_url_name_length_limit_is_inclusive |
| O03 | `bootfile.rs:89` | `(a.segments()[0] & 0xffc0) == 0xfe80` -> `(a.segments()[0] & 0xffc0) == 0xfe81` | killed by the existing suite | refusals |
| O04 | `bootfile.rs:121` | `if sanitize_path(&encoded).is_err() {` -> `if false {` | killed by the existing suite | every_built_url_is_servable, refusals |
