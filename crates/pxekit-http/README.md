# pxekit-http

A minimal, sans-I/O HTTP/1.1 server core for UEFI HTTP Boot. Std only, no dependencies, no
`unsafe`. It parses request heads, decides the response and produces the bytes; it owns no
socket, no clock and no file system. Files come from a `FileProvider`; the caller moves bytes.

**No TLS in v1.** Everything here is plain `http://`. HTTPS Boot needs a TLS layer in the
caller, trust configuration in the firmware and a different URL scheme; none of that is built or
tested. The boot-URL builder only emits `http://`.

## Use

```text
let mut session = Session::new(provider, Config::default());
let taken = session.feed(&bytes_from_socket);     // may be < bytes.len(): drain output, feed the rest
while session.has_output() {
    let n = session.poll_transmit(&mut buf)?;     // Err: provider failed mid-body, drop the connection
    socket.write_all(&buf[..n]);
}
if session.should_close() { socket.shutdown(); }
```

The caller owns timeouts. A client that sends half a head and stops is waited for; the size
limits bound memory, not time.

## What is built

| Area | Behaviour |
| --- | --- |
| Methods | `GET`, `HEAD`. Known other methods (`POST PUT DELETE CONNECT OPTIONS TRACE PATCH`) get 405 with `Allow: GET, HEAD`; any other token gets 501; a non-token gets 400. |
| Versions | `HTTP/1.1` and `HTTP/1.0`. Another well-formed `HTTP/d.d` gets 505; malformed gets 400. The response always says `HTTP/1.1`. |
| Targets | origin-form and `http://` absolute-form. Absolute-form wins over `Host` (RFC 9112 3.2.2). `*`, authority-form, `https://`, userinfo, fragments, backslashes, raw non-ASCII, bad `%XX` get 400. Empty path in absolute-form becomes `/`. |
| Host | HTTP/1.1 requires exactly one valid `Host` (400 otherwise, RFC 9112 3.2). Host is validated, never used for routing. Stricter than RFC 3986: non-empty, no percent-encoding, no IPv6 zone id, no `IPvFuture`, port `1*DIGIT` within 16 bits. |
| Limits | Defaults: request line 8192, field line 8192, 64 fields, 16 KiB head. 414 for a long request line or target, 431 for the rest. RFC 9112 3 recommends supporting at least 8000 for the request line. Input buffering is capped at `max_head + 1`; `feed` returns a short count when full. |
| Line discipline | CRLF only. Bare LF or bare CR is refused (RFC 9112 2.2 allows refusal or repair; repair is where implementations disagree). One empty line before the request line is ignored (2.2); a second is refused. Exactly one SP between request-line parts. |
| Field lines | obs-fold and whitespace after the start line: 400 (5.2, 2.2). Whitespace before the colon: 400 (5.1). Non-token names: 400. Values: printable ASCII, SP, HTAB only; NUL, other controls, DEL and non-ASCII: 400. |
| Request bodies | None are read. `Content-Length` of 0 (also `0, 0`) is fine; any positive value: 400. Differing, signed, hex, empty or garbage values: 400 (6.3 item 5). `Transfer-Encoding` of any kind: 501 (6.1); with `Content-Length`, or on HTTP/1.0: 400 (6.1, 6.3 item 3). Every refusal closes the connection and nothing queued behind it is answered. |
| Persistence | 1.1 persistent unless `Connection: close`; 1.0 only with `Connection: keep-alive` (RFC 9112 9.3), answered with `Connection: keep-alive`. Errors always close. `Upgrade` is ignored, never honoured. Pipelined requests are answered in order, one at a time. |
| GET/HEAD | 200 with `Content-Length`, `Content-Type`, `Accept-Ranges: bytes`. HEAD sends the same head, no body; a refusal of a HEAD request (400, 405, 414, 431, 501, 505) is a head with no body too (RFC 9110 9.3.2). Never chunked: the length comes from the provider. 404 keeps a persistent connection open. Provider error before the head: 500 and close. Provider error or short file mid-body: `poll_transmit` returns `Err` and the session is dead (the length is already promised). |
| Range | Single range only: `a-b`, `a-`, `-n`, clamped per RFC 9110 14.1.2, answered 206 with `Content-Range: bytes a-b/len`. Well-formed but unsatisfiable: 416 with `Content-Range: bytes */len`. Multiple ranges, other unit, malformed spec, empty file, two `Range` lines, any `If-Range` (no validator is ever issued, so it cannot match), or a non-GET: the header is ignored and the whole file is sent with 200 (RFC 9110 14.2 permits ignoring). No `multipart/byteranges`. Numbers saturate rather than overflow. OWS after `=` is accepted (errata 7306). |
| Not built | 304/conditional requests (no `ETag` or `Last-Modified` exists to compare), `Date` (a core without a clock must not send it, RFC 9110 6.6.1), `Server`, compression, TLS, multipart ranges, `OPTIONS`, request bodies, trailers. |
| Content-Type | `application/octet-stream` for everything by default. `ContentTypePolicy::Uefi` is an opt-in that labels `.efi`, `.iso`, `.img` with `application/efi`, `application/vnd.efi-iso`, `application/vnd.efi-img`; those values are **unverified** (see below). |
| Sandbox | `sanitize_path` is a pure function over the raw path: split on the raw `/` first, then decode each segment once. Refused: no leading `/`, `//`, trailing `/`, `.`/`..`/all-dot segments (also `%2e`), `%2f`, `%5c`, backslash, NUL (literal or `%00`), decoded `%` (double encoding), bad escapes, controls, non-ASCII, `:` (drive letters, NTFS streams), `<>"\|?*`, leading/trailing space, trailing dot, Windows device names with or without extension (`CON PRN AUX NUL COM0-9 LPT0-9 CONIN$ CONOUT$ CLOCK$`), over 2048 bytes, over 32 segments, segments over 255. Filenames containing a literal `%` cannot be served. A provider must still check containment of what it opens. |
| Boot URL | `boot_url(host, port, path)` gives `http://host[:port]/path`; port 80 omitted, IPv6 in brackets (RFC 5970 3.1), each segment percent-encoded, the result must pass the sandbox, host must be a usable unicast address or a plain DNS name. `dhcpv4_option67` enforces the one-octet option length (RFC 2132 9.5, option code 67); `dhcpv6_option59` checks the 16-bit length (RFC 5970 3.1, option code 59). Link-local IPv6 is refused (no zone support). |

## Sources

Checked through the `primarysource` tools on 2026-12-05; all current (RFC 9112 is updated by
RFC 9931, which concerns protocol upgrade and does not change anything used here).

* RFC 9112 (HTTP/1.1, STD 99): 2.2, 2.3, 3, 3.2, 5.1, 5.2, 6.1, 6.3, 9.3, 11.
* RFC 9110 (HTTP Semantics, STD 97): 7.2, 8.6, 13.1.5, 14.1.1, 14.1.2, 14.2, 14.4, 15.5.6,
  15.5.17, 17.15, 6.6.1; errata 7306 (14.1.1).
* RFC 6585 section 5 (431).
* RFC 3986 (STD 66): 2.1, 2.4, 3.2.2.
* RFC 2132 section 9.5 (option 67), RFC 5970 section 3.1 (option 59).

## UEFI specification: web-read, re-read raw before building

The UEFI specification is not an RFC and is not in any `primarysource` corpus (RFC, ITU, NIST,
USB, Bluetooth, GM, ISO, SAE, W3C, FIDO, Open Specifications were considered; none carries it).
Status: **web-read, re-read raw before building.**

* URL: `https://uefi.org/specs/UEFI/2.10/24_Network_Protocols_SNP_PXE_BIS.html`, section 24.7
  (HTTP Boot). Accessed 2026-12-05. It was read through a summarising fetch tool, not as raw
  text, and nothing from it is quoted here.
* What that read reported: the client identifies itself with a vendor class identifier starting
  `HTTPClient`; the boot program is either a UEFI executable or a disk image mounted as a RAM
  disk; retrieval is by HTTP GET; the section does not mention `Content-Type`, `Content-Length`,
  chunked transfer, `Range` or a URI length limit.

Unverified firmware behaviours (nothing in this crate relies on them being true or false):

1. Whether a firmware requires `Content-Length` (this server always sends it), rejects chunked
   (this server never sends it), or sends `Range` (supported, never required).
2. Whether the firmware decides image type from the URI extension, from `Content-Type`, or both,
   and which media types it recognises. `ContentTypePolicy::Uefi` encodes a recollection of
   EDK II behaviour, not a verified fact. The default avoids the question.
3. Any maximum URI length in firmware. The option 67 limit of 255 octets is an RFC 2132 fact; a
   firmware may be stricter or may copy the URL into a smaller buffer.
4. The exact `HTTPClient:Arch:...:UNDI:...` string format, and how a DHCP server must answer it
   (the vendor class echo belongs to the DHCP crate).
5. Behaviour with absolute-form targets, HTTP/1.0 fallback, keep-alive reuse, pipelining, and
   how firmware treats 206 versus 200 for a range it asked for.
6. Whether firmware tolerates `Connection: close` after every response, or a 416 or 404 body.
7. IPv6 literal handling in the URL and DNS name resolution inside firmware.
8. `boot.wim` loaders (WinPE `bootmgr` over HTTP) are not covered by the UEFI text at all.

## Tests

`cargo test -p pxekit-http`. `PXEKIT_FUZZ_ITERATIONS` scales the seeded (splitmix64) loops;
failure messages carry the seed and iteration. Hostile-input suites are `tests/hostile_*.rs`; the mutation sweep (85 one-expression mutants, method and
outcomes) is in `docs/sweeps/http.md` at the workspace root.

