# pxekit-http

The UEFI HTTP Boot layer over [`httpkit`](https://github.com/b1tninja-labs/httpkit), the sibling repository that holds the generic, sans-I/O
HTTP/1.1 server core (request head parser, responses, `Range`, path sandbox, `Session`, `Config`). Std only, no
`unsafe`. This crate keeps what is about booting: the boot-URL composer and the opt-in UEFI `Content-Type` labels. It
re-exports the `httpkit` names (`Session`, `Config`, `parse_head`, `sanitize_path`, ...) so a caller that wrote
`pxekit_http::Session` keeps compiling. The behaviours of the HTTP core (methods, versions, targets, `Host`, limits,
line discipline, field lines, request bodies, persistence, `GET` and `HEAD`, `Range`, the sandbox) are documented in
the [`httpkit` README](https://github.com/b1tninja-labs/httpkit#readme) and tested there.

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

(`Session`, `Config` and `FileProvider` are the `httpkit` types, re-exported here.)

## What is built

The HTTP core's rows live in `httpkit`; what is built in this crate:

| Area | Behaviour |
| --- | --- |
| Content-Type | `application/octet-stream` for everything by default. `ContentTypePolicy::Uefi` is an opt-in (`Config { content_types: uefi_content_type, ..Config::default() }`, the hook of `httpkit::Config`) that labels `.efi`, `.iso`, `.img` with `application/efi`, `application/vnd.efi-iso`, `application/vnd.efi-img`; those values are **unverified** (see below). |
| Boot URL | `boot_url(host, port, path)` gives `http://host[:port]/path`; port 80 omitted, IPv6 in brackets (RFC 5970 3.1), each segment percent-encoded, the result must pass the sandbox, host must be a usable unicast address or a plain DNS name. `dhcpv4_option67` enforces the one-octet option length (RFC 2132 9.5, option code 67); `dhcpv6_option59` checks the 16-bit length (RFC 5970 3.1, option code 59). Link-local IPv6 is refused (no zone support). |

## Sources

Checked through the `primarysource` tools on 2026-12-05; all current.

* RFC 3986 (STD 66): 2.1, 2.4, 3.2.2 (the boot URL grammar). The HTTP sources (RFC 9112, RFC 9110, RFC 6585) are
  cited in `httpkit`'s README.
* RFC 2132 section 9.5 (option 67), RFC 5970 section 3.1 (option 59).

## UEFI specification: web-read, re-read raw before building

The UEFI specification is not an RFC and is not in any `primarysource` corpus (RFC, ITU, NIST,
USB, Bluetooth, GM, ISO, SAE, W3C, FIDO, Open Specifications were considered; none carries it).
Status: **web-read, re-read raw before building.**

Later note: chapter 24 of UEFI **2.11** was read raw on 2026-12-05 from a local copy (`docs/sources.md`,
`docs/research/uefi-network-boot-notes.md`); that reading supersedes the summarised one below. It did not
specify the HTTP request headers, `HEAD`, `Range`, chunked or redirect behaviour. So nothing in this section is
web-read any more (2026-12-14); the bullets below are kept as the record of the first reading.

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
4. What a real firmware sends as its `HTTPClient:Arch:...:UNDI:...` string. Parsing it and answering with the
   bare `HTTPClient` class belong to the DHCP crate (`crates/pxekit-dhcp/README.md`).
5. Behaviour with absolute-form targets, HTTP/1.0 fallback, keep-alive reuse, pipelining, and
   how firmware treats 206 versus 200 for a range it asked for.
6. Whether firmware tolerates `Connection: close` after every response, or a 416 or 404 body.
7. IPv6 literal handling in the URL and DNS name resolution inside firmware.
8. `boot.wim` loaders (WinPE `bootmgr` over HTTP) are not covered by the UEFI text at all.

## Tests

`cargo test -p pxekit-http` (from the workspace root) runs `tests/boot_url.rs` (the composer, including the 253-octet host name limit) and
`tests/content_type.rs` (the UEFI labels driven through `httpkit::Session`) and `tests/status.rs` (every error answer, byte for byte). The HTTP core's suites (parser, smuggling,
session, range, response, sandbox, fuzz and the `hostile_*` files) moved with the code to
[`httpkit`'s `crates/httpkit/tests/`](https://github.com/b1tninja-labs/httpkit/tree/main/crates/httpkit/tests); there `HTTPKIT_FUZZ_ITERATIONS` scales the seeded (splitmix64) loops (it was
`PXEKIT_FUZZ_ITERATIONS` here). The original mutation sweep (87 one-expression mutants) is in this repository's
`docs/sweeps/http.md`, with a pointer note for the move.

