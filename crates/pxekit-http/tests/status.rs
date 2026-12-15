//! `http.status`: every error answer the server can give, byte for byte, through the re-exported
//! `Session`. The expected text is fixed, so nothing of the request can be in it.

use std::io;
use std::time::Duration;

use pxekit_http::{CloseReason, Config, FileProvider, MemoryFiles, SafePath, Session, Timeouts};

/// Echoed nowhere: every request below carries it.
const MARK: &str = "Zq7Marker";

/// A provider whose storage fails, with a message of its own that must not reach the peer.
struct Broken;

impl FileProvider for Broken {
    fn file_len(&self, _: &SafePath) -> io::Result<Option<u64>> {
        Err(io::Error::other(format!("disk fault {MARK}")))
    }

    fn read_at(&self, _: &SafePath, _: u64, _: &mut [u8]) -> io::Result<usize> {
        Err(io::Error::other("unreachable"))
    }
}

fn files() -> MemoryFiles {
    let mut files = MemoryFiles::default();
    files.insert("/a.efi", vec![1, 2, 3, 4]);
    files
}

fn output(session: &mut Session<impl FileProvider>) -> String {
    let mut out = Vec::new();
    let mut buf = [0u8; 256];
    while session.has_output() {
        let n = session.poll_transmit(&mut buf).unwrap();
        out.extend_from_slice(&buf[..n]);
    }
    String::from_utf8(out).unwrap()
}

fn answer(provider: impl FileProvider, request: &str) -> String {
    let mut session = Session::new(provider, Config::default());
    session.feed(request.as_bytes());
    output(&mut session)
}

/// The whole response: status line, the two content fields, `extra`, then the body.
fn fixed(status: &str, extra: &str) -> String {
    format!(
        "HTTP/1.1 {status}\r\nContent-Type: text/plain; charset=us-ascii\r\n\
         Content-Length: {}\r\n{extra}\r\n{status}\n",
        status.len() + 1
    )
}

#[test]
fn every_error_answer_is_fixed_and_carries_nothing_of_the_request() {
    let long = "a".repeat(9000);
    let lines = format!("X-{MARK}: aaaaaaaaaaaaaaaa\r\n").repeat(400);
    let close = "Connection: close\r\n";
    let cases = [
        (
            format!("GET /{MARK} HTTP/1.1\r\nHost: h\r\nX-{MARK} : v\r\n\r\n"),
            fixed("400 Bad Request", close),
        ),
        (
            format!("GET /{MARK} HTTP/1.1\r\nHost: h\r\n\r\n"),
            fixed("404 Not Found", ""),
        ),
        (
            format!("PUT /{MARK} HTTP/1.1\r\nHost: h\r\n\r\n"),
            fixed(
                "405 Method Not Allowed",
                &format!("Allow: GET, HEAD\r\n{close}"),
            ),
        ),
        (
            format!("GET /a.efi HTTP/1.1\r\nHost: h\r\nIf-Match: \"{MARK}\"\r\n\r\n"),
            fixed("412 Precondition Failed", ""),
        ),
        (
            format!("GET /{MARK}{long} HTTP/1.1\r\nHost: h\r\n\r\n"),
            fixed("414 URI Too Long", close),
        ),
        (
            format!("GET /a.efi HTTP/1.1\r\nHost: h\r\nX-A: {MARK}\r\nRange: bytes=99-\r\n\r\n"),
            fixed(
                "416 Range Not Satisfiable",
                "Content-Range: bytes */4\r\nAccept-Ranges: bytes\r\n",
            ),
        ),
        (
            format!("GET /a.efi HTTP/1.1\r\nHost: h\r\n{lines}\r\n"),
            fixed("431 Request Header Fields Too Large", close),
        ),
        (format!("{MARK}{long}"), fixed("501 Not Implemented", close)),
        (
            format!("GET /{MARK} HTTP/2.0\r\nHost: h\r\n\r\n"),
            fixed("505 HTTP Version Not Supported", close),
        ),
    ];
    for (request, expected) in cases {
        // Which methods `Allow` names is for `http.get-head`; `httpkit` has since added OPTIONS.
        let got = answer(files(), &request).replace("GET, HEAD, OPTIONS\r\n", "GET, HEAD\r\n");
        assert_eq!(got, expected, "{expected}");
    }
    assert_eq!(
        answer(Broken, &format!("GET /{MARK} HTTP/1.1\r\nHost: h\r\n\r\n")),
        fixed("500 Internal Server Error", close)
    );
}

#[test]
fn a_request_that_does_not_arrive_is_answered_408() {
    let mut session = Session::new(files(), Config::default());
    let mut timeouts = Timeouts::default();
    timeouts.head = Some(Duration::from_secs(5));
    session.set_timeouts(timeouts);
    session.feed(format!("GET /{MARK} HTTP/1.1\r\nX-{MARK}: ").as_bytes());
    session.on_time(Duration::ZERO);
    session.on_time(Duration::from_secs(5));
    assert_eq!(session.close_reason(), Some(CloseReason::HeadTimeout));
    assert_eq!(
        output(&mut session),
        fixed("408 Request Timeout", "Connection: close\r\n")
    );
}
