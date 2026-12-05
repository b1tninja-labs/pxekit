//! The UEFI `Content-Type` labels, driven through `httpkit::Session` the way a server wires them.
use pxekit_http::{
    Config, ContentTypePolicy, MemoryFiles, SafePath, Session, content_type_for, sanitize_path,
    uefi_content_type,
};

fn content_type_of(cfg: Config, path: &str) -> String {
    let mut files = MemoryFiles::new();
    files.insert("/boot/a.efi", b"MZ".to_vec());
    files.insert("/big.wim", vec![0; 16]);
    files.insert("/x.iso", vec![1; 4]);
    files.insert("/y.IMG", vec![2; 4]);
    let mut s = Session::new(files, cfg);
    let req = format!("GET {path} HTTP/1.1\r\nHost: h\r\n\r\n");
    assert_eq!(s.feed(req.as_bytes()), req.len());
    let mut out = Vec::new();
    let mut buf = [0u8; 4096];
    while s.has_output() {
        let n = s.poll_transmit(&mut buf).unwrap();
        out.extend_from_slice(&buf[..n]);
    }
    let text = String::from_utf8_lossy(&out).into_owned();
    assert!(text.starts_with("HTTP/1.1 200"), "{text}");
    text.lines()
        .find_map(|l| l.strip_prefix("Content-Type: "))
        .unwrap_or_else(|| panic!("no Content-Type in {text}"))
        .to_string()
}

#[test]
fn content_type_policy() {
    let cfg = Config {
        content_types: uefi_content_type,
        ..Config::default()
    };
    assert_eq!(content_type_of(cfg, "/boot/a.efi"), "application/efi");
    assert_eq!(content_type_of(cfg, "/big.wim"), "application/octet-stream");
    assert_eq!(content_type_of(cfg, "/x.iso"), "application/vnd.efi-iso");
    assert_eq!(content_type_of(cfg, "/y.IMG"), "application/vnd.efi-img");
    // The default stays the one value that carries no claim.
    assert_eq!(
        content_type_of(Config::default(), "/boot/a.efi"),
        "application/octet-stream"
    );
}

#[test]
fn policy_function_matches_the_hook() {
    let p: SafePath = sanitize_path("/a/b.efi").unwrap();
    assert_eq!(
        content_type_for(&p, ContentTypePolicy::Uefi),
        "application/efi"
    );
    assert_eq!(
        content_type_for(&p, ContentTypePolicy::OctetStream),
        "application/octet-stream"
    );
    assert_eq!(uefi_content_type(&p), "application/efi");
}
