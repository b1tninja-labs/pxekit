//! The `pcap2fixture` binary.

use std::fs;
use std::process::Command;

/// A classic pcap holding one DHCP frame from the client 02:00:00:00:00:01.
fn capture() -> Vec<u8> {
    let mut frame = vec![0xff; 6];
    frame.extend_from_slice(&[2, 0, 0, 0, 0, 1, 8, 0]);
    // IPv4, total length 29, UDP, 0.0.0.0 to 255.255.255.255.
    frame.extend_from_slice(&[0x45, 0, 0, 29, 0, 0, 0, 0, 64, 17, 0, 0]);
    frame.extend_from_slice(&[0, 0, 0, 0, 255, 255, 255, 255]);
    // UDP 68 to 67, length 9, one payload byte.
    frame.extend_from_slice(&[0, 68, 0, 67, 0, 9, 0, 0, b'X']);
    let mut b = vec![0xd4, 0xc3, 0xb2, 0xa1, 2, 0, 4, 0];
    b.extend_from_slice(&[0; 8]);
    b.extend_from_slice(&65535u32.to_le_bytes());
    b.extend_from_slice(&1u32.to_le_bytes());
    let n = u32::try_from(frame.len()).unwrap();
    for v in [0, 0, n, n] {
        b.extend_from_slice(&v.to_le_bytes());
    }
    b.extend_from_slice(&frame);
    b
}

#[test]
fn an_existing_output_file_is_never_overwritten() {
    let dir = std::env::temp_dir().join(format!("pcap2fixture-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let (input, output) = (dir.join("in.pcap"), dir.join("out.fixture"));
    fs::write(&input, capture()).unwrap();
    let run = || {
        Command::new(env!("CARGO_BIN_EXE_pcap2fixture"))
            .arg("--in")
            .arg(&input)
            .arg("--out")
            .arg(&output)
            .args(["--client-mac", "02-00-00-00-00-01", "--name", "t"])
            .args(["--provenance", "synthetic", "--source", "unit test"])
            .output()
            .unwrap()
    };
    let first = run();
    assert!(first.status.success(), "{first:?}");
    fs::write(&output, "keep me").unwrap();
    let second = run();
    assert!(!second.status.success());
    assert!(String::from_utf8_lossy(&second.stderr).contains("never overwritten"));
    assert_eq!(fs::read_to_string(&output).unwrap(), "keep me");
    fs::remove_dir_all(dir).unwrap();
}
