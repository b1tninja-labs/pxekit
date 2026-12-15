//! `hv.nbp`: the first-party test network boot programs exist as source only, say what they print, record the
//! hash of the build they were tested with, and no third-party loader or binary is committed under `nbp/`.
//!
//! What this proves: the sources name the marker the lab greps for, the READMEs record the marker and a
//! well-formed SHA-256, and no built artifact is tracked. What it cannot prove: that the program runs. That is
//! `nbp/bios/test.sh` and `nbp/uefi/test.sh` (QEMU, in WSL), and a Hyper-V run, which this repository has not made.

use std::fs;
use std::path::{Path, PathBuf};

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn read(rel: &str) -> String {
    let path = root().join(rel);
    fs::read_to_string(&path).unwrap_or_else(|e| panic!("cannot read {}: {e}", path.display()))
}

fn has_sha256(text: &str) -> bool {
    text.split(|c: char| !c.is_ascii_hexdigit())
        .any(|w| w.len() == 64)
}

#[test]
fn each_nbp_source_prints_its_marker_and_its_readme_records_it_and_a_hash() {
    for (src, readme, marker) in [
        ("nbp/bios/nbp.S", "nbp/bios/README.md", "PXEKIT-NBP-BIOS-OK"),
        ("nbp/uefi/nbp.c", "nbp/uefi/README.md", "PXEKIT-NBP-UEFI-OK"),
    ] {
        assert!(read(src).contains(marker), "{src} lacks {marker}");
        let doc = read(readme);
        assert!(doc.contains(marker), "{readme} lacks {marker}");
        assert!(has_sha256(&doc), "{readme} records no SHA-256");
    }
}

#[test]
fn no_built_binary_or_third_party_loader_is_committed_under_nbp() {
    fn walk(dir: &Path, out: &mut Vec<PathBuf>) {
        for e in fs::read_dir(dir).unwrap() {
            let p = e.unwrap().path();
            if p.is_dir() {
                walk(&p, out);
            } else {
                out.push(p);
            }
        }
    }
    let mut files = Vec::new();
    walk(&root().join("nbp"), &mut files);
    assert!(files.len() >= 8, "nbp/ looks empty: {files:?}");
    for f in files {
        if f.components().any(|c| c.as_os_str() == "out") {
            continue; // the gitignored build directory, if a build ran
        }
        let ext = f.extension().and_then(|e| e.to_str()).unwrap_or("");
        assert!(
            !matches!(
                ext,
                "efi" | "bin" | "kpxe" | "pxe" | "rom" | "wim" | "iso" | "exe"
            ),
            "binary under nbp/: {}",
            f.display()
        );
    }
}

#[test]
fn the_roadmap_row_names_these_tests_and_the_stub_is_gone() {
    let road = read("ROADMAP.md");
    let row = road
        .lines()
        .find(|l| l.contains("`hv.nbp`:"))
        .expect("hv.nbp row");
    assert!(row.starts_with("| [ok]"), "row not [ok]");
    assert!(row.contains("nbp_sources.rs"), "row names no test");
    let stubs = read("crates/pxekit/tests/roadmap_stubs.rs");
    assert!(!stubs.contains("fn hv_nbp"), "stub still present");
}
