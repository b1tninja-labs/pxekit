//! `src.recheck`: the record of the raw re-read of every web-read source is complete and nothing still calls a
//! source web-read without pointing at that record.
//!
//! What these tests can prove: `docs/sources.md` gives every source a status marker, its "Web-read sources re-read
//! raw" section carries a date, a well-formed sha256 and the confirmed key names for every source it lists,
//! `docs/rfc-map.md` gives every RFC a status, no document or source comment still says a source is web-read
//! (or "web-read, unverified") without naming the raw re-read, and `assets.lock.json` names what each asset serves,
//! its licence and a host it may be fetched from.
//!
//! What they cannot prove: that a recorded hash is what the upstream page returned. That needs the network and a
//! fetch the hashes themselves say may differ byte for byte, so the fetch is a human act and the record is what is
//! checked. The row in `ROADMAP.md` says so.

use std::fs;
use std::path::{Path, PathBuf};

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn read(rel: &str) -> String {
    let path = root().join(rel);
    fs::read_to_string(&path).unwrap_or_else(|e| panic!("cannot read {}: {e}", path.display()))
}

/// Cells of a markdown table line; a `|` inside a code span does not split.
fn cells(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_code = false;
    for c in line.trim().trim_start_matches('|').chars() {
        match c {
            '`' => {
                in_code = !in_code;
                cur.push(c);
            }
            '|' if !in_code => out.push(std::mem::take(&mut cur).trim().to_string()),
            _ => cur.push(c),
        }
    }
    if !cur.trim().is_empty() {
        out.push(cur.trim().to_string());
    }
    out
}

fn is_separator(line: &str) -> bool {
    line.trim().starts_with('|') && line.chars().all(|c| matches!(c, '|' | '-' | ':' | ' '))
}

/// One table: the section (level-2 heading) it sits under, its header cells and its data rows.
struct Table {
    section: String,
    header: Vec<String>,
    rows: Vec<Vec<String>>,
}

fn tables(text: &str) -> Vec<Table> {
    let mut out: Vec<Table> = Vec::new();
    let mut section = String::new();
    let mut current: Option<Table> = None;
    for line in text.lines() {
        if let Some(h) = line.strip_prefix("## ") {
            section = h.trim().to_string();
        }
        if !line.trim_start().starts_with('|') {
            out.extend(current.take());
            continue;
        }
        if is_separator(line) {
            continue;
        }
        match current.as_mut() {
            None => {
                current = Some(Table {
                    section: section.clone(),
                    header: cells(line),
                    rows: Vec::new(),
                });
            }
            Some(t) => t.rows.push(cells(line)),
        }
    }
    out.extend(current);
    out
}

/// Backticked tokens that look like a hash: hex digits only and at least 40 of them.
fn hash_tokens(cell: &str) -> Vec<String> {
    cell.split('`')
        .skip(1)
        .step_by(2)
        .filter(|t| t.len() >= 40 && t.chars().all(|c| c.is_ascii_hexdigit()))
        .map(str::to_string)
        .collect()
}

fn is_sha256(t: &str) -> bool {
    t.len() == 64 && t.chars().all(|c| matches!(c, '0'..='9' | 'a'..='f'))
}

const RECHECK_SECTION: &str = "Web-read sources re-read raw";

#[test]
fn every_row_of_the_recheck_section_has_a_date_a_sha256_and_key_names() {
    let text = read("docs/sources.md");
    let heading = text
        .lines()
        .find(|l| l.starts_with("## ") && l.contains(RECHECK_SECTION))
        .expect("docs/sources.md lost its re-read section");
    let has_date = heading.as_bytes().windows(10).any(|w| {
        w.iter().enumerate().all(|(i, b)| match i {
            4 | 7 => *b == b'-',
            _ => b.is_ascii_digit(),
        })
    });
    assert!(
        has_date,
        "the re-read section heading carries no ISO date: {heading}"
    );

    let mut rows = 0;
    let mut hashes = 0;
    for t in tables(&text)
        .iter()
        .filter(|t| t.section.contains(RECHECK_SECTION))
    {
        assert_eq!(t.header.len(), 3, "re-read table header: {:?}", t.header);
        for row in &t.rows {
            rows += 1;
            assert_eq!(row.len(), 3, "re-read row is not 3 cells: {row:?}");
            assert!(!row[0].is_empty(), "a re-read row names no source: {row:?}");
            let tokens = hash_tokens(&row[1]);
            assert!(!tokens.is_empty(), "no sha256 for {}", row[0]);
            for tok in &tokens {
                assert!(is_sha256(tok), "malformed sha256 `{tok}` for {}", row[0]);
            }
            hashes += tokens.len();
            assert!(
                row[2].len() >= 20,
                "no key names or statements recorded for {}: {:?}",
                row[0],
                row[2]
            );
        }
    }
    // The section had 22 and 17 rows when the row was closed; a section emptied or gutted is not a record.
    assert!(
        rows >= 30,
        "only {rows} re-read rows left in docs/sources.md"
    );
    assert!(hashes >= rows, "{hashes} hashes for {rows} rows");
}

/// Words that count as a status in a "State" cell. "Web-read" is removed before matching, so a cell that says only
/// that a source was web-read has none.
const STATE_MARKERS: &[&str] = &[
    "in primarysource",
    "served by",
    "in d:\\reference",
    "on disk",
    "not found",
    "available",
    "outline only",
    "snippets only",
    "obsolete",
    "unverified",
    "read",
];

#[test]
fn every_source_row_in_sources_md_carries_a_status_marker() {
    let text = read("docs/sources.md");
    let mut checked = 0;
    for t in tables(&text) {
        let Some(col) = t.header.iter().position(|h| h == "State") else {
            continue;
        };
        for row in &t.rows {
            checked += 1;
            let state = row.get(col).unwrap_or_else(|| panic!("short row: {row:?}"));
            let state = state
                .to_lowercase()
                .replace("web-read", "")
                .replace("re-read", "");
            assert!(
                STATE_MARKERS.iter().any(|m| state.contains(m)),
                "source with no status marker: {:?} (state cell: {:?})",
                row[0],
                row[col]
            );
        }
    }
    assert!(
        checked >= 20,
        "only {checked} source rows have a State column"
    );
}

/// Words that count as an RFC status.
const KNOWN: &[&str] = &[
    "internet standard",
    "draft standard",
    "proposed standard",
    "informational",
    "bcp",
    "obsolete",
    "historic",
    "experimental",
];

#[test]
fn every_rfc_in_the_spine_has_a_status_and_a_use() {
    let text = read("docs/rfc-map.md");
    let spine = tables(&text)
        .into_iter()
        .find(|t| t.section == "The spine")
        .expect("rfc-map.md lost its spine table");
    let status = spine
        .header
        .iter()
        .position(|h| h == "Status")
        .expect("no Status column");
    let used = spine
        .header
        .iter()
        .position(|h| h == "Used for")
        .expect("no Used for column");
    for row in &spine.rows {
        let s = row[status].to_lowercase().replace('*', "");
        assert!(
            KNOWN.iter().any(|k| s.contains(k)),
            "{} has no status marker: {:?}",
            row[0],
            row[status]
        );
        assert!(
            s.contains("current") || s.contains("obsolete"),
            "{} does not say current or obsolete: {:?}",
            row[0],
            row[status]
        );
        assert!(!row[used].is_empty(), "{} is not used for anything", row[0]);
    }
    assert!(
        spine.rows.len() >= 25,
        "only {} RFCs in the spine",
        spine.rows.len()
    );
}

fn has_ext(name: &str, ext: &str) -> bool {
    Path::new(name)
        .extension()
        .is_some_and(|e| e.eq_ignore_ascii_case(ext))
}

/// Markdown files and Rust files whose text this test scans.
fn scanned() -> Vec<(String, PathBuf)> {
    let mut out = Vec::new();
    let mut stack = vec![root()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for e in entries.flatten() {
            let p = e.path();
            let name = e.file_name().to_string_lossy().into_owned();
            if p.is_dir() {
                if !matches!(name.as_str(), "target" | ".git" | "fixtures") {
                    stack.push(p);
                }
            } else if has_ext(&name, "md") || has_ext(&name, "rs") {
                let rel = p
                    .strip_prefix(root())
                    .unwrap_or(&p)
                    .to_string_lossy()
                    .replace('\\', "/");
                out.push((rel, p));
            }
        }
    }
    out
}

/// The raw re-read, or the section that records it, is named.
fn names_the_recheck(s: &str) -> bool {
    let s = s.to_lowercase();
    s.contains("re-read") || s.contains("src.recheck") || s.contains("raw")
}

#[test]
fn nothing_still_calls_a_source_web_read_without_naming_the_raw_reread() {
    let unverified = ["web-read", ", unverified"].concat();
    let mut seen = 0;
    for (rel, path) in scanned() {
        if rel.ends_with("tests/sources_recheck.rs") {
            continue;
        }
        let text = fs::read_to_string(&path).unwrap_or_default();
        assert!(
            !text.to_lowercase().contains(&unverified),
            "{rel} says a source is web-read, unverified"
        );
        if has_ext(&rel, "rs") {
            // Code comments describe a source by what was read, never by how it was reached.
            assert!(
                !text.to_lowercase().contains("web-read"),
                "{rel} calls a source web-read in a comment"
            );
            continue;
        }
        // A table row stands alone; prose is judged by its paragraph.
        let mut para: Vec<&str> = Vec::new();
        let mut blocks: Vec<String> = Vec::new();
        for line in text.lines().chain(std::iter::once("")) {
            if line.trim().is_empty() {
                if !para.is_empty() {
                    blocks.push(para.join(" "));
                    para.clear();
                }
            } else if line.trim_start().starts_with('|') {
                blocks.push(line.to_string());
            } else {
                para.push(line);
            }
        }
        for b in blocks {
            if b.to_lowercase().contains("web-read") {
                seen += 1;
                assert!(
                    names_the_recheck(&b),
                    "{rel} says web-read and does not name the raw re-read: {}",
                    b.chars().take(160).collect::<String>()
                );
            }
        }
    }
    assert!(
        seen > 0,
        "the scan found no web-read mention at all: it is not scanning"
    );
}

/// The value of `"key": "..."` in a block of the lock file, or `None` for `null` or a missing key.
fn json_string(block: &str, key: &str) -> Option<String> {
    let at = block.find(&format!("\"{key}\":"))?;
    let rest = block[at + key.len() + 3..].trim_start();
    let rest = rest.strip_prefix('"')?;
    Some(rest[..rest.find('"')?].to_string())
}

#[test]
fn every_locked_asset_says_what_it_serves_its_licence_and_where_it_comes_from() {
    let lock = read("assets.lock.json");
    let assets_doc = read("docs/assets.md");
    let (head, list) = lock
        .split_once("\"assets\"")
        .expect("assets.lock.json lost its assets list");
    let hosts: Vec<&str> = head
        .split('"')
        .filter(|s| s.contains('.') && !s.contains(' '))
        .collect();
    assert!(!hosts.is_empty(), "no allowedHosts in assets.lock.json");

    let blocks: Vec<&str> = list.split("\"name\":").skip(1).collect();
    assert!(blocks.len() >= 6, "only {} assets are locked", blocks.len());
    for raw in blocks {
        let block = format!("\"name\":{raw}");
        let name = json_string(&block, "name").expect("asset with no name");
        let url = json_string(&block, "url").unwrap_or_default();
        let host = url
            .strip_prefix("https://")
            .and_then(|u| u.split('/').next());
        assert!(
            host.is_some_and(|h| hosts.contains(&h)),
            "{name}: url {url:?} is not https on an allowed host"
        );
        for key in ["serves", "licence"] {
            let v = json_string(&block, key).unwrap_or_default();
            assert!(v.len() >= 5, "{name}: `{key}` is empty or missing");
        }
        // A hash is never invented: unpinned means no hash, pinned means a well-formed one.
        let pinned = block.contains("\"pinned\": true");
        match json_string(&block, "sha256") {
            Some(h) => assert!(
                pinned && is_sha256(&h),
                "{name}: sha256 {h:?} without pinned"
            ),
            None => assert!(!pinned, "{name}: pinned with no sha256"),
        }
        assert!(
            assets_doc.contains(&name),
            "{name} is locked but docs/assets.md does not describe it"
        );
    }
}

#[test]
fn the_roadmap_row_is_closed_by_these_tests_and_the_stub_is_gone() {
    let roadmap = read("ROADMAP.md");
    let row = roadmap
        .lines()
        .find(|l| l.starts_with("| [") && l.contains("`src.recheck`:"))
        .expect("ROADMAP.md lost the src.recheck row");
    assert!(
        row.starts_with("| [ok] |"),
        "src.recheck is not [ok]: {row:.80}"
    );
    let this = read("crates/pxekit/tests/sources_recheck.rs");
    for line in this.lines().filter(|l| l.starts_with("fn ")) {
        let name = line["fn ".len()..].split('(').next().unwrap_or("");
        if name.starts_with("every_")
            || name.starts_with("nothing_")
            || name.starts_with("the_roadmap_")
        {
            assert!(
                row.contains(&format!("crates/pxekit/tests/sources_recheck.rs::{name}")),
                "the row does not name {name}"
            );
        }
    }
    let stubs = read("crates/pxekit/tests/roadmap_stubs.rs");
    assert!(
        !stubs.contains("fn src_recheck"),
        "the src_recheck stub is still in roadmap_stubs.rs"
    );
    assert!(
        stubs.contains("// src.recheck: built;"),
        "roadmap_stubs.rs lost the src.recheck pointer comment"
    );
}
