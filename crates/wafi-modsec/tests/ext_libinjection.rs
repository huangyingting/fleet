//! libinjection's own tests against the port in `wafi_modsec::libinjection`
//! (a port of libinjection v4.0.2): the expected fingerprints of
//! `tests/test-sqli-*.txt`, and the sample corpora of `data/` with the
//! thresholds upstream's `make check` applies (`src/test-samples-*.sh`).
//!
//! Data: `scripts/testdata/fetch.sh libinjection`, read from
//! `$WAFI_TEST_DATA/libinjection`; skipped when `WAFI_TEST_DATA` is unset.
//!
//! Not covered: `test-tokens-*`, `test-folding-*` and `test-html5-*` check
//! the tokenizers, which the port does not expose. Inputs that are not
//! UTF-8 go in as the engine carries them (`src/bytes.rs`: U+F700 plus the
//! byte), since the port reads `&str`.

use std::path::{Path, PathBuf};

use wafi_modsec::libinjection::{is_xss, sqli_fingerprint};

fn data_dir() -> Option<PathBuf> {
    let Some(root) = std::env::var_os("WAFI_TEST_DATA") else {
        eprintln!("WAFI_TEST_DATA unset: skipping (see scripts/testdata/fetch.sh)");
        return None;
    };
    let dir = PathBuf::from(root).join("libinjection");
    assert!(
        dir.is_dir(),
        "{} missing: run scripts/testdata/fetch.sh",
        dir.display()
    );
    Some(dir)
}

fn files(dir: &Path, prefix: &str) -> Vec<PathBuf> {
    let mut out: Vec<_> = std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.file_name().unwrap().to_string_lossy().starts_with(prefix))
        .collect();
    out.sort();
    out
}

/// Bytes as the engine carries them.
fn engine_text(bytes: &[u8]) -> String {
    let mut out = String::new();
    for chunk in bytes.utf8_chunks() {
        out.push_str(chunk.valid());
        out.extend(
            chunk
                .invalid()
                .iter()
                .map(|&b| char::from_u32(0xF700 + u32::from(b)).unwrap()),
        );
    }
    out
}

/// `modp_rtrim`.
fn rtrim(bytes: &[u8]) -> &[u8] {
    let end = bytes
        .iter()
        .rposition(|b| !matches!(b, b' ' | b'\n' | b'\t' | b'\r'))
        .map_or(0, |i| i + 1);
    &bytes[..end]
}

/// `modp_url_decode` as `reader.c` has it (a `%XX` in the last two bytes is
/// left alone).
fn url_decode(s: &[u8]) -> Vec<u8> {
    let hex = |c: u8| match c {
        b'0'..=b'9' => u32::from(c - b'0'),
        b'a'..=b'f' => u32::from(c - b'a' + 10),
        b'A'..=b'F' => u32::from(c - b'A' + 10),
        _ => 256,
    };
    let mut out = Vec::with_capacity(s.len());
    let mut i = 0;
    while i < s.len() {
        match s[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < s.len() && (hex(s[i + 1]) << 4 | hex(s[i + 2])) < 256 => {
                out.push((hex(s[i + 1]) << 4 | hex(s[i + 2])) as u8);
                i += 3;
            }
            c => {
                out.push(c);
                i += 1;
            }
        }
    }
    out
}

/// `--TEST--`, `--INPUT--`, `--EXPECTED--` sections, each trimmed.
fn sections(text: &[u8]) -> Option<(Vec<u8>, Vec<u8>)> {
    let text = String::from_utf8_lossy(text);
    let input = text.split_once("--INPUT--\n")?.1;
    let (input, expected) = input.split_once("--EXPECTED--\n")?;
    let input = rtrim(input.as_bytes()).to_vec();
    Some((input, rtrim(expected.as_bytes()).to_vec()))
}

#[test]
fn libinjection_sqli_fingerprints() {
    let Some(dir) = data_dir() else { return };
    let (mut passed, mut failed) = (0, Vec::new());
    for path in files(&dir.join("tests"), "test-sqli-") {
        let (input, expected) = sections(&std::fs::read(&path).unwrap()).expect("test file");
        let got = sqli_fingerprint(&engine_text(&input)).unwrap_or_default();
        if got.as_bytes() == expected {
            passed += 1;
        } else {
            failed.push(format!(
                "{}: {:?} gives {got:?}, expected {:?}",
                path.file_name().unwrap().to_string_lossy(),
                String::from_utf8_lossy(&input),
                String::from_utf8_lossy(&expected)
            ));
        }
    }
    let skipped: usize = ["test-tokens-", "test-folding-", "test-html5-"]
        .iter()
        .map(|p| files(&dir.join("tests"), p).len())
        .sum();
    println!(
        "libinjection test-sqli: {passed} passed, {} failed; {skipped} tokenizer cases not covered (no API)",
        failed.len()
    );
    for line in &failed {
        println!("  FAIL {line}");
    }
    assert!(failed.is_empty());
}

/// One corpus: how many lines were detected, which were not, and how many
/// lines are not UTF-8.
fn corpus(paths: &[PathBuf], xss: bool) -> (usize, Vec<String>, Vec<String>, usize) {
    let (mut total, mut hits, mut misses, mut binary) = (0, Vec::new(), Vec::new(), 0);
    for path in paths {
        let name = path.file_name().unwrap().to_string_lossy().into_owned();
        let text = std::fs::read(path).unwrap();
        for (n, line) in text.split(|b| *b == b'\n').enumerate() {
            let line = rtrim(line);
            if line.is_empty() || line[0] == b'#' {
                continue;
            }
            let input = url_decode(line);
            total += 1;
            if std::str::from_utf8(&input).is_err() {
                binary += 1;
            }
            let text = engine_text(&input);
            let detected = if xss {
                is_xss(&text)
            } else {
                sqli_fingerprint(&text).is_some()
            };
            let entry = format!("{name}:{}: {}", n + 1, String::from_utf8_lossy(line));
            if detected {
                hits.push(entry);
            } else {
                misses.push(entry);
            }
        }
    }
    (total, hits, misses, binary)
}

/// `test-samples-sqli-negative.sh`: at most 21 false positives.
#[test]
fn libinjection_false_positives() {
    let Some(dir) = data_dir() else { return };
    let (total, hits, _, binary) = corpus(&files(&dir.join("data"), "false_"), false);
    println!(
        "libinjection false_positives: {} of {total} flagged (threshold 21), {binary} not UTF-8",
        hits.len()
    );
    for line in &hits {
        println!("  flagged {line}");
    }
    assert!(hits.len() <= 21, "{} false positives", hits.len());
}

/// `test-samples-sqli-positive.sh`: at most 18 misses.
#[test]
fn libinjection_sqli_samples() {
    let Some(dir) = data_dir() else { return };
    let (total, _, misses, binary) = corpus(&files(&dir.join("data"), "sqli-"), false);
    println!(
        "libinjection sqli samples: {} of {total} missed (threshold 18), {binary} not UTF-8",
        misses.len()
    );
    for line in &misses {
        println!("  missed {line}");
    }
    assert!(misses.len() <= 18, "{} missed", misses.len());
}

/// `test-samples-xss-positive.sh`: at most 20 misses.
#[test]
fn libinjection_xss_samples() {
    let Some(dir) = data_dir() else { return };
    let (total, _, misses, binary) = corpus(&files(&dir.join("data"), "xss"), true);
    println!(
        "libinjection xss samples: {} of {total} missed (threshold 20), {binary} not UTF-8",
        misses.len()
    );
    for line in &misses {
        println!("  missed {line}");
    }
    assert!(misses.len() <= 20, "{} missed", misses.len());
}
