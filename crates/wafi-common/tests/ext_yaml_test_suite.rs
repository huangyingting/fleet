//! yaml/yaml-test-suite (release data-2022-01-17) against the YAML reader
//! (`wafi_common::yaml::to_json`), which reads the subset of YAML that
//! JSON can hold and refuses the rest.
//!
//! Data: `scripts/testdata/fetch.sh yaml`, read from
//! `$WAFI_TEST_DATA/yaml-test-suite`; skipped when `WAFI_TEST_DATA` is
//! unset.
//!
//! Each case is one of:
//! - an error case (`error`): must be refused;
//! - one JSON document (`in.json`): must read to the same value, or be
//!   refused as unsupported;
//! - anything else (several documents, or nothing JSON can hold): must be
//!   refused as unsupported.
//!
//! A value read differently from `in.json`, or an error case read at all,
//! is wrong data: those fail. Refusals of valid YAML are counted as
//! unsupported and listed.

use std::path::{Path, PathBuf};

use serde_json::Value;

/// `(case id, reason)`: differences known and reported or deliberate.
const KNOWN: &[(&str, &str)] = &[
    ("6FWR", BLOCK_WHITESPACE),
    ("A6F9", BLOCK_WHITESPACE),
    ("DWX9", BLOCK_WHITESPACE),
    ("H2RW", BLOCK_WHITESPACE),
    ("JEF9/00", BLOCK_WHITESPACE),
    ("JEF9/01", BLOCK_WHITESPACE),
    ("K858", BLOCK_WHITESPACE),
    ("L24T/00", BLOCK_WHITESPACE),
    ("L24T/01", BLOCK_WHITESPACE),
    ("R4YG", BLOCK_WHITESPACE),
    ("T26H", BLOCK_WHITESPACE),
    ("Y79Y/001", BLOCK_WHITESPACE),
    ("3HFZ", LENIENT),
    ("5LLU", LENIENT),
    ("5TRB", LENIENT),
    ("5U3A", LENIENT),
    ("9JBA", LENIENT),
    ("9MMA", LENIENT),
    ("9MQT/01", LENIENT),
    ("B63P", LENIENT),
    ("BF9H", LENIENT),
    ("BS4K", LENIENT),
    ("CVW2", LENIENT),
    ("G5U8", LENIENT),
    ("H7TQ", LENIENT),
    ("MUS6/00", LENIENT),
    ("N782", LENIENT),
    ("QB6E", LENIENT),
    ("RXY3", LENIENT),
    ("S98Z", LENIENT),
    ("SF5V", LENIENT),
    ("SU5Z", LENIENT),
    ("SY6V", LENIENT),
    ("W9L4", LENIENT),
    ("X4QW", LENIENT),
    ("Y79Y/000", LENIENT),
    ("Y79Y/004", LENIENT),
    ("Y79Y/005", LENIENT),
    ("YJV2", LENIENT),
    ("4ABK", FLOW_KEYS),
    ("DFF7", FLOW_KEYS),
    ("8G76", EMPTY_STREAM),
    ("98YD", EMPTY_STREAM),
    ("AVM7", EMPTY_STREAM),
    ("HWV9", EMPTY_STREAM),
    ("QT73", EMPTY_STREAM),
    ("K54U", MARKERS),
    ("W4TN", MARKERS),
    ("UKK6/02", EMPTY_TAG),
];

/// Block scalars: a line of only spaces or tabs loses them, and `|+`
/// keeps one line break too many at the end of the text (wrong data).
const BLOCK_WHITESPACE: &str = "bug, reported (low): block scalar whitespace";
/// Documents the specification says are errors, read anyway.
const LENIENT: &str = "bug, reported (low): an invalid document is accepted";
/// `{http://foo.com}` is read as the key `http`, and `? key` in a flow
/// mapping as the key `? key` (wrong data).
const FLOW_KEYS: &str = "bug, reported (low): flow mapping keys";
/// A stream with no document reads as `null`.
const EMPTY_STREAM: &str = "deviation: an empty stream is null";
/// `---<tab>scalar` keeps the marker; `...` does not end a block scalar.
const MARKERS: &str = "bug, reported (low): document markers";
/// `!` (the non-specific tag) on an empty node.
const EMPTY_TAG: &str = "bug, reported (low): `!` alone";

fn same(a: &Value, b: &Value) -> bool {
    match (a, b) {
        (Value::Number(x), Value::Number(y)) => match (x.as_f64(), y.as_f64()) {
            (Some(x), Some(y)) => x == y || (x.is_nan() && y.is_nan()),
            _ => x == y,
        },
        (Value::Array(x), Value::Array(y)) => {
            x.len() == y.len() && x.iter().zip(y).all(|(a, b)| same(a, b))
        }
        (Value::Object(x), Value::Object(y)) => {
            x.len() == y.len() && x.iter().all(|(k, v)| y.get(k).is_some_and(|w| same(v, w)))
        }
        _ => a == b,
    }
}

/// The case directories: `ID/` or `ID/NN/` holding `in.yaml`.
fn cases(root: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for e in std::fs::read_dir(root).unwrap() {
        let dir = e.unwrap().path();
        let name = dir.file_name().unwrap().to_string_lossy().into_owned();
        // (`name/` and `tags/` index the cases again.)
        let id = name.len() == 4
            && name
                .bytes()
                .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit());
        if !dir.is_dir() || !id {
            continue;
        }
        if dir.join("in.yaml").is_file() {
            out.push(dir);
        } else {
            for sub in std::fs::read_dir(&dir).unwrap() {
                let sub = sub.unwrap().path();
                if sub.join("in.yaml").is_file() {
                    out.push(sub);
                }
            }
        }
    }
    out.sort();
    out
}

#[test]
fn yaml_test_suite() {
    let Some(root) = std::env::var_os("WAFI_TEST_DATA").map(PathBuf::from) else {
        eprintln!("WAFI_TEST_DATA unset: skipping (see scripts/testdata/fetch.sh)");
        return;
    };
    let root = root.join("yaml-test-suite");
    assert!(
        root.is_dir(),
        "{} missing: run scripts/testdata/fetch.sh",
        root.display()
    );
    let (mut passed, mut refused_ok, mut failed, mut known) = (0, 0, Vec::new(), Vec::new());
    let mut unsupported = Vec::new();
    let mut still_failing = Vec::new();
    for dir in cases(&root) {
        let id = dir
            .strip_prefix(&root)
            .unwrap()
            .to_string_lossy()
            .into_owned();
        let title = std::fs::read_to_string(dir.join("==="))
            .or_else(|_| std::fs::read_to_string(dir.parent().unwrap().join("===")))
            .unwrap_or_default();
        let label = format!("{id} ({})", title.trim());
        let Ok(yaml) = std::fs::read_to_string(dir.join("in.yaml")) else {
            continue;
        };
        let error = dir.join("error").exists();
        let json: Option<Vec<Value>> =
            std::fs::read_to_string(dir.join("in.json"))
                .ok()
                .map(|text| {
                    serde_json::Deserializer::from_str(&text)
                        .into_iter::<Value>()
                        .collect::<Result<_, _>>()
                        .expect("in.json")
                });
        let got = std::panic::catch_unwind(|| wafi_common::yaml::to_json(&yaml));
        let problem = match (&got, error, json.as_deref()) {
            (Err(_), _, _) => Some("panicked".to_string()),
            (Ok(Ok(v)), true, _) => Some(format!("accepted an invalid document as {v}")),
            (Ok(Err(_)), true, _) => {
                passed += 1;
                None
            }
            (Ok(Ok(v)), false, Some([want])) if same(v, want) => {
                passed += 1;
                None
            }
            (Ok(Ok(v)), false, Some([want])) => Some(format!("read as {v}, expected {want}")),
            (Ok(Ok(v)), false, _) => Some(format!(
                "read as {v}; the stream is {}",
                match json.as_deref() {
                    Some(docs) => format!("{} JSON documents", docs.len()),
                    None => "not JSON".to_string(),
                }
            )),
            (Ok(Err(e)), false, Some([_])) => {
                unsupported.push(format!("{label}: {e}"));
                None
            }
            (Ok(Err(_)), false, _) => {
                refused_ok += 1;
                None
            }
        };
        if let Some(problem) = problem {
            let line = format!("{label}: {problem}");
            match KNOWN.iter().find(|(k, _)| *k == id) {
                Some((_, why)) => {
                    still_failing.push(id.clone());
                    known.push(format!("{line} [{why}]"))
                }
                None => failed.push(line),
            }
        }
    }
    println!(
        "yaml-test-suite: {passed} passed, {refused_ok} refused as not JSON (correctly), {} valid JSON-like documents refused as unsupported, {} failed, {} known",
        unsupported.len(),
        failed.len(),
        known.len()
    );
    for line in &unsupported {
        println!("  UNSUPPORTED {}", line.lines().next().unwrap_or(""));
    }
    if std::env::var_os("WAFI_VERBOSE").is_some() {
        for line in &known {
            println!("  KNOWN {line}");
        }
    }
    for (id, _) in KNOWN
        .iter()
        .filter(|(k, _)| !still_failing.iter().any(|s| s == k))
    {
        println!("  NOW PASSES (remove from KNOWN) {id}");
    }
    for line in &failed {
        println!("  FAIL {}", line.chars().take(300).collect::<String>());
    }
    assert!(failed.is_empty(), "{} failures", failed.len());
}
