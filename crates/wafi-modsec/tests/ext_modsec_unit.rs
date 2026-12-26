//! ModSecurity v3's operator and transformation unit tests against
//! `wafi_modsec`'s operators and transformations: the SecRules Language
//! Tests (owasp-modsecurity/secrules-language-tests, ModSecurity's
//! `test/test-cases/secrules-language-tests` submodule) and v3's own
//! `test/test-cases/unit`.
//!
//! Data: `scripts/testdata/fetch.sh modsecurity`, read from
//! `$WAFI_TEST_DATA`; skipped when `WAFI_TEST_DATA` is unset.
//!
//! Each case is run as v3's `test/unit/unit.cc` runs it: the input and the
//! expected output go through its `json2bin` (`\xHH` and `\uHHHH` written
//! out in the JSON are one byte each); a transformation must give `output`
//! (its `ret` is not checked, as in v3); an operator must match as `ret`
//! says and, with `capture`, leave `output` as TX:0. Bytes that are not
//! UTF-8 reach the engine as it carries them (`src/bytes.rs`: U+F700 plus the
//! byte), and its output is read back the same way.
//!
//! Failures already reported, or deliberate, are counted per file and
//! function in [`KNOWN`] (a ratchet): more failures than listed fail the
//! test, fewer are printed so the count can come down.

use std::path::{Path, PathBuf};

use wafi_modsec::operators::create_operator;
use wafi_modsec::parser::OperatorName;
use wafi_modsec::transformations::create_transformation;

/// Known failures: `file<TAB>type:name<TAB>count<TAB>severity<TAB>reason`,
/// severity `high`, `medium` or `low` for a reported bug, `deviation` for
/// a deliberate difference.
const KNOWN: &str = include_str!("data/ext_modsec_unit.known");

fn known_count(key: &str) -> Option<(usize, String)> {
    KNOWN
        .lines()
        .filter(|l| !l.starts_with('#') && !l.trim().is_empty())
        .find_map(|l| {
            let mut f = l.splitn(5, '\t');
            let (file, function) = (f.next()?, f.next()?);
            let count = f.next()?.parse().ok()?;
            let (severity, reason) = (f.next()?, f.next().unwrap_or(""));
            (format!("{file}\t{function}") == key).then(|| (count, format!("{severity}: {reason}")))
        })
}

fn data_dir() -> Option<PathBuf> {
    let Some(root) = std::env::var_os("WAFI_TEST_DATA") else {
        eprintln!("WAFI_TEST_DATA unset: skipping (see scripts/testdata/fetch.sh)");
        return None;
    };
    Some(PathBuf::from(root))
}

/// v3's `json2bin` (`test/unit/unit_test.cc`): every `\xHH`, then every
/// `\uHHHH`, becomes the one byte of its low eight bits.
fn json2bin(text: &str) -> Vec<u8> {
    fn pass(bytes: &[u8], marker: u8, digits: usize) -> Vec<u8> {
        let mut out = Vec::with_capacity(bytes.len());
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i] == b'\\'
                && bytes.get(i + 1) == Some(&marker)
                && i + 2 + digits <= bytes.len()
                && bytes[i + 2..i + 2 + digits]
                    .iter()
                    .all(u8::is_ascii_alphanumeric)
            {
                let hex = std::str::from_utf8(&bytes[i + 2..i + 2 + digits]).unwrap();
                // sscanf("%x") reads the leading hex digits.
                let end = hex
                    .find(|c: char| !c.is_ascii_hexdigit())
                    .unwrap_or(hex.len());
                if end > 0 {
                    out.push(u32::from_str_radix(&hex[..end], 16).unwrap() as u8);
                    i += 2 + digits;
                    continue;
                }
            }
            out.push(bytes[i]);
            i += 1;
        }
        out
    }
    pass(&pass(text.as_bytes(), b'x', 2), b'u', 4)
}

/// Bytes as the engine carries them: UTF-8 as it is, any other byte as
/// U+F700 plus the byte.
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

/// The bytes an engine string stands for.
fn engine_bytes(text: &str) -> Vec<u8> {
    let mut out = Vec::new();
    for c in text.chars() {
        match u32::from(c) {
            n @ 0xF780..=0xF7FF => out.push((n - 0xF700) as u8),
            _ => out.extend_from_slice(c.encode_utf8(&mut [0; 4]).as_bytes()),
        }
    }
    out
}

fn shown(bytes: &[u8]) -> String {
    bytes.escape_ascii().to_string().chars().take(160).collect()
}

#[derive(Default)]
struct Tally {
    passed: usize,
    failed: Vec<String>,
    unsupported: Vec<String>,
    /// Failing cases by file and function.
    failing: std::collections::BTreeMap<String, Vec<String>>,
    refused: Vec<String>,
}

/// A path in v3's tests, relative to its `test/` directory.
fn test_file(root: &Path, path: &str) -> String {
    let full = match path.strip_prefix("test-cases/secrules-language-tests/") {
        Some(rest) => root.join("secrules-language-tests").join(rest),
        None => root.join("modsecurity/test").join(path),
    };
    full.to_string_lossy().into_owned()
}

fn run_case(root: &Path, file: &Path, case: &serde_json::Value, tally: &mut Tally) {
    let name = case["name"].as_str().unwrap_or_default();
    let kind = case["type"].as_str().unwrap_or_default();
    let input_text = case["input"].as_str().unwrap_or_default();
    let input = json2bin(input_text);
    let param = case["param"].as_str().unwrap_or_default();
    let label = format!(
        "{} {kind}:{name} param={:?} input={}",
        file.file_name().unwrap().to_string_lossy(),
        param.chars().take(60).collect::<String>(),
        shown(&input)
    );
    if case["libinjection_override"].is_string() {
        tally.unsupported.push(format!(
            "{label}: forces a libinjection error (a v3 test hook)"
        ));
        return;
    }
    if let Some(resource) = case["resource"].as_str() {
        tally
            .unsupported
            .push(format!("{label}: needs resource {resource}"));
        return;
    }
    let outcome: Result<(), String> = match kind {
        "tfn" => {
            let expected = json2bin(case["output"].as_str().unwrap_or_default());
            // v3 also knows t:cmdLine as cmd_line.
            let known = if name == "cmd_line" { "cmdLine" } else { name };
            match create_transformation(known) {
                Err(e) => {
                    tally.unsupported.push(format!("{label}: {e}"));
                    return;
                }
                Ok(t) => {
                    let text = engine_text(&input);
                    let got = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        engine_bytes(&t.transform(&text))
                    }));
                    match got {
                        Err(_) => Err("panicked".into()),
                        Ok(got) if got != expected => Err(format!(
                            "output {} expected {}",
                            shown(&got),
                            shown(&expected)
                        )),
                        Ok(_) => Ok(()),
                    }
                }
            }
        }
        "op" => {
            let Some(op_name) = OperatorName::from_str(name) else {
                tally.unsupported.push(format!("{label}: unknown operator"));
                return;
            };
            // Files named by the parameter are relative to v3's `test/`.
            let param = match op_name {
                OperatorName::PmFromFile
                | OperatorName::Pmf
                | OperatorName::IpMatchFromFile
                | OperatorName::IpMatchF => param
                    .split(' ')
                    .map(|p| test_file(root, p))
                    .collect::<Vec<_>>()
                    .join(" "),
                _ => param.to_string(),
            };
            let expected = case["ret"].as_i64().unwrap_or(0) == 1;
            match create_operator(op_name, &param) {
                // v3 instantiates the operator whatever the parameter (one
                // it cannot use matches nothing); this engine refuses such a
                // rule when it loads, which is listed for review.
                Err(e) => {
                    tally.refused.push(format!("{label} (ret {expected}): {e}"));
                    return;
                }
                Ok(op) => {
                    let text = engine_text(&input);
                    let got = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        op.execute_for_rule(&text, false)
                    }));
                    match got {
                        Err(_) => Err("panicked".into()),
                        Ok(r) if r.matched != expected => {
                            Err(format!("matched={} expected {expected}", r.matched))
                        }
                        Ok(r) if case["capture"].as_i64() == Some(1) => {
                            let want = json2bin(case["output"].as_str().unwrap_or_default());
                            let tx0 = r
                                .captures
                                .first()
                                .map(|c| engine_bytes(c))
                                .or_else(|| r.matched_value.as_deref().map(engine_bytes))
                                .unwrap_or_default();
                            if tx0 == want {
                                Ok(())
                            } else {
                                Err(format!("TX:0 {} expected {}", shown(&tx0), shown(&want)))
                            }
                        }
                        Ok(_) => Ok(()),
                    }
                }
            }
        }
        _ => {
            tally
                .unsupported
                .push(format!("{label}: unknown test type"));
            return;
        }
    };
    match outcome {
        Ok(()) => tally.passed += 1,
        Err(e) => tally
            .failing
            .entry(format!(
                "{}\t{kind}:{name}",
                file.file_name().unwrap().to_string_lossy()
            ))
            .or_default()
            .push(format!("{label}: {e}")),
    }
}

fn run_dir(root: &Path, dir: &Path, tally: &mut Tally) {
    let mut files: Vec<_> = std::fs::read_dir(dir)
        .unwrap_or_else(|e| panic!("{}: {e}: run scripts/testdata/fetch.sh", dir.display()))
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|e| e == "json"))
        .collect();
    files.sort();
    for file in files {
        let cases: Vec<serde_json::Value> =
            serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap();
        for case in &cases {
            run_case(root, &file, case, tally);
        }
    }
}

#[test]
fn modsecurity_unit_tests() {
    let Some(root) = data_dir() else { return };
    let mut tally = Tally::default();
    for dir in [
        root.join("secrules-language-tests/operators"),
        root.join("secrules-language-tests/transformations"),
        root.join("modsecurity/test/test-cases/unit"),
    ] {
        run_dir(&root, &dir, &mut tally);
    }
    let (mut known, mut improved) = (0, Vec::new());
    for (key, cases) in &tally.failing {
        match known_count(key) {
            Some((count, why)) if cases.len() <= count => {
                known += cases.len();
                if cases.len() < count {
                    improved.push(format!(
                        "{key}: {} failing, {count} listed ({why})",
                        cases.len()
                    ));
                }
                if std::env::var_os("WAFI_VERBOSE").is_some() {
                    for case in cases {
                        println!("  KNOWN {case} [{why}]");
                    }
                }
            }
            listed => {
                let count = listed.map_or(0, |(n, _)| n);
                tally.failed.push(format!(
                    "{key}: {} fail, {count} known:\n    {}",
                    cases.len(),
                    cases.join("\n    ")
                ));
            }
        }
    }
    println!(
        "ModSecurity unit tests: {} passed, {known} known failures, {} new failures, {} unsupported, {} refused at load",
        tally.passed,
        tally.failed.len(),
        tally.unsupported.len(),
        tally.refused.len(),
    );
    if std::env::var_os("WAFI_VERBOSE").is_some() {
        for line in &tally.unsupported {
            println!("  UNSUPPORTED {line}");
        }
        for line in &tally.refused {
            println!("  REFUSED {line}");
        }
    }
    for line in &improved {
        println!("  FEWER FAILURES (lower the count in tests/data/ext_modsec_unit.known) {line}");
    }
    for line in &tally.failed {
        println!("  FAIL {line}");
    }
    assert!(tally.failed.is_empty(), "{} failures", tally.failed.len());
}
