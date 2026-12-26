//! nst/JSONTestSuite against the strict JSON reader of the schema validator
//! (`json_schema::Value::parse_bytes`, on the request path).
//!
//! Data: `scripts/testdata/fetch.sh json`, read from
//! `$WAFI_TEST_DATA/jsontestsuite`; skipped when `WAFI_TEST_DATA` is unset.
//! Every `y_` case must parse (to the same value `serde_json` reads), every
//! `n_` case must be refused, and `i_` cases (implementation-defined) and
//! `test_transform` must not panic; how they come out is printed with
//! `WAFI_VERBOSE` set.

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::PathBuf;

use wafi_core::json_schema::Value;

fn data_dir(suite: &str) -> Option<PathBuf> {
    let Some(root) = std::env::var_os("WAFI_TEST_DATA") else {
        eprintln!("WAFI_TEST_DATA unset: skipping {suite} (see scripts/testdata/fetch.sh)");
        return None;
    };
    let dir = PathBuf::from(root).join(suite);
    assert!(
        dir.is_dir(),
        "{} missing: run scripts/testdata/fetch.sh",
        dir.display()
    );
    Some(dir)
}

fn cases(dir: &std::path::Path) -> Vec<(String, Vec<u8>)> {
    let mut out: Vec<_> = std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|e| e == "json"))
        .map(|p| {
            let name = p.file_name().unwrap().to_string_lossy().into_owned();
            (name, std::fs::read(&p).unwrap())
        })
        .collect();
    out.sort();
    out
}

/// Ours against `serde_json`'s reading of the same text (numbers as `f64`).
fn same_as_serde(ours: &Value, theirs: &serde_json::Value) -> bool {
    match (ours, theirs) {
        (Value::Null, serde_json::Value::Null) => true,
        (Value::Bool(a), serde_json::Value::Bool(b)) => a == b,
        (Value::Number(a), serde_json::Value::Number(b)) => match (a.as_f64(), b.as_f64()) {
            (Some(a), Some(b)) => a == b || (a - b).abs() <= f64::EPSILON * a.abs().max(b.abs()),
            _ => a.to_string() == b.to_string(),
        },
        (Value::String(a), serde_json::Value::String(b)) => a == b,
        (Value::Array(a), serde_json::Value::Array(b)) => {
            a.len() == b.len() && a.iter().zip(b).all(|(a, b)| same_as_serde(a, b))
        }
        (Value::Object(a), serde_json::Value::Object(b)) => {
            a.len() == b.len()
                && a.iter()
                    .all(|(k, v)| b.get(k).is_some_and(|w| same_as_serde(v, w)))
        }
        _ => false,
    }
}

#[test]
fn json_test_suite_parsing() {
    let Some(dir) = data_dir("jsontestsuite") else {
        return;
    };
    let (mut pass, mut fail, mut implementation) = (0, Vec::new(), Vec::new());
    for (name, bytes) in cases(&dir.join("test_parsing")) {
        let read = catch_unwind(AssertUnwindSafe(|| Value::parse_bytes(&bytes)));
        let Ok(read) = read else {
            fail.push(format!("{name}: panicked"));
            continue;
        };
        match (name.as_bytes()[0], read) {
            (b'y', Ok(value)) => match serde_json::from_slice::<serde_json::Value>(&bytes) {
                Ok(theirs) if !same_as_serde(&value, &theirs) => fail.push(format!(
                    "{name}: read as {value}, serde_json reads {theirs}"
                )),
                _ => pass += 1,
            },
            (b'y', Err(e)) => fail.push(format!("{name}: refused valid JSON: {e}")),
            (b'n', Ok(value)) => {
                let shown: String = value.to_string().chars().take(60).collect();
                fail.push(format!("{name}: accepted invalid JSON as {shown}"))
            }
            (b'n', Err(_)) => pass += 1,
            (_, read) => implementation.push(format!(
                "{name}: {}",
                match read {
                    Ok(_) => "accepted".to_string(),
                    Err(e) => format!("refused ({e})"),
                }
            )),
        }
    }
    println!(
        "JSONTestSuite test_parsing: {pass} passed, {} failed",
        fail.len()
    );
    println!(
        "  implementation-defined (i_), no panic: {}",
        implementation.len()
    );
    if std::env::var_os("WAFI_VERBOSE").is_some() {
        for line in &implementation {
            println!("    {line}");
        }
    }
    for line in &fail {
        println!("  FAIL {line}");
    }
    assert!(fail.is_empty(), "{} JSONTestSuite failures", fail.len());
}

#[test]
fn json_test_suite_transform() {
    let Some(dir) = data_dir("jsontestsuite") else {
        return;
    };
    let mut panics = Vec::new();
    let verbose = std::env::var_os("WAFI_VERBOSE").is_some();
    for (name, bytes) in cases(&dir.join("test_transform")) {
        match catch_unwind(AssertUnwindSafe(|| Value::parse_bytes(&bytes))) {
            Err(_) => panics.push(name),
            Ok(read) if verbose => match read {
                Ok(value) => println!("  {name}: {value}"),
                Err(e) => println!("  {name}: refused ({e})"),
            },
            Ok(_) => {}
        }
    }
    assert!(panics.is_empty(), "panicked: {panics:?}");
}

/// Nesting far past the limit, of every container and mixed, as one
/// request body could carry it: refused, not a stack overflow.
#[test]
fn deep_nesting_is_refused() {
    for (open, close) in [("[", "]"), ("{\"a\":", "}"), ("[{\"a\":", "}]")] {
        for depth in [128, 1_000, 100_000] {
            let text = format!("{}1{}", open.repeat(depth), close.repeat(depth));
            assert!(Value::parse(&text).is_err(), "{open} x {depth} accepted");
            // Unclosed too.
            assert!(Value::parse(&open.repeat(depth)).is_err());
        }
    }
    // 127 levels are read, as serde_json reads them.
    let ok = format!("{}1{}", "[".repeat(127), "]".repeat(127));
    assert!(Value::parse(&ok).is_ok(), "127 levels refused");
}
