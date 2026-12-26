//! web-platform-tests' Base64 and `application/x-www-form-urlencoded`
//! cases against `wafi_common::base64` and `wafi_common::percent`.
//!
//! Data: `scripts/testdata/fetch.sh wpt`, read from `$WAFI_TEST_DATA/wpt`;
//! skipped when `WAFI_TEST_DATA` is unset.
//!
//! `base64.json` is the Infra Standard's forgiving-base64 decode; this
//! decoder is RFC 4648 strict (padding as the alphabet has it, no
//! whitespace, unused bits zero). Each case maps to what strict decoding
//! must do: input with whitespace or without its padding must be refused;
//! otherwise a case forgiving decoding refuses must be refused, and one it
//! accepts must decode to the same bytes when the input is the canonical
//! encoding of them, and be refused when it is not (unused bits set).
//!
//! `urlencoded-parser.any.js` is the URL Standard's
//! `application/x-www-form-urlencoded` parser, against `percent::parse_form`.

use std::path::PathBuf;

use wafi_common::{base64, percent};

fn data_dir() -> Option<PathBuf> {
    let Some(root) = std::env::var_os("WAFI_TEST_DATA") else {
        eprintln!("WAFI_TEST_DATA unset: skipping (see scripts/testdata/fetch.sh)");
        return None;
    };
    let dir = PathBuf::from(root).join("wpt");
    assert!(
        dir.is_dir(),
        "{} missing: run scripts/testdata/fetch.sh",
        dir.display()
    );
    Some(dir)
}

#[test]
fn wpt_forgiving_base64_as_strict() {
    let Some(dir) = data_dir() else { return };
    let cases: Vec<(String, Option<Vec<u8>>)> =
        serde_json::from_slice(&std::fs::read(dir.join("base64.json")).unwrap()).unwrap();
    let (mut passed, mut failed) = (0, Vec::new());
    for (input, forgiving) in &cases {
        let got = std::panic::catch_unwind(|| base64::decode(input));
        let Ok(got) = got else {
            failed.push(format!("{input:?}: panicked"));
            continue;
        };
        let got = got.ok();
        let strict_shape = !input.bytes().any(|b| b.is_ascii_whitespace()) && input.len() % 4 == 0;
        let want = match forgiving {
            Some(bytes) if strict_shape && base64::encode(bytes) == *input => Some(bytes.clone()),
            _ => None,
        };
        if got == want {
            passed += 1;
        } else {
            failed.push(format!(
                "{input:?}: {got:?}, expected {want:?} (forgiving: {forgiving:?})"
            ));
        }
    }
    println!(
        "WPT base64.json (strict reading): {passed} passed, {} failed",
        failed.len()
    );
    for line in &failed {
        println!("  FAIL {line}");
    }
    assert!(failed.is_empty());
}

/// A JS string literal's value from the quote at `at`, and where it ends.
fn js_string(c: &[char], at: usize) -> Option<(String, usize)> {
    let quote = c[at];
    let mut out = String::new();
    let mut i = at + 1;
    while i < c.len() {
        match c[i] {
            ch if ch == quote => return Some((out, i + 1)),
            '\\' => {
                let e = *c.get(i + 1)?;
                i += 2;
                match e {
                    'u' => {
                        let hex: String = c.get(i..i + 4)?.iter().collect();
                        out.push(char::from_u32(u32::from_str_radix(&hex, 16).ok()?)?);
                        i += 4;
                    }
                    'n' => out.push('\n'),
                    other => out.push(other),
                }
            }
            ch => {
                out.push(ch);
                i += 1;
            }
        }
    }
    None
}

/// The `{ "input": ..., "output": [[name, value], ...] }` entries.
fn urlencoded_cases(src: &str) -> Vec<(String, Vec<(String, String)>)> {
    let c: Vec<char> = src.chars().collect();
    let mut out = Vec::new();
    let mut i = 0;
    let key = |i: usize, k: &str| {
        k.chars()
            .enumerate()
            .all(|(n, ch)| c.get(i + n) == Some(&ch))
    };
    // Skip whitespace and the given punctuation.
    let skip = |mut i: usize, set: &str| {
        while i < c.len() && (c[i].is_whitespace() || set.contains(c[i])) {
            i += 1;
        }
        i
    };
    while i < c.len() {
        if key(i, "\"input\":") {
            let j = skip(i + "\"input\":".len(), "");
            let Some((input, j)) = js_string(&c, j) else {
                i += 1;
                continue;
            };
            let j = skip(j, ",");
            if !key(j, "\"output\":") {
                i += 1;
                continue;
            }
            let mut j = skip(j + "\"output\":".len(), "");
            if c.get(j) != Some(&'[') {
                i += 1;
                continue;
            }
            j = skip(j + 1, "");
            let mut pairs = Vec::new();
            while c.get(j) == Some(&'[') {
                let k = skip(j + 1, "");
                let Some((name, k)) = js_string(&c, k) else {
                    break;
                };
                let k = skip(k, ",");
                let Some((value, k)) = js_string(&c, k) else {
                    break;
                };
                pairs.push((name, value));
                j = skip(skip(k, "") + 1, ",");
            }
            out.push((input, pairs));
            i = j;
        } else {
            i += 1;
        }
    }
    out
}

#[test]
fn wpt_urlencoded_parser() {
    let Some(dir) = data_dir() else { return };
    let src = std::fs::read_to_string(dir.join("urlencoded-parser.any.js")).unwrap();
    let cases = urlencoded_cases(&src);
    assert!(cases.len() >= 30, "found {} cases", cases.len());
    let (mut passed, mut failed) = (0, Vec::new());
    for (input, expected) in &cases {
        let got = std::panic::catch_unwind(|| percent::parse_form(input.as_bytes()));
        match got {
            Ok(got) if got == *expected => passed += 1,
            Ok(got) => failed.push(format!("{input:?}: {got:?}, expected {expected:?}")),
            Err(_) => failed.push(format!("{input:?}: panicked")),
        }
    }
    println!(
        "WPT urlencoded-parser: {passed} passed, {} failed",
        failed.len()
    );
    for line in &failed {
        println!("  FAIL {line}");
    }
    assert!(failed.is_empty());
}
