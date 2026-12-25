//! wafi-core's JSON reader (`json_schema::Value::parse`) against
//! `serde_json` 1.0.157: the comparison tests/json.rs and the
//! differential fuzz target make.
//!
//! Deliberate differences (README.md): ours keeps numbers exactly as
//! written; `serde_json` reads them into `f64` (or `i64`/`u64`), so
//! numbers are compared as `serde_json` holds them (ours rounded the same
//! way), and numbers beyond `f64`'s range (`1e400`), which `serde_json`
//! refuses, ours reads; ours reads 128 levels of nesting, `serde_json`
//! 127.

use serde_json::Value as Serde;
use wafi_core::json_schema::Value;

/// Whether ours holds what serde_json holds, numbers as serde_json holds
/// them.
pub fn agrees(ours: &Value, theirs: &Serde) -> Result<(), String> {
    match (ours, theirs) {
        (Value::Null, Serde::Null) => Ok(()),
        (Value::Bool(a), Serde::Bool(b)) if a == b => Ok(()),
        (Value::String(a), Serde::String(b)) if a == b => Ok(()),
        (Value::Number(a), Serde::Number(b)) => {
            let ok = match (b.as_i64(), b.as_u64(), b.as_f64()) {
                (Some(i), _, _) => a.as_i64() == Some(i),
                (_, Some(u), _) => a.as_u64() == Some(u),
                (_, _, Some(f)) => a.as_f64() == Some(f),
                _ => false,
            };
            if ok {
                Ok(())
            } else {
                Err(format!("number: ours {a}, theirs {b}"))
            }
        }
        (Value::Array(a), Serde::Array(b)) if a.len() == b.len() => {
            a.iter().zip(b).try_for_each(|(a, b)| agrees(a, b))
        }
        (Value::Object(a), Serde::Object(b)) if a.len() == b.len() => {
            for (k, v) in b {
                let mine = a.get(k).ok_or_else(|| format!("key {k:?} missing"))?;
                agrees(mine, v)?;
            }
            Ok(())
        }
        _ => Err(format!("ours {ours}, theirs {theirs}")),
    }
}

/// Out of `f64`'s range (`serde_json` refuses; ours reads, by design).
pub fn out_of_range(text: &str) -> bool {
    text.split(|c: char| !(c.is_ascii_digit() || "+-.eE".contains(c)))
        .any(|n| n.parse::<f64>().is_ok_and(f64::is_infinite))
}

/// One document: the same value, or both refusing, or a difference
/// above.
pub fn compare(text: &[u8]) -> Result<(), String> {
    let ours = Value::parse_bytes(text);
    let theirs = serde_json::from_slice::<Serde>(text);
    match (&ours, &theirs) {
        (Ok(a), Ok(b)) => agrees(a, b),
        (Err(_), Err(_)) => Ok(()),
        (Ok(_), Err(_)) if out_of_range(&String::from_utf8_lossy(text)) => Ok(()),
        // 128 levels: ours only (above).
        (Ok(_), Err(e)) if e.to_string().contains("recursion limit") => Ok(()),
        _ => Err(format!(
            "ours {:?}, theirs {:?}",
            ours.as_ref().err(),
            theirs.as_ref().err()
        )),
    }
}
