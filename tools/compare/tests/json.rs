//! wafi-core's JSON reader (`json_schema::Value::parse`, which reads
//! request bodies for schema validation) against `serde_json` 1.0.157:
//! generated documents (numbers of every shape, escapes, surrogate pairs,
//! whitespace, nesting at the limit), and the same with random edits,
//! where both must read the same value or both refuse.
//!
//! Deliberate differences (README.md): ours keeps numbers exactly as
//! written; `serde_json` reads them into `f64` (or `i64`/`u64`), so
//! numbers are compared as `serde_json` holds them (ours rounded the same
//! way), and numbers beyond `f64`'s range (`1e400`), which `serde_json`
//! refuses, ours reads.

use serde_json::Value as Serde;
use wafi_compare::diff::json::{agrees, compare as compare_text, out_of_range};
use wafi_compare::{self as compare, Rng, each};
use wafi_core::json_schema::Value;

/// A JSON number literal: valid ones of every shape, and some that are
/// not (leading zeros, a bare dot, a lone sign, hex).
fn number(rng: &mut Rng) -> String {
    let digits = |rng: &mut Rng, n: usize| -> String {
        (0..n).map(|_| char::from(b'0' + rng.u8(0..10))).collect()
    };
    let mut s = String::new();
    if rng.bool() {
        s.push('-');
    }
    match rng.u8(..10) {
        0 => s.push('0'),
        1 => s.push_str(&format!("0{}", {
            let n = rng.usize(1..3);
            digits(rng, n)
        })), // invalid
        2 => {
            // Long: past 18 digits, past u64 and i64.
            s.push(char::from(b'1' + rng.u8(0..9)));
            s.push_str(&{
                let n = rng.usize(15..40);
                digits(rng, n)
            });
        }
        _ => {
            s.push(char::from(b'1' + rng.u8(0..9)));
            s.push_str(&{
                let n = rng.usize(0..20);
                digits(rng, n)
            });
        }
    }
    if s.ends_with('-') {
        s.push('7');
    }
    if rng.u8(..3) == 0 {
        s.push('.');
        s.push_str(&{
            let n = rng.usize(0..25);
            digits(rng, n)
        }); // none: invalid
    }
    if rng.u8(..3) == 0 {
        s.push(['e', 'E'][rng.usize(..2)]);
        if rng.bool() {
            s.push(['+', '-'][rng.usize(..2)]);
        }
        s.push_str(&rng.u32(0..400).to_string()[..]);
    }
    if rng.u8(..30) == 0 {
        s = [
            "-", ".5", "1.", "+1", "0x1F", "Infinity", "NaN", "1e", "1e+", "--1", "-0", "0e0",
            "1E400", "-1e-400",
        ][rng.usize(..14)]
        .to_string();
    }
    s
}

/// A JSON string literal: plain text, escapes of each kind, `\u`
/// escapes of every code unit (surrogate pairs, lone halves), raw control
/// characters (invalid), stray backslashes.
fn string(rng: &mut Rng) -> String {
    let mut s = String::from("\"");
    for _ in 0..rng.usize(0..10) {
        match rng.u8(..10) {
            0 => s.push_str(
                ["\\n", "\\\"", "\\\\", "\\/", "\\b", "\\f", "\\r", "\\t"][rng.usize(..8)],
            ),
            1 => s.push_str(&format!("\\u{:04x}", rng.u16(..))),
            2 => s.push_str(&format!(
                "\\u{:04X}\\u{:04x}",
                rng.u16(0xd800..0xdc00),
                rng.u16(0xdc00..0xe000)
            )),
            3 if rng.u8(..4) == 0 => s.push(char::from(rng.u8(0..0x20))),
            4 if rng.u8(..4) == 0 => {
                s.push_str(["\\", "\\x41", "\\u12", "\\U0041", "\\'"][rng.usize(..5)])
            }
            _ => {
                let n = rng.usize(0..5);
                let t = compare::text(rng, n);
                s.push_str(
                    &t.replace(['"', '\\'], "")
                        .replace(|c: char| (c as u32) < 0x20, ""),
                );
            }
        }
    }
    s.push('"');
    s
}

fn space(rng: &mut Rng) -> &'static str {
    match rng.u8(..6) {
        0 => " ",
        1 => "\n\t ",
        2 if rng.u8(..10) == 0 => "\u{a0}", // not JSON whitespace
        2 if rng.u8(..10) == 0 => "\x0c",   // not JSON whitespace either
        _ => "",
    }
}

/// A document `depth` levels deep at most.
fn document(rng: &mut Rng, depth: usize, out: &mut String) {
    out.push_str(space(rng));
    match rng.u8(..if depth == 0 { 6 } else { 9 }) {
        0 => {
            let words = if rng.u8(..20) == 0 { 5 } else { 3 };
            out.push_str(["null", "true", "false", "nul", "True"][rng.usize(..words)])
        }
        1 | 2 => out.push_str(&number(rng)),
        3..=5 => out.push_str(&string(rng)),
        6 | 7 => {
            out.push('[');
            let n = rng.usize(0..5);
            for i in 0..n {
                if i > 0 {
                    out.push(',');
                }
                document(rng, depth - 1, out);
            }
            if n > 0 && rng.u8(..40) == 0 {
                out.push(','); // trailing comma: invalid
            }
            out.push(']');
        }
        _ => {
            out.push('{');
            let n = rng.usize(0..5);
            for i in 0..n {
                if i > 0 {
                    out.push(',');
                }
                out.push_str(space(rng));
                // Keys repeat now and then (the last one counts).
                let key = match rng.u8(..4) {
                    0 => "\"k\"".to_string(),
                    _ => string(rng),
                };
                out.push_str(&key);
                out.push_str(space(rng));
                out.push(':');
                document(rng, depth - 1, out);
            }
            out.push('}');
        }
    }
    out.push_str(space(rng));
}

#[test]
fn generated_documents_agree() {
    each(
        "json documents",
        150_000,
        |rng, _| {
            let mut out = String::new();
            document(rng, 4, &mut out);
            out.into_bytes()
        },
        |text| compare_text(text),
    );
}

#[test]
fn edited_documents_agree() {
    each(
        "json edits",
        150_000,
        |rng, _| {
            let v = {
                let mut out = String::new();
                document(rng, 4, &mut out);
                out
            };
            compare::mutate(
                rng,
                v.as_bytes(),
                b"{}[],:\"\\0123456789.eE+-tfn \n\xff\xc3",
            )
        },
        |text| compare_text(text),
    );
}

/// Nesting up to the limit both have (128) and past it, in arrays and
/// objects.
#[test]
fn nesting_limit_agrees() {
    for depth in [1, 100, 126, 127, 128, 129, 130, 1000, 100_000] {
        for (open, close) in [("[", "]"), ("{\"a\":", "}")] {
            let text = format!("{}1{}", open.repeat(depth), close.repeat(depth));
            let ours = Value::parse(&text).is_ok();
            let theirs = serde_json::from_str::<Serde>(&text).is_ok();
            // Ours takes 128 levels, serde_json 127 (README.md).
            let theirs = theirs || depth == 128;
            assert_eq!(ours, theirs, "{open} x {depth}");
        }
    }
}

/// Numbers ours reads round-trip through their text, exactly.
#[test]
fn numbers_round_trip() {
    each(
        "json numbers",
        200_000,
        |rng, _| number(rng),
        |text| {
            let Some(n) = wafi_core::json_schema::Number::parse(text) else {
                return match serde_json::from_str::<Serde>(text) {
                    Ok(Serde::Number(_)) => Err("serde_json reads it".into()),
                    _ => Ok(()),
                };
            };
            let again = wafi_core::json_schema::Number::parse(&n.to_string());
            if again.as_ref() != Some(&n) {
                return Err(format!("{n} read back as {again:?}"));
            }
            match serde_json::from_str::<Serde>(text) {
                Ok(Serde::Number(s)) => agrees(&Value::Number(n), &Serde::Number(s)),
                Ok(other) => Err(format!("serde_json read {other}")),
                Err(_) if out_of_range(text) => Ok(()),
                Err(e) => Err(format!("serde_json refuses it: {e}")),
            }
        },
    );
}
