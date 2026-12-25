//! Limits of the JSON reader and the JSON Schema validator on request
//! bodies (both run on what clients send): nesting refused past 128,
//! work linear (or n log n) in the body for keys, long numbers, long
//! strings, unique items; and schemas' patterns bounded by the regex
//! crate's size limit. Time bounds are generous for a loaded CI runner,
//! far below what quadratic cases take.

use std::time::{Duration, Instant};

use serde_json::json;
use wafi_core::json_schema::{Validator, Value};

fn bounded<T: Send + 'static>(limit: Duration, f: impl FnOnce() -> T + Send + 'static) -> T {
    // Unoptimized builds (cargo test) run far slower; a quadratic case
    // still takes far longer than this.
    let limit = if cfg!(debug_assertions) {
        limit * 20
    } else {
        limit
    };
    let started = Instant::now();
    // tokio's workers' stack.
    let out = std::thread::Builder::new()
        .stack_size(2 << 20)
        .spawn(f)
        .unwrap()
        .join()
        .expect("panicked or overflowed its stack");
    assert!(
        started.elapsed() < limit,
        "took {:?} (limit {limit:?})",
        started.elapsed()
    );
    out
}

#[test]
fn nesting_is_bounded() {
    for n in [130usize, 10_000, 1_000_000] {
        let arrays = "[".repeat(n) + &"]".repeat(n);
        assert!(bounded(Duration::from_secs(2), move || Value::parse(
            &arrays
        )
        .is_err()));
        let objects = "{\"a\":".repeat(n) + "1" + &"}".repeat(n);
        assert!(bounded(Duration::from_secs(2), move || Value::parse(
            &objects
        )
        .is_err()));
    }
    assert!(Value::parse(&("[".repeat(100) + &"]".repeat(100))).is_ok());
}

#[test]
fn bodies_are_read_in_linear_time() {
    // 200,000 distinct keys; and 200,000 repeats of one (the last counts).
    let keys = format!(
        "{{{}}}",
        (0..200_000)
            .map(|i| format!("\"k{i}\":{i}"))
            .collect::<Vec<_>>()
            .join(",")
    );
    let v = bounded(Duration::from_secs(5), move || Value::parse(&keys).unwrap());
    assert_eq!(v.as_object().unwrap().len(), 200_000);
    let repeats = format!(
        "{{{}}}",
        (0..200_000)
            .map(|i| format!("\"k\":{i}"))
            .collect::<Vec<_>>()
            .join(",")
    );
    let v = bounded(Duration::from_secs(5), move || {
        Value::parse(&repeats).unwrap()
    });
    assert_eq!(v.get("k").unwrap().as_u64(), Some(199_999));
    // A number of a million digits, a string of 10 MB with escapes.
    let number = format!("1{}", "0".repeat(1_000_000));
    bounded(Duration::from_secs(5), move || {
        Value::parse(&number).unwrap()
    });
    let string = format!("\"{}\"", "a\\u00e9\\n".repeat(1_000_000));
    bounded(Duration::from_secs(5), move || {
        Value::parse(&string).unwrap()
    });
}

fn validator(schema: serde_json::Value) -> Validator {
    Validator::new(&schema).unwrap()
}

/// `uniqueItems` (naively quadratic in the items: 100,000 strings took a
/// minute, reported 2026-12-25).
#[test]
fn unique_items_take_bounded_time() {
    let v = validator(json!({"uniqueItems": true}));
    let distinct = Value::parse(&format!(
        "[{}]",
        (0..100_000)
            .map(|i| format!("\"s{i}\""))
            .collect::<Vec<_>>()
            .join(",")
    ))
    .unwrap();
    assert!(bounded(Duration::from_secs(5), move || v.is_valid(&distinct)));
    let v = validator(json!({"uniqueItems": true}));
    let objects = Value::parse(&format!(
        "[{}]",
        (0..50_000)
            .map(|i| format!("{{\"a\":[{i},{{\"b\":{i}}}]}}"))
            .collect::<Vec<_>>()
            .join(",")
    ))
    .unwrap();
    assert!(bounded(Duration::from_secs(5), move || v.is_valid(&objects)));
}

/// `multipleOf` of numbers with many digits.
#[test]
fn multiple_of_takes_bounded_time() {
    let v = validator(json!({"multipleOf": 0.0000001}));
    let n = Value::parse(&format!("{}.{}", "7".repeat(5000), "3".repeat(5000))).unwrap();
    bounded(Duration::from_secs(5), move || v.is_valid(&n));
}

/// A pattern on a megabyte string: linear (the regex crate), whatever
/// the pattern.
#[test]
fn patterns_take_linear_time() {
    let v = validator(json!({"pattern": "^(a+)+$"}));
    let s = Value::String(format!("{}!", "a".repeat(1 << 20)));
    assert!(!bounded(Duration::from_secs(5), move || v.is_valid(&s)));
}

/// Patterns the regex crate cannot hold within its size limit (1 MiB)
/// are refused when the schema is compiled, not built at any size.
#[test]
fn schema_patterns_are_size_limited() {
    for pattern in [
        "a{1000}{1000}",
        "(\\w{1000}){1000}",
        "[\\p{L}\\p{N}]{100000}",
    ] {
        let started = Instant::now();
        assert!(
            Validator::new(&json!({"pattern": pattern})).is_err(),
            "{pattern}"
        );
        assert!(
            Validator::new(&json!({"patternProperties": {pattern: {}}})).is_err(),
            "{pattern}"
        );
        assert!(started.elapsed() < Duration::from_secs(5), "{pattern}");
    }
    // Lookaround and back references (the regex crate runs neither):
    // refused, not run some other way.
    for pattern in ["(?=a)", "(a)\\1"] {
        assert!(
            Validator::new(&json!({"pattern": pattern})).is_err(),
            "{pattern}"
        );
    }
}

/// Formats checked on request strings: `regex` (ECMA-262 syntax, its
/// nesting bounded) and `idn-hostname` (Punycode labels of any length),
/// which overflowed the stack and took quadratic time (both reported
/// 2026-12-25 and fixed).
#[test]
fn format_checks_on_hostile_strings() {
    let v =
        validator(json!({"$schema": "http://json-schema.org/draft-07/schema#", "format": "regex"}));
    let nested = Value::String("(".repeat(100_000) + &")".repeat(100_000));
    assert!(!bounded(Duration::from_secs(5), move || v.is_valid(&nested)));
    let v = validator(
        json!({"$schema": "http://json-schema.org/draft-07/schema#", "format": "idn-hostname"}),
    );
    let long = Value::String(format!("xn--ca{}.example", "a".repeat(200_000)));
    assert!(!bounded(Duration::from_secs(5), move || v.is_valid(&long)));
    let v = validator(
        json!({"$schema": "http://json-schema.org/draft-07/schema#", "format": "idn-email"}),
    );
    let long = Value::String(format!("user@xn--ca{}.example", "a".repeat(200_000)));
    assert!(!bounded(Duration::from_secs(5), move || v.is_valid(&long)));
}
