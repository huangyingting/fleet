//! wafi-core's JSON Schema validator (`json_schema::Validator`, which
//! validates request bodies against OpenAPI and policy schemas) against
//! `jsonschema` 0.67.0 as the gateway built it (`validator_for`, formats
//! as each draft has them):
//!
//! - every schema of the JSON Schema Test Suite (`WAFI_TEST_JSON_SCHEMA`
//!   names its `validation` directory; skipped without), with the suite's
//!   instances and random edits of them;
//! - random schemas from the keywords' vocabulary, with random instances.
//!
//! Valid or not must agree. Where `jsonschema` fails the suite itself
//! (ours passes it: the gated test in json_schema/mod.rs), the suite
//! decides, not `jsonschema`; those cases are counted, not failed.
//!
//! Deliberate differences (README.md): `pattern` and `patternProperties`
//! run on the `regex` crate (linear time, no lookaround or back
//! references: such schemas fail to compile in ours, `jsonschema`
//! compiles them with `fancy-regex`); numbers are compared exactly as
//! written (`jsonschema` reads them into `f64`), so `multipleOf` and the
//! bounds differ past `f64`'s precision; ours asserts every format it
//! knows in every draft that asserts formats (4 to 7), where `jsonschema`
//! passes formats a draft does not define (`uuid` and `duration` before
//! 2019-09, `json-pointer` and `uri-reference` in draft 4, `date`, `time`,
//! `regex`, `iri`, `idn-*` before draft 7; reported for review).

use serde_json::{Value, json};
use wafi_compare::{self as compare, Rng, each};
use wafi_core::json_schema::{Validator, Value as Ours};

struct Pair {
    ours: Validator,
    theirs: jsonschema::Validator,
    /// Whether the schema uses a format `jsonschema` checked laxly.
    lax_formats: bool,
}

fn compile(schema: &Value) -> Option<Pair> {
    let ours = Validator::new(schema).ok();
    let theirs = jsonschema::validator_for(schema).ok();
    let text = schema.to_string();
    Some(Pair {
        ours: ours?,
        theirs: theirs?,
        lax_formats: text.contains("\"idn-hostname\"") || text.contains("\"idn-email\""),
    })
}

/// Numbers `f64` cannot hold exactly (where the two may differ by design).
fn imprecise(v: &Value) -> bool {
    match v {
        Value::Number(n) => {
            n.as_i64().is_none() && n.as_u64().is_none() && {
                let f = n.as_f64().unwrap_or(0.0);
                f.abs() > 9e15 || (f != 0.0 && f.abs() < 1e-300) || f.to_string().len() > 15
            }
        }
        Value::Array(a) => a.iter().any(imprecise),
        Value::Object(o) => o.values().any(imprecise),
        _ => false,
    }
}

/// An instance near `v`: an edit of one of its parts.
fn edit(rng: &mut Rng, v: &Value, depth: usize) -> Value {
    if depth > 0 && rng.bool() {
        match v {
            Value::Array(a) if !a.is_empty() => {
                let mut a = a.clone();
                let i = rng.usize(..a.len());
                a[i] = edit(rng, &a[i], depth - 1);
                return Value::Array(a);
            }
            Value::Object(o) if !o.is_empty() => {
                let mut o = o.clone();
                let k = o.keys().nth(rng.usize(..o.len())).unwrap().clone();
                let next = edit(rng, &o[&k], depth - 1);
                o.insert(k, next);
                return Value::Object(o);
            }
            _ => {}
        }
    }
    match rng.u8(..12) {
        0 => Value::Null,
        1 => json!(rng.bool()),
        2 => json!(rng.i64(-3..20)),
        3 => json!(rng.f64() * 10.0 - 2.0),
        4 => json!(
            [
                "",
                "a",
                "abc",
                "2020-01-01",
                "foo@example.com",
                "1.2.3.4",
                "::1",
                "xxxxxxxxxx",
                "é",
                "123"
            ][rng.usize(..10)]
        ),
        5 => json!([]),
        6 => json!({}),
        7 => match v {
            Value::Array(a) => {
                let mut a = a.clone();
                a.push(edit(rng, &Value::Null, 0));
                Value::Array(a)
            }
            Value::Object(o) => {
                let mut o = o.clone();
                o.insert(
                    ["foo", "bar", "a", "", "extra"][rng.usize(..5)].into(),
                    edit(rng, &Value::Null, 0),
                );
                Value::Object(o)
            }
            _ => json!([v.clone()]),
        },
        8 => match v {
            Value::Array(a) if !a.is_empty() => {
                let mut a = a.clone();
                a.pop();
                Value::Array(a)
            }
            Value::Object(o) if !o.is_empty() => {
                let mut o = o.clone();
                let k = o.keys().next().unwrap().clone();
                o.remove(&k);
                Value::Object(o)
            }
            _ => json!({"a": v.clone()}),
        },
        9 => match v {
            Value::Number(n) => json!(n.as_f64().unwrap_or(0.0) + 1.0),
            Value::String(s) => json!(format!("{s}x")),
            _ => v.clone(),
        },
        _ => v.clone(),
    }
}

fn agree(pair: &Pair, instance: &Value) -> Result<(), String> {
    let ours = pair.ours.is_valid(&Ours::from(instance));
    let theirs = pair.theirs.is_valid(instance);
    // jsonschema's `idn-hostname` and `idn-email` took almost any text
    // (tests/unicode.rs; README.md): ours refusing where it took is no
    // difference to fail on.
    if !ours && theirs && pair.lax_formats {
        return Ok(());
    }
    if ours != theirs && !imprecise(instance) {
        return Err(format!("{instance}: ours {ours}, theirs {theirs}"));
    }
    // The error list says the same as the verdict.
    let errors = pair.ours.errors(&Ours::from(instance), 3);
    if errors.is_empty() != ours {
        return Err(format!(
            "{instance}: is_valid {ours} but {} errors",
            errors.len()
        ));
    }
    Ok(())
}

/// The suite's cases: (draft URI, schema, instances, whether `jsonschema`
/// gets every one of the suite's instances right).
fn suite() -> Vec<(Value, Vec<Value>, bool)> {
    let Some(dir) = compare::data_dir("WAFI_TEST_JSON_SCHEMA") else {
        return Vec::new();
    };
    let mut out = Vec::new();
    // A case's `compatibility` (`"6"`, `"<=7"`, `"=2019"`, ...) against a
    // draft, as the suite's README has it.
    let compatible = |rule: Option<&str>, version: u32| -> bool {
        let Some(rule) = rule else { return true };
        rule.split(',').all(|c| {
            if let Some(n) = c.strip_prefix("<=") {
                version <= n.parse().unwrap()
            } else if let Some(n) = c.strip_prefix('=') {
                version == n.parse::<u32>().unwrap()
            } else {
                version >= c.parse().unwrap()
            }
        })
    };
    for (version, uri) in [
        (4, "http://json-schema.org/draft-04/schema#"),
        (6, "http://json-schema.org/draft-06/schema#"),
        (7, "http://json-schema.org/draft-07/schema#"),
        (2019, "https://json-schema.org/draft/2019-09/schema"),
        (2020, "https://json-schema.org/draft/2020-12/schema"),
    ] {
        let Ok(files) = std::fs::read_dir(dir.join("tests")) else {
            continue;
        };
        let mut files: Vec<_> = files.flatten().map(|f| f.path()).collect();
        files.sort();
        for path in files
            .iter()
            .filter(|p| p.extension().is_some_and(|e| e == "json"))
        {
            let doc: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
            for case in doc["tests"].as_array().into_iter().flatten() {
                if !compatible(case["compatibility"].as_str(), version) {
                    continue;
                }
                let mut schema = case["schema"].clone();
                if let Some(o) = schema.as_object_mut() {
                    o.entry("$schema").or_insert(json!(uri));
                }
                if case.get("externalSchemas").is_some() {
                    continue;
                }
                let tests = case["tests"].as_array().unwrap();
                let instances: Vec<Value> = tests.iter().map(|t| t["data"].clone()).collect();
                let theirs_right = jsonschema::validator_for(&schema).is_ok_and(|v| {
                    tests
                        .iter()
                        .all(|t| v.is_valid(&t["data"]) == t["valid"].as_bool().unwrap())
                });
                out.push((schema, instances, theirs_right));
            }
        }
    }
    out
}

#[test]
fn suite_schemas_agree() {
    let cases = suite();
    if cases.is_empty() {
        eprintln!("WAFI_TEST_JSON_SCHEMA not set; skipping");
        return;
    }
    let (mut compared, mut theirs_wrong, mut not_compiled) = (0, 0, 0);
    let mut rng = compare::rng("schema suite");
    let mut failures = Vec::new();
    for (schema, instances, theirs_right) in &cases {
        if !theirs_right {
            theirs_wrong += 1;
            continue;
        }
        let Some(pair) = compile(schema) else {
            not_compiled += 1;
            continue;
        };
        compared += 1;
        for instance in instances {
            for _ in 0..compare::iterations(20) {
                let edited = edit(&mut rng, instance, 3);
                if let Err(e) = agree(&pair, &edited) {
                    failures.push(format!("{schema}\n  {e}"));
                }
            }
        }
    }
    eprintln!(
        "schema suite: {compared} schemas compared, {theirs_wrong} where jsonschema fails the suite, {not_compiled} not compiled by both"
    );
    failures.sort();
    failures.dedup();
    assert!(
        failures.is_empty(),
        "{} disagreements:\n{}",
        failures.len(),
        failures[..failures.len().min(20)].join("\n")
    );
}

/// A random schema of `depth` levels at most.
fn schema(rng: &mut Rng, depth: usize) -> Value {
    if rng.u8(..10) == 0 {
        return json!(rng.bool());
    }
    let mut s = serde_json::Map::new();
    for _ in 0..rng.usize(1..4) {
        let sub = |rng: &mut Rng| {
            if depth == 0 {
                json!({})
            } else {
                schema(rng, depth - 1)
            }
        };
        let (k, v) = match rng.u8(..22) {
            0 => (
                "type",
                json!(
                    [
                        "null", "boolean", "integer", "number", "string", "array", "object"
                    ][rng.usize(..7)]
                ),
            ),
            1 => ("type", json!(["string", "null"])),
            2 => ("minimum", json!(rng.i64(-5..5))),
            3 => ("exclusiveMaximum", json!(rng.f64() * 10.0)),
            4 => (
                "multipleOf",
                [json!(0.5), json!(2), json!(3), json!(0.1), json!(1e-3)][rng.usize(..5)].clone(),
            ),
            5 => ("minLength", json!(rng.u8(0..4))),
            6 => ("maxLength", json!(rng.u8(0..4))),
            7 => (
                "pattern",
                json!(["^a", "b$", "[0-9]+", "^\\p{L}+$", "é", "^.{2,3}$"][rng.usize(..6)]),
            ),
            8 => (
                "format",
                json!(
                    [
                        "date",
                        "date-time",
                        "email",
                        "ipv4",
                        "ipv6",
                        "uri",
                        "uuid",
                        "hostname",
                        "regex",
                        "duration",
                        "json-pointer"
                    ][rng.usize(..11)]
                ),
            ),
            9 => ("items", sub(rng)),
            10 => ("minItems", json!(rng.u8(0..3))),
            11 => ("uniqueItems", json!(true)),
            12 => ("contains", sub(rng)),
            13 => ("properties", json!({"a": sub(rng), "foo": sub(rng)})),
            14 => ("required", json!(["a"])),
            15 => ("additionalProperties", sub(rng)),
            16 => ("patternProperties", json!({"^f": sub(rng)})),
            17 => ("anyOf", json!([sub(rng), sub(rng)])),
            18 => ("oneOf", json!([sub(rng), sub(rng)])),
            19 => ("not", sub(rng)),
            20 => ("enum", json!([1, "a", null, [1], {"a": 1}])),
            _ => (
                "const",
                [json!(0), json!(1.0), json!("a"), json!({"a": [1]})][rng.usize(..4)].clone(),
            ),
        };
        s.insert(k.into(), v);
    }
    Value::Object(s)
}

/// Whether `schema` has a `format` its draft does not define (above).
fn format_before_its_draft(schema: &Value) -> bool {
    let draft = schema["$schema"].as_str().unwrap_or_default();
    let defined: &[&str] = if draft.contains("draft-04") {
        &["date-time", "email", "hostname", "ipv4", "ipv6", "uri"]
    } else if draft.contains("draft-06") {
        &[
            "date-time",
            "email",
            "hostname",
            "ipv4",
            "ipv6",
            "uri",
            "uri-reference",
            "uri-template",
            "json-pointer",
        ]
    } else if draft.contains("draft-07") {
        &[
            "date-time",
            "email",
            "hostname",
            "ipv4",
            "ipv6",
            "uri",
            "uri-reference",
            "uri-template",
            "json-pointer",
            "date",
            "time",
            "idn-email",
            "idn-hostname",
            "iri",
            "iri-reference",
            "relative-json-pointer",
            "regex",
        ]
    } else {
        return false;
    };
    let text = schema.to_string();
    text.split("\"format\":\"")
        .skip(1)
        .any(|rest| !defined.contains(&&rest[..rest.find('"').unwrap_or(0)]))
}

#[test]
fn random_schemas_agree() {
    each(
        "random schemas",
        20_000,
        |rng, _| {
            let uri = [
                "http://json-schema.org/draft-07/schema#",
                "https://json-schema.org/draft/2020-12/schema",
                "http://json-schema.org/draft-04/schema#",
            ][rng.usize(..3)];
            let mut s = schema(rng, 2);
            if let Some(o) = s.as_object_mut() {
                o.insert("$schema".into(), json!(uri));
            }
            let seeds = [
                json!(null),
                json!(1),
                json!("a"),
                json!([1, "a"]),
                json!({"a": 1, "foo": "x"}),
                json!(2.5),
            ];
            let instances: Vec<Value> = (0..8)
                .map(|_| {
                    let seed = &seeds[rng.usize(..seeds.len())];
                    edit(rng, seed, 2)
                })
                .collect();
            (s, instances)
        },
        |(s, instances)| {
            let Some(pair) = compile(s) else {
                return Ok(());
            };
            // Formats asserted before their draft defines them (above).
            if format_before_its_draft(s) {
                return Ok(());
            }
            instances.iter().try_for_each(|i| agree(&pair, i))
        },
    );
}
