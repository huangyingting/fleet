//! Recursion in JSON Schema on what a client controls (instances nested
//! as deep as the reader allows, against recursive schemas) and on what
//! loading a schema meets (cyclic `$ref`s, schemas nested to the reader's
//! limit): all on a 2 MiB stack (tokio's) in release builds, none
//! overflowing it, none looping.

use std::time::{Duration, Instant};

use serde_json::json;
use wafi_core::json_schema::{Validator, Value};

fn on_small_stack<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> T {
    let limit = Duration::from_secs(if cfg!(debug_assertions) { 60 } else { 5 });
    let started = Instant::now();
    // (Unoptimised frames are many times larger: debug builds get 16 MiB.)
    let stack = if cfg!(debug_assertions) {
        16 << 20
    } else {
        2 << 20
    };
    let out = std::thread::Builder::new()
        .stack_size(stack)
        .spawn(f)
        .unwrap()
        .join()
        .expect("panicked or overflowed its stack");
    assert!(started.elapsed() < limit, "took {:?}", started.elapsed());
    out
}

/// Instances nested 128 deep (the reader's limit) through recursive
/// schemas of every applicator.
#[test]
fn deep_instances_against_recursive_schemas() {
    let schemas = [
        json!({"items": {"$ref": "#"}}),
        json!({"additionalProperties": {"$ref": "#"}, "items": {"$ref": "#"}}),
        json!({"anyOf": [{"type": "integer"}, {"items": {"$ref": "#"}}]}),
        json!({"oneOf": [{"type": "string"}, {"items": {"$ref": "#"}}]}),
        json!({"not": {"not": {"items": {"$ref": "#"}}}}),
        json!({"$schema": "https://json-schema.org/draft/2020-12/schema", "$dynamicAnchor": "n", "items": {"$dynamicRef": "#n"}, "unevaluatedItems": false}),
        json!({"$schema": "https://json-schema.org/draft/2020-12/schema", "properties": {"a": {"$ref": "#"}}, "unevaluatedProperties": false}),
        json!({"contains": {"$ref": "#"}, "minContains": 0}),
    ];
    for schema in schemas {
        for depth in [127usize, 128] {
            let arrays = "[".repeat(depth) + &"]".repeat(depth);
            let objects = "{\"a\":".repeat(depth) + "1" + &"}".repeat(depth);
            let schema = schema.clone();
            on_small_stack(move || {
                let v = Validator::new(&schema).unwrap();
                for text in [arrays, objects] {
                    if let Ok(instance) = Value::parse(&text) {
                        v.is_valid(&instance);
                        v.errors(&instance, 10);
                    }
                    let _ = v.errors_json(text.as_bytes(), 10);
                }
            });
        }
    }
}

/// `$ref` cycles that never reach a keyword: refused when compiled, or
/// validating in bounded time. (They looped forever or overflowed the
/// stack: reported 2026-12-25.)
#[test]
fn cyclic_refs_end() {
    for schema in [
        json!({"$ref": "#"}),
        json!({"$defs": {"a": {"$ref": "#/$defs/b"}, "b": {"$ref": "#/$defs/a"}}, "$ref": "#/$defs/a"}),
        json!({"definitions": {"a": {"$ref": "#/definitions/a"}}, "items": {"$ref": "#/definitions/a"}}),
        json!({"allOf": [{"$ref": "#"}]}),
        json!({"anyOf": [{"$ref": "#"}, {"type": "null"}]}),
        json!({"$schema": "https://json-schema.org/draft/2020-12/schema", "$dynamicAnchor": "x", "$dynamicRef": "#x"}),
    ] {
        on_small_stack(move || {
            if let Ok(v) = Validator::new(&schema) {
                v.is_valid(&Value::parse("[1, {\"a\": [2]}]").unwrap());
            }
        });
    }
}

/// Schemas nested as deep as the reader takes them, read from text.
#[test]
fn deep_schemas_compile_on_a_small_stack() {
    for (open, close) in [
        ("{\"items\":", "}"),
        ("{\"properties\":{\"a\":", "}}"),
        ("{\"anyOf\":[", "]}"),
        ("{\"not\":", "}"),
    ] {
        for depth in [60usize, 127, 1_000] {
            let text = open.repeat(depth) + "{}" + &close.repeat(depth);
            on_small_stack(move || {
                let loader = |_: &str| -> anyhow::Result<Value> { anyhow::bail!("no loading") };
                if let Ok(v) = Validator::from_text(&text, "json-schema:///s.json", &loader) {
                    v.is_valid(&Value::parse("[[[[1]]]]").unwrap());
                }
            });
        }
    }
}
