//! JSON documents (wafi-core's `json_schema::Value::parse_bytes`, which
//! reads request bodies). No panic; nesting within 128; and what it
//! reads, written again, reads back the same.
#![no_main]

use libfuzzer_sys::fuzz_target;
use wafi_core::json_schema::Value;

fn depth(v: &Value) -> usize {
    match v {
        Value::Array(a) => 1 + a.iter().map(depth).max().unwrap_or(0),
        Value::Object(o) => 1 + o.values().map(depth).max().unwrap_or(0),
        _ => 1,
    }
}

fuzz_target!(|data: &[u8]| {
    let Ok(value) = Value::parse_bytes(data) else {
        return;
    };
    assert!(depth(&value) <= 129);
    let text = value.to_string();
    assert_eq!(Value::parse(&text).as_ref(), Ok(&value), "{text}");
});
