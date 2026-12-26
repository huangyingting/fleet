//! YAML documents (wafi-common's `yaml::to_json`, which reads OpenAPI
//! descriptions). No panic; within the limits (nesting 128, a million
//! values with aliases expanded); and what it reads, written as JSON
//! (which is YAML), reads back the same.
#![no_main]

use libfuzzer_sys::fuzz_target;
use wafi_fuzz::{json_depth, json_nodes, text};

fuzz_target!(|data: &[u8]| {
    let Some(text) = text(data) else {
        return;
    };
    let Ok(value) = wafi_common::yaml::to_json(text) else {
        return;
    };
    assert!(
        json_depth(&value) <= 129,
        "nested {} deep",
        json_depth(&value)
    );
    assert!(json_nodes(&value) <= 1_000_000);
    let json = serde_json::to_string(&value).unwrap();
    match wafi_common::yaml::to_json(&json) {
        Ok(again) => assert_eq!(again, value, "{json}"),
        Err(e) => panic!("its JSON is refused: {e}: {json}"),
    }
});
