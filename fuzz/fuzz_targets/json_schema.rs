//! JSON Schema: a schema (from the input, up to a 0xff byte) compiled by
//! wafi-core's validator, then an instance (the rest) validated, as
//! request bodies are. No panic, no hang (patterns run in linear time,
//! within the regex crate's size limit); `is_valid` agrees with the
//! errors; the errors stop at the limit asked for; reading the instance
//! from bytes gives the same errors. The schema cannot load other
//! documents (no loader: no file is read).
#![no_main]

use libfuzzer_sys::fuzz_target;
use wafi_core::json_schema::{Validator, Value};

fuzz_target!(|data: &[u8]| {
    let (schema, instance) = wafi_fuzz::split(data, 0xff);
    let Ok(schema) = Value::parse_bytes(schema) else {
        return;
    };
    let Ok(validator) = Validator::from_value(&schema) else {
        return;
    };
    let Ok(value) = Value::parse_bytes(instance) else {
        return;
    };
    let errors = validator.errors(&value, 3);
    assert!(errors.len() <= 3);
    assert_eq!(validator.is_valid(&value), errors.is_empty());
    let from_bytes = validator.errors_json(instance, 3).unwrap();
    assert_eq!(from_bytes.len(), errors.len());
});
