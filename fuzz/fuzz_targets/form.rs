//! Query strings and form bodies through serde (wafi_common::form): any
//! input reads, as pairs or a map, or fails, without a panic; pairs
//! written and read back are the same pairs.
#![no_main]

use std::collections::BTreeMap;

use libfuzzer_sys::fuzz_target;
use wafi_common::form;

fuzz_target!(|data: &[u8]| {
    let _ = form::from_bytes::<BTreeMap<String, String>>(data);
    if let Ok(pairs) = form::from_bytes::<Vec<(String, String)>>(data) {
        let written = form::to_string(&pairs).unwrap();
        let read: Vec<(String, String)> = form::from_str(&written).unwrap();
        assert_eq!(read, pairs);
    }
});
