//! ECMA-262 pattern syntax (wafi-common's `ecma_regex`, which JSON
//! Schema's `format: regex` runs on request strings). No panic, no stack
//! overflow (nesting is bounded), no hang; `is_valid` and `check` agree.
#![no_main]

use libfuzzer_sys::fuzz_target;
use wafi_common::ecma_regex;

fuzz_target!(|data: &[u8]| {
    let Some(pattern) = wafi_fuzz::text(data) else {
        return;
    };
    assert_eq!(
        ecma_regex::is_valid(pattern),
        ecma_regex::check(pattern).is_ok()
    );
});
