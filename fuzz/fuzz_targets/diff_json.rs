//! Differential: wafi-core's JSON reader against serde_json 1.0.157, the comparison
//! tools/compare's tests make (tools/compare/src/diff, where its
//! deliberate differences are). A difference that is not one of those
//! panics, with what each side gave.
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Err(why) = wafi_compare::diff::json::compare(data) {
        panic!("{why}");
    }
});
