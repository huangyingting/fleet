//! Differential: wafi_common::yaml against serde_yaml 0.9.34, the comparison
//! tools/compare's tests make (tools/compare/src/diff, where its
//! deliberate differences are). A difference that is not one of those
//! panics, with what each side gave.
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Some(text) = wafi_fuzz::text(data) else {
        return;
    };
    if let Err(why) = wafi_compare::diff::yaml::compare(text) {
        panic!("{why}");
    }
});
