//! Differential: UTS #46 and Punycode against idna 1.1.0, the comparison
//! tools/compare's tests make (tools/compare/src/diff, where its
//! deliberate differences are). A difference that is not one of those
//! panics, with what each side gave.
#![no_main]

use libfuzzer_sys::fuzz_target;
use wafi_compare::diff::unicode;

fuzz_target!(|data: &[u8]| {
    let Some(text) = wafi_fuzz::text(data) else {
        return;
    };
    if let Err(why) = unicode::uts46(text).and_then(|()| unicode::punycode(text)) {
        panic!("{why}");
    }
});
