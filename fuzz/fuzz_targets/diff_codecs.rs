//! Differential: Hexadecimal, Base64 and percent-encoding against hex 0.4.3, base64 0.22.1, percent-encoding 2.3.2 and form_urlencoded 1.2.3, the comparison
//! tools/compare's tests make (tools/compare/src/diff, where its
//! deliberate differences are). A difference that is not one of those
//! panics, with what each side gave.
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Err(why) = wafi_compare::diff::codec::all(data) {
        panic!("{why}");
    }
});
