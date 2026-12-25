//! `t:htmlEntityDecode` (wafi-modsec, ModSecurity v3's decoding). No
//! panic; its promise that a value it says it leaves unchanged is left
//! unchanged.
#![no_main]

use libfuzzer_sys::fuzz_target;
use wafi_modsec::transformations::{HtmlEntityDecode, Transformation};

fuzz_target!(|data: &[u8]| {
    let Some(s) = wafi_fuzz::text(data) else {
        return;
    };
    let out = HtmlEntityDecode.transform(s);
    if HtmlEntityDecode.leaves_unchanged(s) {
        assert_eq!(out, s);
    }
});
