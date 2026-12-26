//! HTTP dates (wafi-common's `httpdate`: IMF-fixdate, RFC 850, asctime),
//! as headers bring them. No panic; a date read, written as IMF-fixdate,
//! reads back the same.
#![no_main]

use libfuzzer_sys::fuzz_target;
use wafi_common::httpdate;

fuzz_target!(|data: &[u8]| {
    let Some(text) = wafi_fuzz::text(data) else {
        return;
    };
    if let Some(t) = httpdate::parse(text) {
        let written = httpdate::format(t);
        assert_eq!(httpdate::parse(&written), Some(t), "{written}");
    }
});
