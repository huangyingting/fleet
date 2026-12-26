//! Domain names (wafi-common's `idna`: UTS #46 ToASCII and ToUnicode,
//! IDNA2008 host names as JSON Schema's formats check them, Punycode).
//! No panic, no hang (labels of any length); ToASCII gives ASCII within
//! DNS's lengths and is idempotent; Punycode decodes what it encodes.
#![no_main]

use libfuzzer_sys::fuzz_target;
use wafi_common::idna::{self, Options, punycode};

fuzz_target!(|data: &[u8]| {
    let Some(s) = wafi_fuzz::text(data) else {
        return;
    };
    if let Ok(ascii) = idna::to_ascii(s, Options::default()) {
        assert!(ascii.is_ascii(), "{ascii:?}");
        assert!(ascii.trim_end_matches('.').len() <= 253, "{ascii:?}");
        assert_eq!(
            idna::to_ascii(&ascii, Options::default()).as_deref(),
            Ok(ascii.as_str())
        );
    }
    let _ = idna::to_unicode(s, Options::default());
    let lenient = Options {
        check_hyphens: false,
        check_bidi: false,
        check_joiners: false,
        use_std3_ascii_rules: false,
        verify_dns_length: false,
    };
    let _ = idna::to_ascii(s, lenient);
    let _ = (
        idna::idn_hostname(s),
        idna::hostname(s, true),
        idna::hostname(s, false),
    );
    if let Some(encoded) = punycode::encode(s) {
        assert!(encoded.is_ascii());
        assert_eq!(punycode::decode(&encoded).as_deref(), Some(s));
    }
    let _ = punycode::decode(s);
});
