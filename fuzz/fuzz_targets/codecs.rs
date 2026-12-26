//! Hexadecimal, Base64 (both alphabets), percent-encoding and forms
//! (wafi-common's codecs, with their vector kernels at the CPU's level;
//! run.sh runs this target again at WAFI_SIMD=portable). Decoding any
//! input: no panic. Round trips: what is encoded decodes back; what
//! decodes, encodes back to the input (the decoders are strict: one
//! encoding each); percent-decoding never grows; a form value reads back.
#![no_main]

use libfuzzer_sys::fuzz_target;
use wafi_common::{base64, hex, percent};

fuzz_target!(|data: &[u8]| {
    assert_eq!(hex::decode(hex::encode(data)).unwrap(), data);
    assert_eq!(base64::decode(base64::encode(data)).unwrap(), data);
    assert_eq!(base64::decode_url(base64::encode_url(data)).unwrap(), data);
    if let Ok(d) = hex::decode(data) {
        assert_eq!(hex::encode(d).as_bytes(), data.to_ascii_lowercase());
    }
    if let Ok(d) = base64::decode(data) {
        assert_eq!(base64::encode(d).as_bytes(), data);
    }
    if let Ok(d) = base64::decode_url(data) {
        assert_eq!(base64::encode_url(d).as_bytes(), data);
    }
    assert!(percent::decode(data).len() <= data.len());
    let _ = percent::parse_form(data);
    let value = percent::form_value(data);
    let read = percent::parse_form(format!("k={value}").as_bytes());
    assert_eq!(
        read,
        [("k".to_string(), String::from_utf8_lossy(data).into_owned())]
    );
});
