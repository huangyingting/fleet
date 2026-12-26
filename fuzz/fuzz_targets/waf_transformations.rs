//! The WAF's transformation pipeline (wafi-modsec): a chain of
//! transformations chosen by the input's first bytes, applied to the
//! rest as a rule applies them. No panic; every transformation keeps its
//! promise that a value it says it leaves unchanged is left unchanged
//! (the pipeline skips it then); the pipeline gives what the
//! transformations give one after another.
#![no_main]

use libfuzzer_sys::fuzz_target;
use wafi_modsec::transformations::{TransformationPipeline, create_transformation};

const NAMES: &[&str] = &[
    "urlDecode",
    "urlDecodeUni",
    "base64Decode",
    "base64DecodeExt",
    "hexDecode",
    "htmlEntityDecode",
    "jsDecode",
    "cssDecode",
    "base64Encode",
    "hexEncode",
    "urlEncode",
    "lowercase",
    "uppercase",
    "compressWhitespace",
    "removeWhitespace",
    "removeNulls",
    "replaceNulls",
    "trim",
    "trimLeft",
    "trimRight",
    "normalizePath",
    "normalizePathWin",
    "removeComments",
    "replaceComments",
    "cmdLine",
    "removeCommentsChar",
    "md5",
    "sha1",
    "length",
    "none",
    "sqlHexDecode",
    "utf8toUnicode",
    "escapeSeqDecode",
    "parityEven7bit",
    "parityOdd7bit",
    "parityZero7bit",
    "sha256",
];

fuzz_target!(|data: &[u8]| {
    let [n, rest @ ..] = data else {
        return;
    };
    let n = usize::from(n % 5);
    let (chosen, value) = rest.split_at(n.min(rest.len()));
    let Some(value) = wafi_fuzz::text(value) else {
        return;
    };
    let names: Vec<String> = chosen
        .iter()
        .map(|b| NAMES[usize::from(*b) % NAMES.len()].to_string())
        .collect();
    let mut expected = std::borrow::Cow::Borrowed(value);
    for name in &names {
        if name == "none" {
            expected = std::borrow::Cow::Borrowed(value);
            continue;
        }
        let t = create_transformation(name).unwrap();
        let out = t.transform(&expected).into_owned();
        if t.leaves_unchanged(&expected) {
            assert_eq!(out, *expected, "{name} changed what it said it would not");
        }
        expected = std::borrow::Cow::Owned(out);
    }
    let pipeline = TransformationPipeline::from_names(&names).unwrap();
    assert_eq!(pipeline.apply(value), expected, "{names:?}");
});
