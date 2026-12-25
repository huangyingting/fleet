//! Every transformation on hostile values: a megabyte of the bytes each
//! one reacts to (`&` and references for entity decoding, `%` and `%u`
//! for URL decoding, backslashes for the escape decoders, comment
//! markers, path segments, whitespace, NULs), in time linear in the
//! value; and each keeps its promise that a value it says it leaves
//! unchanged comes back unchanged.

use std::time::{Duration, Instant};

use wafi_modsec::transformations::create_transformation;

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
    "sqlHexDecode",
    "utf8toUnicode",
    "escapeSeqDecode",
    "parityEven7bit",
    "parityOdd7bit",
    "parityZero7bit",
    "sha256",
];

/// Values made of what the transformations react to, repeated to a
/// megabyte or so.
fn hostile() -> Vec<(&'static str, String)> {
    let mb = |unit: &str| unit.repeat((1 << 20) / unit.len().max(1));
    vec![
        ("ampersands", mb("&")),
        ("references", mb("&#x41;&lt;&#65&amp&quot;&ltimg")),
        ("unfinished references", mb("&#x&#&a")),
        ("percents", mb("%")),
        ("escapes", mb("%41%u0041%u00%zz+")),
        ("backslashes", mb("\\")),
        ("js escapes", mb("\\x41\\u0041\\101\\n\\")),
        ("css escapes", mb("\\41 \\00004a\\")),
        ("comments", mb("/*")),
        ("comment ends", mb("/**/--#")),
        ("paths", mb("/./../a/../")),
        ("windows paths", mb("\\..\\.\\")),
        ("whitespace", mb(" \t\n\r\x0b\x0c")),
        ("nuls", mb("\0")),
        ("sql hex", mb("0x41")),
        ("caret", mb("^\"'\\")),
        ("non-ASCII", mb("é\u{F7FF}\u{FFFD}")),
    ]
}

#[test]
fn megabytes_of_what_they_react_to_take_linear_time() {
    let limit = if cfg!(debug_assertions) {
        Duration::from_secs(40)
    } else {
        Duration::from_secs(2)
    };
    let values = hostile();
    for name in NAMES {
        let t = create_transformation(name).unwrap();
        for (what, value) in &values {
            let started = Instant::now();
            let out = t.transform(value);
            let took = started.elapsed();
            assert!(took < limit, "{name} on {what}: {took:?}");
            // Decoding shrinks or keeps; encodings at most triple the
            // bytes (and the digests and `length` are short).
            assert!(
                out.len() <= 3 * value.len() + 64,
                "{name} on {what}: {} bytes",
                out.len()
            );
        }
    }
}

#[test]
fn values_said_to_stay_unchanged_stay_unchanged() {
    let mut samples: Vec<String> = hostile()
        .into_iter()
        .map(|(_, v)| v.chars().take(300).collect())
        .collect();
    samples.extend(
        [
            "",
            "plain text",
            "a=1&b=2",
            "SELECT 1",
            "<b>x</b>",
            "C:\\Windows",
            "../etc/passwd",
            "\u{a0}",
            "%41",
            "&amp;",
            "x\0y",
            "  lead",
            "trail  ",
        ]
        .map(String::from),
    );
    for name in NAMES {
        let t = create_transformation(name).unwrap();
        for s in &samples {
            if t.leaves_unchanged(s) {
                assert_eq!(t.transform(s), s.as_str(), "{name} on {s:?}");
            }
        }
    }
}
