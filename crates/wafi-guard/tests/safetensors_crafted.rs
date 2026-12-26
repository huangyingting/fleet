//! safetensors files crafted at the reader's arithmetic (header length,
//! offsets, shapes, sizes) and its limits: refused, never a panic, an
//! overflow, an out-of-bounds slice or a large allocation, and in time
//! linear in the header. (tests/ext_safetensors.rs has the reference
//! implementation's own cases.)

use std::time::{Duration, Instant};

use wafi_guard::safetensors::Tensors;

fn file(header: &str, data: &[u8]) -> Vec<u8> {
    let mut out = (header.len() as u64).to_le_bytes().to_vec();
    out.extend_from_slice(header.as_bytes());
    out.extend_from_slice(data);
    out
}

fn with_length(length: u64, rest: &[u8]) -> Vec<u8> {
    let mut out = length.to_le_bytes().to_vec();
    out.extend_from_slice(rest);
    out
}

#[test]
fn header_lengths() {
    let header = br#"{"a":{"dtype":"U8","shape":[2],"data_offsets":[0,2]}}"#;
    for length in [
        u64::MAX,
        u64::MAX - 7,
        1 << 63,
        100 * 1024 * 1024 + 1,
        header.len() as u64 + 3,
        0,
    ] {
        assert!(
            Tensors::parse(&with_length(length, header)).is_err(),
            "{length}"
        );
    }
    // Shorter than the length field itself.
    for len in 0..8 {
        assert!(Tensors::parse(&vec![0; len]).is_err());
    }
    // The header the whole file (no data): fine when no tensor needs any.
    assert!(Tensors::parse(&file("{}", &[])).is_ok());
    assert!(Tensors::parse(&file(r#"{"__metadata__":{"a":"b"}}"#, &[])).is_ok());
}

#[test]
fn offsets_and_shapes() {
    let data = [0u8; 16];
    for (header, why) in [
        (
            r#"{"a":{"dtype":"U8","shape":[4],"data_offsets":[8,4]}}"#,
            "begin after end",
        ),
        (
            r#"{"a":{"dtype":"U8","shape":[16],"data_offsets":[0,17]}}"#,
            "past the data",
        ),
        (
            r#"{"a":{"dtype":"U8","shape":[1],"data_offsets":[18446744073709551615,18446744073709551615]}}"#,
            "at the end of the address space",
        ),
        (
            r#"{"a":{"dtype":"U8","shape":[2],"data_offsets":[18446744073709551614,0]}}"#,
            "wrapping",
        ),
        (
            r#"{"a":{"dtype":"F32","shape":[4294967296,4294967296],"data_offsets":[0,16]}}"#,
            "shape overflows",
        ),
        (
            r#"{"a":{"dtype":"F64","shape":[2305843009213693952],"data_offsets":[0,16]}}"#,
            "size overflows",
        ),
        (
            r#"{"a":{"dtype":"F32","shape":[3],"data_offsets":[0,16]}}"#,
            "shape and bytes disagree",
        ),
        (
            r#"{"a":{"dtype":"U8","shape":[8],"data_offsets":[0,8]},"b":{"dtype":"U8","shape":[12],"data_offsets":[4,16]}}"#,
            "overlap",
        ),
        (
            r#"{"a":{"dtype":"U8","shape":[8],"data_offsets":[0,8]}}"#,
            "bytes past the tensors",
        ),
        (
            r#"{"a":{"dtype":"U8","shape":[8],"data_offsets":[8,16]}}"#,
            "a gap",
        ),
        (
            r#"{"a":{"dtype":"U8","shape":[-1],"data_offsets":[0,16]}}"#,
            "negative",
        ),
        (
            r#"{"a":{"dtype":"U8","shape":[16.0],"data_offsets":[0,16]}}"#,
            "fraction",
        ),
        (
            r#"{"a":{"dtype":"U8","shape":[16],"data_offsets":[0]}}"#,
            "one offset",
        ),
        (
            r#"{"a":{"dtype":"U8","shape":[16],"data_offsets":[0,8,16]}}"#,
            "three offsets",
        ),
        (
            r#"{"a":{"dtype":"U8","shape":16,"data_offsets":[0,16]}}"#,
            "shape not a list",
        ),
        (r#"{"a":{"shape":[16],"data_offsets":[0,16]}}"#, "no type"),
        (
            r#"{"a":{"dtype":"F4","shape":[32],"data_offsets":[0,16]}}"#,
            "a type the model does not use",
        ),
        (r#"{"a":[]}"#, "not an object"),
        (r#"[]"#, "not an object"),
        ("{\"a\":", "cut short"),
        ("\u{0}", "not JSON"),
    ] {
        assert!(
            Tensors::parse(&file(header, &data)).is_err(),
            "{why}: {header}"
        );
    }
    // Zero-sized tensors anywhere, a scalar (shape []), all fine.
    let ok = r#"{"e":{"dtype":"F32","shape":[0,7],"data_offsets":[0,0]},"s":{"dtype":"F64","shape":[],"data_offsets":[0,8]},"z":{"dtype":"BF16","shape":[4],"data_offsets":[8,16]}}"#;
    let f = file(ok, &data);
    let t = Tensors::parse(&f).unwrap();
    assert_eq!(t.tensor("s").unwrap().data.len(), 8);
    assert!(t.tensor("e").unwrap().data.is_empty());
}

/// 100,000 tensors: read and checked in time linear in the header (the
/// ranges are sorted once), not quadratic.
#[test]
fn many_tensors_in_linear_time() {
    let n = 100_000;
    let entries: Vec<String> = (0..n)
        .map(|i| {
            format!(
                r#""t{i}":{{"dtype":"U8","shape":[1],"data_offsets":[{},{}]}}"#,
                n - 1 - i,
                n - i
            )
        })
        .collect();
    let header = format!("{{{}}}", entries.join(","));
    let f = file(&header, &vec![7u8; n]);
    let limit = Duration::from_secs(if cfg!(debug_assertions) { 30 } else { 3 });
    let started = Instant::now();
    let t = Tensors::parse(&f).unwrap();
    assert!(started.elapsed() < limit, "{:?}", started.elapsed());
    assert_eq!(t.names().count(), n);
    // With escapes, through the reference reading (serde_json).
    let escaped = header.replace("\"t", "\"\\u0074");
    let f = file(&escaped, &vec![7u8; n]);
    let started = Instant::now();
    assert_eq!(Tensors::parse(&f).unwrap().names().count(), n);
    assert!(started.elapsed() < limit, "{:?}", started.elapsed());
}
