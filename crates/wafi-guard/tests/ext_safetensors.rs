//! The safetensors reader against huggingface/safetensors' own validation
//! cases (`safetensors/src/tensor.rs` tests at 8265111, fetched by
//! `scripts/testdata/fetch.sh safetensors` for reference): files crafted
//! here as those tests craft them, with the reference's verdict. Needs no
//! external data, so it always runs.

use wafi_guard::safetensors::Tensors;

/// A file from a header and data.
fn file(header: &str, data: &[u8]) -> Vec<u8> {
    let mut out = (header.len() as u64).to_le_bytes().to_vec();
    out.extend_from_slice(header.as_bytes());
    out.extend_from_slice(data);
    out
}

/// A repeated tensor name is read as its last entry; the reference
/// refuses the file (another reader may take the first).
const DUPLICATES: &str = "bug, reported (low): repeated tensor names are not refused";
/// `__metadata__` is skipped, so its repeated keys and non-string values
/// are not refused.
const METADATA: &str = "bug, reported (low): __metadata__ is not checked";

const TENSOR: &str = r#"{"dtype":"U8","shape":[0],"data_offsets":[0,0]}"#;

/// `(name, file, whether the reference accepts it, deliberate deviation)`.
fn cases() -> Vec<(&'static str, Vec<u8>, bool, Option<&'static str>)> {
    let ten_same: String = format!(
        "{{{}}}",
        (0..10)
            .map(|i| format!(
                r#""weight_{i}":{{"dtype":"F32","shape":[2,2],"data_offsets":[0,16]}}"#
            ))
            .collect::<Vec<_>>()
            .join(",")
    );
    vec![
        (
            "deserialization",
            file(
                r#"{"test":{"dtype":"I32","shape":[2,2],"data_offsets":[0,16]}}"#,
                &[0; 16],
            ),
            true,
            None,
        ),
        (
            "empty shape (a scalar)",
            file(
                r#"{"test":{"dtype":"I32","shape":[],"data_offsets":[0,4]}}"#,
                &[0; 4],
            ),
            true,
            None,
        ),
        (
            "json attack: ten tensors on the same bytes",
            file(&ten_same, &[0; 16]),
            false,
            None,
        ),
        (
            "metadata incomplete buffer: bytes past the tensors",
            file(
                r#"{"test":{"dtype":"I32","shape":[2,2],"data_offsets":[0,16]}}"#,
                &[&[0u8; 16][..], b"extra_bogus_data_for_polyglot_file"].concat(),
            ),
            false,
            None,
        ),
        (
            "metadata incomplete buffer: bytes missing",
            file(
                r#"{"test":{"dtype":"I32","shape":[2,2],"data_offsets":[0,16]}}"#,
                &[0; 14],
            ),
            false,
            None,
        ),
        (
            "header too large",
            {
                let mut f = file(
                    r#"{"test":{"dtype":"I32","shape":[2,2],"data_offsets":[0,16]}}"#,
                    &[0; 16],
                );
                f[5..8].copy_from_slice(&[0xff; 3]);
                f
            },
            false,
            None,
        ),
        ("header too small", Vec::new(), false, None),
        (
            "invalid header length",
            b"<\0\0\0\0\0\0\0".to_vec(),
            false,
            None,
        ),
        (
            "header not UTF-8",
            b"\x01\0\0\0\0\0\0\0\xff".to_vec(),
            false,
            None,
        ),
        (
            "header not JSON",
            b"\x01\0\0\0\0\0\0\0{".to_vec(),
            false,
            None,
        ),
        (
            "duplicate tensor name (one escaped)",
            file(
                &format!(r#"{{"a":{TENSOR},"b":{TENSOR},"\u0061":{TENSOR}}}"#),
                &[],
            ),
            false,
            Some(DUPLICATES),
        ),
        (
            "duplicate tensor name, another type for the same bytes",
            file(
                r#"{"a":{"dtype":"F32","shape":[1],"data_offsets":[0,4]},"a":{"dtype":"I32","shape":[1],"data_offsets":[0,4]}}"#,
                &[0; 4],
            ),
            false,
            Some(DUPLICATES),
        ),
        (
            "duplicate metadata key",
            file(r#"{"__metadata__":{"format":"pt","format":"np"}}"#, &[]),
            false,
            Some(METADATA),
        ),
        (
            "a tensor name that is also a metadata key",
            file(
                &format!(r#"{{"__metadata__":{{"a":"label"}},"a":{TENSOR}}}"#),
                &[],
            ),
            true,
            None,
        ),
        (
            "whitespace after the header",
            b"\x06\0\0\0\0\0\0\0{}\r \t\n".to_vec(),
            true,
            None,
        ),
        (
            "whitespace before the header",
            b"\x06\0\0\0\0\0\0\0\t\n{}\r ".to_vec(),
            true,
            None,
        ),
        (
            "zero-sized tensor",
            file(
                r#"{"test":{"dtype":"I32","shape":[2,0],"data_offsets":[0, 0]}}"#,
                &[],
            ),
            true,
            None,
        ),
        (
            "invalid info: bytes do not match the shape",
            file(
                r#"{"test":{"dtype":"I32","shape":[2,2],"data_offsets":[0, 4]}}"#,
                &[0; 4],
            ),
            false,
            None,
        ),
        (
            "shape overflows",
            file(
                r#"{"test":{"dtype":"I32","shape":[2,18446744073709551614],"data_offsets":[0,16]}}"#,
                &[0; 16],
            ),
            false,
            None,
        ),
        (
            "shape times the type size overflows",
            file(
                r#"{"test":{"dtype":"I32","shape":[2,9223372036854775807],"data_offsets":[0,16]}}"#,
                &[0; 16],
            ),
            false,
            None,
        ),
        (
            "a zero dimension, the others overflowing",
            file(
                r#"{"test":{"dtype":"F32","shape":[0,4294967296,4294967296],"data_offsets":[0,0]}}"#,
                &[],
            ),
            false,
            Some("bug, reported (low): after a zero dimension the others' product is not checked"),
        ),
        (
            "metadata value not a string",
            file(r#"{"__metadata__":{"format":1}}"#, &[]),
            false,
            Some(METADATA),
        ),
        (
            "negative offset",
            file(
                r#"{"test":{"dtype":"U8","shape":[1],"data_offsets":[-1,0]}}"#,
                &[0],
            ),
            false,
            None,
        ),
        (
            "offsets reversed",
            file(
                r#"{"test":{"dtype":"U8","shape":[0],"data_offsets":[1,0]}}"#,
                &[0],
            ),
            false,
            None,
        ),
        (
            "three offsets",
            file(
                r#"{"test":{"dtype":"U8","shape":[1],"data_offsets":[0,1,1]}}"#,
                &[0],
            ),
            false,
            None,
        ),
        (
            "unknown dtype",
            file(
                r#"{"test":{"dtype":"U7","shape":[1],"data_offsets":[0,1]}}"#,
                &[0],
            ),
            false,
            None,
        ),
        (
            "two tensors in order",
            file(
                r#"{"a":{"dtype":"U8","shape":[2],"data_offsets":[0,2]},"b":{"dtype":"F16","shape":[1],"data_offsets":[2,4]}}"#,
                &[0; 4],
            ),
            true,
            None,
        ),
        (
            "two tensors overlapping",
            file(
                r#"{"a":{"dtype":"U8","shape":[2],"data_offsets":[0,2]},"b":{"dtype":"U8","shape":[2],"data_offsets":[1,3]}}"#,
                &[0; 4],
            ),
            false,
            None,
        ),
        (
            "a gap between tensors",
            file(
                r#"{"a":{"dtype":"U8","shape":[1],"data_offsets":[0,1]},"b":{"dtype":"U8","shape":[1],"data_offsets":[2,3]}}"#,
                &[0; 3],
            ),
            false,
            None,
        ),
        ("header not an object", file("[]", &[]), false, None),
        ("header with trailing text", file("{}x", &[]), false, None),
    ]
}

#[test]
fn safetensors_reference_cases() {
    let (mut passed, mut failed, mut deviations) = (0, Vec::new(), Vec::new());
    for (name, bytes, accept, deviation) in cases() {
        let got = std::panic::catch_unwind(|| Tensors::parse(&bytes).map(|_| ()));
        let line = match &got {
            Err(_) => Some("panicked".to_string()),
            Ok(Ok(())) if !accept => Some("accepted; the reference refuses it".to_string()),
            Ok(Err(e)) if accept => Some(format!("refused ({e:#}); the reference accepts it")),
            Ok(_) => None,
        };
        match (line, deviation) {
            (None, _) => passed += 1,
            (Some(l), Some(why)) => deviations.push(format!("{name}: {l} [{why}]")),
            (Some(l), None) => failed.push(format!("{name}: {l}")),
        }
    }
    println!(
        "safetensors reference cases: {passed} passed, {} failed, {} documented deviations",
        failed.len(),
        deviations.len()
    );
    for line in &deviations {
        println!("  DEVIATION {line}");
    }
    for line in &failed {
        println!("  FAIL {line}");
    }
    assert!(failed.is_empty(), "{} failures", failed.len());
}
