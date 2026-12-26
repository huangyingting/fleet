//! wafi-guard's safetensors reader (`safetensors::Tensors::parse`, which
//! reads the guard model's weights) against `safetensors` 0.8.0's
//! `SafeTensors::deserialize`, as the model loader called it: generated
//! files (as writers emit them, and with escapes, spaces, other fields,
//! keys in any order, which ours leaves to `serde_json`), and those with
//! random edits to the header length, the offsets, shapes, types and
//! data. The same tensors (names, types, shapes, bytes) or both refuse.
//!
//! Deliberate differences (README.md): ours knows the types the model
//! uses (BOOL, U8 to U64, I8 to I64, F8_E4M3, F8_E5M2, F16, BF16, F32,
//! F64) and refuses files with others (F4, F6_*, F8_E8M0, the FNUZ
//! types, C64), which `safetensors` reads. Ours is stricter where a
//! header could be read two ways: it refuses repeated keys (`safetensors`
//! takes the last), a `__metadata__` that is not an object of strings
//! (`safetensors` takes null too), and a shape whose product overflows
//! even when another dimension is zero.

use std::collections::BTreeMap;

use wafi_compare::{self as compare, Rng, each};

const DTYPES: &[(&str, usize)] = &[
    ("F32", 4),
    ("F16", 2),
    ("BF16", 2),
    ("U8", 1),
    ("I8", 1),
    ("BOOL", 1),
    ("I64", 8),
    ("U16", 2),
    ("F64", 8),
    ("F8_E4M3", 1),
    ("F8_E5M2", 1),
];

/// What a reader made of a file: each tensor's type, shape and bytes.
type Read = BTreeMap<String, (String, Vec<usize>, Vec<u8>)>;

fn ours(file: &[u8]) -> Option<Read> {
    let t = wafi_guard::safetensors::Tensors::parse(file).ok()?;
    Some(
        t.names()
            .map(|n| {
                let v = t.tensor(n).unwrap();
                (
                    n.to_string(),
                    (v.dtype.to_string(), v.shape.to_vec(), v.data.to_vec()),
                )
            })
            .collect(),
    )
}

fn theirs(file: &[u8]) -> Option<Read> {
    let t = safetensors::SafeTensors::deserialize(file).ok()?;
    Some(
        t.tensors()
            .into_iter()
            .map(|(n, v)| {
                (
                    n,
                    (
                        format!("{:?}", v.dtype()),
                        v.shape().to_vec(),
                        v.data().to_vec(),
                    ),
                )
            })
            .collect(),
    )
}

/// A file of random tensors: the header as writers emit it or written
/// some other way.
fn file(rng: &mut Rng) -> Vec<u8> {
    let mut tensors = Vec::new();
    let mut offset = 0;
    for i in 0..rng.usize(0..5) {
        let (dtype, size) = DTYPES[rng.usize(..DTYPES.len())];
        let shape: Vec<usize> = (0..rng.usize(0..4)).map(|_| rng.usize(0..5)).collect();
        let bytes = shape.iter().product::<usize>() * size;
        let name = match rng.u8(..6) {
            0 => format!("layer.{i}.weight"),
            1 => format!("t\\u00e9{i}"), // an escape
            2 => format!("é{i}"),
            _ => format!("t{i}"),
        };
        tensors.push((name, dtype, shape, offset, offset + bytes));
        offset += bytes;
    }
    // Any order in the header.
    if rng.bool() {
        tensors.reverse();
    }
    let spaced = rng.u8(..4) == 0;
    let sep = if spaced { ", " } else { "," };
    let mut header = String::from(if spaced { "{ " } else { "{" });
    let mut fields = Vec::new();
    if rng.u8(..3) == 0 {
        fields.push(match rng.u8(..4) {
            0 => r#""__metadata__":{"format":"pt"}"#.to_string(),
            1 => r#""__metadata__":{}"#.to_string(),
            2 => r#""__metadata__":{"n":"1","m":"x"}"#.to_string(),
            _ => r#""__metadata__":null"#.to_string(),
        });
    }
    for (name, dtype, shape, begin, end) in &tensors {
        let shape: Vec<String> = shape.iter().map(usize::to_string).collect();
        let mut parts = vec![
            format!(r#""dtype":"{dtype}""#),
            format!(r#""shape":[{}]"#, shape.join(sep)),
            format!(r#""data_offsets":[{begin}{sep}{end}]"#),
        ];
        if rng.u8(..8) == 0 {
            parts.push(r#""extra":null"#.to_string());
        }
        rng.shuffle(&mut parts);
        fields.push(format!(r#""{name}":{{{}}}"#, parts.join(sep)));
    }
    header.push_str(&fields.join(sep));
    header.push('}');
    if spaced {
        header.push('\n');
    }
    let mut out = (header.len() as u64).to_le_bytes().to_vec();
    out.extend_from_slice(header.as_bytes());
    out.extend((0..offset).map(|_| rng.u8(..)));
    out
}

#[test]
fn files_agree() {
    each(
        "safetensors",
        50_000,
        |rng, _| file(rng),
        |f| {
            let (a, b) = (ours(f), theirs(f));
            if a != b && !by_design(f, &a, &b) {
                return Err(format!("ours {a:?}\ntheirs {b:?}\nheader {}", header(f)));
            }
            Ok(())
        },
    );
}

/// Whether the two differ as documented (above): `safetensors` read a
/// type ours does not know, or a `__metadata__` it refuses ours took.
fn by_design(f: &[u8], ours: &Option<Read>, theirs: &Option<Read>) -> bool {
    let (None, Some(t)) = (ours, theirs) else {
        return false;
    };
    let text = header(f);
    let h: Option<serde_json::Value> = serde_json::from_str(&text).ok();
    t.values()
        .any(|(dtype, _, _)| !DTYPES.iter().any(|(d, _)| d == dtype))
        || repeats_a_key(&text)
        || h.as_ref().is_some_and(|h| {
            h.get("__metadata__").is_some_and(|m| {
                !m.as_object()
                    .is_some_and(|o| o.values().all(|v| v.is_string()))
            })
        })
        || h.as_ref().and_then(|h| h.as_object()).is_some_and(|o| {
            o.values().any(|v| {
                v["shape"].as_array().is_some_and(|dims| {
                    dims.iter()
                        .filter_map(|d| d.as_u64())
                        .filter(|d| *d != 0)
                        .try_fold(1u64, |n, d| n.checked_mul(d))
                        .is_none_or(|n| usize::try_from(n).is_err() || n.checked_mul(8).is_none())
                })
            })
        })
}

/// Whether an object in the JSON `text` repeats a key.
fn repeats_a_key(text: &str) -> bool {
    use serde::de::{Deserializer, IgnoredAny, MapAccess, SeqAccess, Visitor};
    struct Check;
    impl<'de> Visitor<'de> for Check {
        type Value = bool;
        fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
            f.write_str("JSON")
        }
        fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<bool, A::Error> {
            let (mut keys, mut repeated) = (std::collections::HashSet::new(), false);
            while let Some(k) = map.next_key::<String>()? {
                repeated |= !keys.insert(k);
                repeated |= map.next_value_seed(Seed)?;
            }
            Ok(repeated)
        }
        fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<bool, A::Error> {
            let mut repeated = false;
            while let Some(r) = seq.next_element_seed(Seed)? {
                repeated |= r;
            }
            Ok(repeated)
        }
        fn visit_str<E>(self, _: &str) -> Result<bool, E> {
            Ok(false)
        }
        fn visit_u64<E>(self, _: u64) -> Result<bool, E> {
            Ok(false)
        }
        fn visit_i64<E>(self, _: i64) -> Result<bool, E> {
            Ok(false)
        }
        fn visit_f64<E>(self, _: f64) -> Result<bool, E> {
            Ok(false)
        }
        fn visit_bool<E>(self, _: bool) -> Result<bool, E> {
            Ok(false)
        }
        fn visit_unit<E>(self) -> Result<bool, E> {
            Ok(false)
        }
    }
    struct Seed;
    impl<'de> serde::de::DeserializeSeed<'de> for Seed {
        type Value = bool;
        fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<bool, D::Error> {
            d.deserialize_any(Check)
        }
    }
    let _ = IgnoredAny;
    let mut d = serde_json::Deserializer::from_str(text);
    d.deserialize_any(Check).unwrap_or(false)
}

fn header(f: &[u8]) -> String {
    let n = f
        .get(..8)
        .map_or(0, |b| u64::from_le_bytes(b.try_into().unwrap()) as usize);
    String::from_utf8_lossy(
        f.get(8..8 + n.min(f.len().saturating_sub(8)))
            .unwrap_or(&[]),
    )
    .into_owned()
}

/// Edits anywhere, and edits aimed at the numbers: the length, offsets
/// and shapes (huge ones, overflowing products, overlaps, gaps).
#[test]
fn damaged_files_agree() {
    each(
        "damaged safetensors",
        100_000,
        |rng, _| {
            let f = file(rng);
            match rng.u8(..4) {
                0 => compare::mutate(rng, &f, b"{}[],:\"0123456789-"),
                1 => {
                    // The header length.
                    let mut f = f;
                    let n = u64::from_le_bytes(f[..8].try_into().unwrap());
                    let n = match rng.u8(..5) {
                        0 => n.wrapping_add(1),
                        1 => n.wrapping_sub(1),
                        2 => u64::MAX,
                        3 => 100_000_001,
                        _ => rng.u64(..),
                    };
                    f[..8].copy_from_slice(&n.to_le_bytes());
                    f
                }
                _ => {
                    // A number in the header.
                    let text = header(&f);
                    let numbers: Vec<_> =
                        text.match_indices(|c: char| c.is_ascii_digit()).collect();
                    if numbers.is_empty() {
                        return f;
                    }
                    let (at, _) = numbers[rng.usize(..numbers.len())];
                    let replacement = [
                        "0",
                        "1",
                        "18446744073709551615",
                        "18446744073709551616",
                        "4294967296",
                        "99",
                        "-1",
                        "1.0",
                        "1e3",
                    ][rng.usize(..9)];
                    let mut text = text.clone();
                    let end = at
                        + text[at..]
                            .find(|c: char| !c.is_ascii_digit())
                            .unwrap_or(text.len() - at);
                    text.replace_range(at..end, replacement);
                    let mut out = (text.len() as u64).to_le_bytes().to_vec();
                    out.extend_from_slice(text.as_bytes());
                    out.extend_from_slice(&f[8 + header(&f).len()..]);
                    out
                }
            }
        },
        |f| {
            let (a, b) = (ours(f), theirs(f));
            if a != b && !by_design(f, &a, &b) {
                return Err(format!(
                    "ours {}\ntheirs {}\nheader {}",
                    a.is_some(),
                    b.is_some(),
                    header(f)
                ));
            }
            Ok(())
        },
    );
}

/// The guard model's own weights, where at hand (WAFI_TEST_GUARD_MODEL).
#[test]
fn model_file_agrees() {
    let Some(dir) = compare::data_dir("WAFI_TEST_GUARD_MODEL") else {
        eprintln!("WAFI_TEST_GUARD_MODEL not set; skipping");
        return;
    };
    let f = std::fs::read(dir.join("model.safetensors")).unwrap();
    let a = wafi_guard::safetensors::Tensors::parse(&f).unwrap();
    let b = safetensors::SafeTensors::deserialize(&f).unwrap();
    let mut names: Vec<&str> = a.names().collect();
    names.sort();
    let mut theirs: Vec<String> = b.names().into_iter().map(str::to_string).collect();
    theirs.sort();
    assert_eq!(names, theirs);
    for name in names {
        let (x, y) = (a.tensor(name).unwrap(), b.tensor(name).unwrap());
        assert_eq!(x.dtype, format!("{:?}", y.dtype()), "{name}");
        assert_eq!(x.shape, y.shape(), "{name}");
        assert!(std::ptr::eq(x.data, y.data()), "{name}: other bytes");
    }
}
