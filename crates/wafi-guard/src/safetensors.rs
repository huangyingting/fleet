//! The safetensors format (Hugging Face): an 8-byte little-endian header
//! length, a JSON header giving each tensor's type, shape and byte range,
//! then the bytes. Read here rather than with a third-party crate; checked
//! as strictly: the header's size, every tensor's type, its size against
//! its shape, and ranges that lie in the file and cover it exactly once.
//!
//! Headers as writers emit them (plain names and fields, no escapes) are
//! read by a small scanner straight into the entries; anything else, and
//! any header that fails a check, goes through `serde_json`, whose reading
//! and messages are the reference.

use std::collections::HashMap;

use anyhow::{Context, bail, ensure};

/// A header larger than this is refused (real ones are kilobytes).
const MAX_HEADER: usize = 100 * 1024 * 1024;

/// One tensor: its type (`F32`, `F16`, ...), shape and bytes.
#[derive(Clone, Copy, Debug)]
pub struct View<'a> {
    pub dtype: &'a str,
    pub shape: &'a [usize],
    pub data: &'a [u8],
}

struct Entry {
    dtype: String,
    shape: Vec<usize>,
    begin: usize,
    end: usize,
}

/// The tensors of a safetensors file (borrowed from its bytes, e.g. a
/// memory map).
pub struct Tensors<'a> {
    data: &'a [u8],
    entries: HashMap<String, Entry>,
}

fn dtype_size(dtype: &str) -> Option<usize> {
    Some(match dtype {
        "BOOL" | "U8" | "I8" | "F8_E4M3" | "F8_E5M2" => 1,
        "U16" | "I16" | "F16" | "BF16" => 2,
        "U32" | "I32" | "F32" => 4,
        "U64" | "I64" | "F64" => 8,
        _ => return None,
    })
}

impl<'a> Tensors<'a> {
    pub fn parse(file: &'a [u8]) -> anyhow::Result<Self> {
        ensure!(file.len() >= 8, "not a safetensors file (too short)");
        let length = u64::from_le_bytes(file[..8].try_into().expect("8 bytes")) as usize;
        ensure!(
            length <= MAX_HEADER && length <= file.len() - 8,
            "safetensors header of {length} bytes does not fit"
        );
        let data = &file[8 + length..];
        if let Some(entries) = scan::header(&file[8..8 + length])
            && check(&entries, data).is_ok()
        {
            return Ok(Self { data, entries });
        }
        let header: serde_json::Value = serde_json::from_slice(&file[8..8 + length])
            .context("safetensors header is not JSON")?;
        let serde_json::Value::Object(fields) = header else {
            bail!("safetensors header is not an object");
        };
        let mut entries = HashMap::new();
        for (name, value) in fields {
            if name == "__metadata__" {
                continue;
            }
            let dtype = value["dtype"]
                .as_str()
                .with_context(|| format!("{name}: no dtype"))?
                .to_string();
            let size =
                dtype_size(&dtype).with_context(|| format!("{name}: unknown dtype {dtype}"))?;
            let numbers = |field: &str| -> anyhow::Result<Vec<usize>> {
                value[field]
                    .as_array()
                    .with_context(|| format!("{name}: no {field}"))?
                    .iter()
                    .map(|v| {
                        v.as_u64()
                            .map(|n| n as usize)
                            .with_context(|| format!("{name}: {field} holds a non-integer"))
                    })
                    .collect()
            };
            let shape = numbers("shape")?;
            let offsets = numbers("data_offsets")?;
            let [begin, end] = offsets[..] else {
                bail!("{name}: data_offsets must be [begin, end]");
            };
            check_entry(&name, &dtype, size, &shape, begin, end, data.len())?;
            entries.insert(
                name,
                Entry {
                    dtype,
                    shape,
                    begin,
                    end,
                },
            );
        }
        check_ranges(&entries, data.len())?;
        Ok(Self { data, entries })
    }

    pub fn tensor(&self, name: &str) -> Option<View<'_>> {
        let e = self.entries.get(name)?;
        Some(View {
            dtype: &e.dtype,
            shape: &e.shape,
            data: &self.data[e.begin..e.end],
        })
    }

    pub fn names(&self) -> impl Iterator<Item = &str> {
        self.entries.keys().map(String::as_str)
    }
}

/// One tensor's type and shape against its bytes.
fn check_entry(
    name: &str,
    dtype: &str,
    size: usize,
    shape: &[usize],
    begin: usize,
    end: usize,
    data: usize,
) -> anyhow::Result<()> {
    let elements = shape
        .iter()
        .try_fold(1usize, |n, d| n.checked_mul(*d))
        .with_context(|| format!("{name}: shape overflows"))?;
    ensure!(
        begin <= end && end <= data,
        "{name}: bytes {begin}..{end} are not in the file"
    );
    ensure!(
        elements.checked_mul(size) == Some(end - begin),
        "{name}: {} bytes for {elements} values of {dtype}",
        end - begin
    );
    Ok(())
}

/// The ranges cover the data exactly once, in some order.
fn check_ranges(entries: &HashMap<String, Entry>, data: usize) -> anyhow::Result<()> {
    let mut ranges: Vec<(usize, usize)> = entries.values().map(|e| (e.begin, e.end)).collect();
    ranges.sort_unstable();
    let mut at = 0;
    for (begin, end) in ranges {
        ensure!(
            begin == at,
            "safetensors data has a gap or an overlap at byte {at}"
        );
        at = end;
    }
    ensure!(
        at == data,
        "safetensors data has {} bytes past its tensors",
        data - at
    );
    Ok(())
}

/// The scanner's entries, checked as the reference reading checks them.
fn check(entries: &HashMap<String, Entry>, data: &[u8]) -> anyhow::Result<()> {
    for (name, e) in entries {
        let size = dtype_size(&e.dtype).context("unknown dtype")?;
        check_entry(name, &e.dtype, size, &e.shape, e.begin, e.end, data.len())?;
    }
    check_ranges(entries, data.len())
}

/// The header as writers emit it: an object of tensors, each an object of
/// `dtype` (a string), `shape` and `data_offsets` (arrays of integers), and
/// `__metadata__` (an object of strings). `None` for anything else (escapes,
/// other fields, repeated names, numbers that are not plain integers...),
/// left to `serde_json`.
mod scan {
    use std::collections::HashMap;

    use super::Entry;

    struct Scanner<'h> {
        bytes: &'h [u8],
        at: usize,
    }

    impl<'h> Scanner<'h> {
        fn space(&mut self) {
            while matches!(self.bytes.get(self.at), Some(b' ' | b'\t' | b'\n' | b'\r')) {
                self.at += 1;
            }
        }

        /// The next non-space byte, consumed if it is `b`.
        fn eat(&mut self, b: u8) -> bool {
            self.space();
            let found = self.bytes.get(self.at) == Some(&b);
            self.at += found as usize;
            found
        }

        /// A string without escapes or control characters.
        fn string(&mut self) -> Option<&'h str> {
            if !self.eat(b'"') {
                return None;
            }
            let rest = &self.bytes[self.at..];
            let end = rest
                .iter()
                .position(|&b| b == b'"' || b == b'\\' || b < 0x20)?;
            if rest[end] != b'"' {
                return None;
            }
            self.at += end + 1;
            std::str::from_utf8(&rest[..end]).ok()
        }

        /// A non-negative integer as JSON writes it (no leading zeros).
        fn integer(&mut self) -> Option<usize> {
            self.space();
            let rest = &self.bytes[self.at..];
            let digits = rest.iter().take_while(|b| b.is_ascii_digit()).count();
            if digits == 0
                || (digits > 1 && rest[0] == b'0')
                || matches!(rest.get(digits), Some(b'.' | b'e' | b'E'))
            {
                return None;
            }
            let mut n: u64 = 0;
            for &d in &rest[..digits] {
                n = n.checked_mul(10)?.checked_add(u64::from(d - b'0'))?;
            }
            self.at += digits;
            usize::try_from(n).ok()
        }

        fn integers(&mut self) -> Option<Vec<usize>> {
            if !self.eat(b'[') {
                return None;
            }
            let mut out = Vec::new();
            if self.eat(b']') {
                return Some(out);
            }
            loop {
                out.push(self.integer()?);
                if self.eat(b']') {
                    return Some(out);
                }
                if !self.eat(b',') {
                    return None;
                }
            }
        }

        /// `{` then `key: value` pairs, each read by `entry`, then `}`.
        fn object(
            &mut self,
            mut entry: impl FnMut(&mut Self, &'h str) -> Option<()>,
        ) -> Option<()> {
            if !self.eat(b'{') {
                return None;
            }
            if self.eat(b'}') {
                return Some(());
            }
            loop {
                let key = self.string()?;
                if !self.eat(b':') {
                    return None;
                }
                entry(self, key)?;
                if self.eat(b'}') {
                    return Some(());
                }
                if !self.eat(b',') {
                    return None;
                }
            }
        }
    }

    pub(super) fn header(bytes: &[u8]) -> Option<HashMap<String, Entry>> {
        let mut s = Scanner { bytes, at: 0 };
        let mut entries = HashMap::new();
        let mut metadata = false;
        s.object(|s, name| {
            if name == "__metadata__" {
                if std::mem::replace(&mut metadata, true) {
                    return None;
                }
                return s.object(|s, _| s.string().map(drop));
            }
            let (mut dtype, mut shape, mut offsets) = (None, None, None);
            s.object(|s, field| {
                let fresh = match field {
                    "dtype" => dtype.replace(s.string()?).is_none(),
                    "shape" => shape.replace(s.integers()?).is_none(),
                    "data_offsets" => offsets.replace(s.integers()?).is_none(),
                    _ => false,
                };
                fresh.then_some(())
            })?;
            let [begin, end] = offsets?[..] else {
                return None;
            };
            let entry = Entry {
                dtype: dtype?.to_string(),
                shape: shape?,
                begin,
                end,
            };
            entries
                .insert(name.to_string(), entry)
                .is_none()
                .then_some(())
        })?;
        s.space();
        (s.at == bytes.len()).then_some(entries)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn file(header: &str, data: &[u8]) -> Vec<u8> {
        let mut out = (header.len() as u64).to_le_bytes().to_vec();
        out.extend_from_slice(header.as_bytes());
        out.extend_from_slice(data);
        out
    }

    #[test]
    fn tensors_are_read_and_checked() {
        let data: Vec<u8> = (0..24).collect();
        let good = file(
            r#"{"__metadata__":{"format":"pt"},"a":{"dtype":"F32","shape":[2,2],"data_offsets":[8,24]},"b":{"dtype":"F16","shape":[4],"data_offsets":[0,8]}}"#,
            &data,
        );
        let t = Tensors::parse(&good).unwrap();
        let a = t.tensor("a").unwrap();
        assert_eq!(
            (a.dtype, a.shape, a.data),
            ("F32", &[2, 2][..], &data[8..24])
        );
        assert_eq!(t.tensor("b").unwrap().data, &data[..8]);
        assert!(t.tensor("c").is_none());
        let mut names: Vec<&str> = t.names().collect();
        names.sort();
        assert_eq!(names, ["a", "b"]);

        for (header, why) in [
            (
                r#"{"a":{"dtype":"F32","shape":[2,2],"data_offsets":[8,24]}}"#,
                "gap",
            ),
            (
                r#"{"a":{"dtype":"F32","shape":[3,3],"data_offsets":[0,24]}}"#,
                "bytes for",
            ),
            (
                r#"{"a":{"dtype":"F32","shape":[2,2],"data_offsets":[8,40]}}"#,
                "not in the file",
            ),
            (
                r#"{"a":{"dtype":"Q4","shape":[1],"data_offsets":[0,24]}}"#,
                "unknown dtype",
            ),
            (
                r#"{"a":{"dtype":"F32","shape":[6],"data_offsets":[0,24]},"b":{"dtype":"U8","shape":[8],"data_offsets":[16,24]}}"#,
                "overlap",
            ),
            (r#"[1]"#, "not an object"),
            (
                r#"{"a":{"dtype":"F32","shape":[18446744073709551615,2],"data_offsets":[0,24]}}"#,
                "overflows",
            ),
        ] {
            let error = Tensors::parse(&file(header, &data))
                .err()
                .expect(why)
                .to_string();
            assert!(error.contains(why), "{why}: {error}");
        }
        assert!(Tensors::parse(&[1, 2, 3]).is_err());

        // The scanner reads writers' headers; others (escapes, other
        // fields, spacing aside) are serde_json's, to the same tensors.
        let plain = r#"{"__metadata__":{"format":"pt"},"a":{"dtype":"F32","shape":[2,2],"data_offsets":[8,24]},"b":{"dtype":"F16","shape":[4],"data_offsets":[0,8]}}"#;
        assert!(scan::header(plain.as_bytes()).is_some());
        let spaced = " {\"a\" : {\"shape\": [2, 2], \"dtype\": \"F32\",\n \"data_offsets\": [8, 24]}, \"b\": {\"dtype\":\"F16\",\"shape\":[4],\"data_offsets\":[0,8]}}\n";
        assert!(scan::header(spaced.as_bytes()).is_some());
        for other in [
            r#"{"\u0061":{"dtype":"F32","shape":[2,2],"data_offsets":[8,24]},"b":{"dtype":"F16","shape":[4],"data_offsets":[0,8]}}"#,
            r#"{"a":{"dtype":"F32","shape":[2,2],"data_offsets":[8,24],"x":null},"b":{"dtype":"F16","shape":[4],"data_offsets":[0,8]}}"#,
            r#"{"__metadata__":{"n":1},"a":{"dtype":"F32","shape":[2,2],"data_offsets":[8,24]},"b":{"dtype":"F16","shape":[4],"data_offsets":[0,8]}}"#,
        ] {
            assert!(scan::header(other.as_bytes()).is_none(), "{other}");
        }
        for header in [plain, spaced] {
            let file = file(header, &data);
            let t = Tensors::parse(&file).unwrap();
            assert_eq!(t.tensor("a").unwrap().data, &data[8..24]);
            assert_eq!(t.tensor("b").unwrap().shape, [4]);
        }
        // A repeated name: serde_json's reading (the last one).
        assert!(
            scan::header(br#"{"a":{"dtype":"U8","shape":[24],"data_offsets":[0,24]},"a":{"dtype":"U8","shape":[24],"data_offsets":[0,24]}}"#)
                .is_none()
        );
        let mut huge = u64::MAX.to_le_bytes().to_vec();
        huge.extend_from_slice(b"{}");
        assert!(
            Tensors::parse(&huge)
                .err()
                .expect("refused")
                .to_string()
                .contains("does not fit")
        );
    }
}
