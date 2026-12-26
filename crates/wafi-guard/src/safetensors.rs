//! The safetensors format (Hugging Face): an 8-byte little-endian header
//! length, a JSON header giving each tensor's type, shape and byte range,
//! then the bytes. Read here rather than with a third-party crate; checked
//! as strictly: the header's size, every tensor's type, its size against
//! its shape, and ranges that lie in the file and cover it exactly once.
//!
//! The header is read by a small JSON reader straight into the entries; it
//! refuses repeated keys (tensor names, fields, `__metadata__`'s: another
//! reader could take another of them) and `__metadata__` that is not an
//! object of text. A header it cannot read, or that fails a check, gets
//! `serde_json`'s reading for the message (the reference's).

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
        let header = &file[8..8 + length];
        match scan::header(header) {
            // (A check failing is said as the reference says it, below.)
            scan::Header::Read(entries) if check(&entries, data).is_ok() => {
                return Ok(Self { data, entries });
            }
            scan::Header::Read(_) | scan::Header::Other => {}
            scan::Header::Refused(why) => {
                // (A header that is not JSON at all is said to be so.)
                serde_json::from_slice::<serde_json::Value>(header)
                    .context("safetensors header is not JSON")?;
                bail!("safetensors header: {why}")
            }
        }
        // Only for the message: what the scanner did not take, the reference
        // refuses too.
        Self::reference(header, data).and_then(|_| bail!("safetensors header not understood"))
    }

    /// `serde_json`'s reading of the header, for its messages.
    fn reference(header: &[u8], data: &[u8]) -> anyhow::Result<HashMap<String, Entry>> {
        let header: serde_json::Value =
            serde_json::from_slice(header).context("safetensors header is not JSON")?;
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
        Ok(entries)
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
    // (Overflowing dimensions are refused even beside a zero one.)
    let elements = shape
        .iter()
        .filter(|&&d| d != 0)
        .try_fold(1usize, |n, d| n.checked_mul(*d))
        .with_context(|| format!("{name}: shape overflows"))?
        * usize::from(!shape.contains(&0));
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

/// The header read by a JSON reader that refuses what `serde_json` would
/// let pass silently (repeated names: one would win; `__metadata__` that
/// is not text by text). Headers it cannot read as safetensors headers
/// (invalid JSON, fields of other types) are left to `serde_json`, whose
/// messages are the reference.
mod scan {
    use std::borrow::Cow;
    use std::collections::{HashMap, HashSet};

    use super::Entry;

    pub(super) enum Header {
        Read(HashMap<String, Entry>),
        Refused(String),
        /// Not read here: `serde_json` says why.
        Other,
    }

    enum Stop {
        Refused(String),
        Other,
    }

    type Scan<T> = Result<T, Stop>;

    fn other<T>() -> Scan<T> {
        Err(Stop::Other)
    }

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

        fn peek(&mut self) -> Option<u8> {
            self.space();
            self.bytes.get(self.at).copied()
        }

        /// A string, its escapes undone.
        fn string(&mut self) -> Scan<Cow<'h, str>> {
            if !self.eat(b'"') {
                return other();
            }
            let start = self.at;
            let rest = &self.bytes[start..];
            let Some(end) = rest
                .iter()
                .position(|&b| b == b'"' || b == b'\\' || b < 0x20)
            else {
                return other();
            };
            if rest[end] == b'"' {
                self.at += end + 1;
                return std::str::from_utf8(&rest[..end])
                    .map(Cow::Borrowed)
                    .or_else(|_| other());
            }
            // Escapes: copied out.
            let mut out = Vec::with_capacity(end + 8);
            loop {
                match self.bytes.get(self.at) {
                    None => return other(),
                    Some(b'"') => {
                        self.at += 1;
                        return String::from_utf8(out).map(Cow::Owned).or_else(|_| other());
                    }
                    Some(&b) if b < 0x20 => return other(),
                    Some(b'\\') => {
                        let e = self.bytes.get(self.at + 1).copied();
                        self.at += 2;
                        let c = match e {
                            Some(b'"') => '"',
                            Some(b'\\') => '\\',
                            Some(b'/') => '/',
                            Some(b'b') => '\u{8}',
                            Some(b'f') => '\u{c}',
                            Some(b'n') => '\n',
                            Some(b'r') => '\r',
                            Some(b't') => '\t',
                            Some(b'u') => {
                                let high = self.hex4()?;
                                let code = if (0xD800..0xDC00).contains(&high) {
                                    if self.bytes.get(self.at..self.at + 2) != Some(b"\\u") {
                                        return other();
                                    }
                                    self.at += 2;
                                    let low = self.hex4()?;
                                    if !(0xDC00..0xE000).contains(&low) {
                                        return other();
                                    }
                                    0x10000 + ((high - 0xD800) << 10) + (low - 0xDC00)
                                } else {
                                    high
                                };
                                match char::from_u32(code) {
                                    Some(c) => c,
                                    None => return other(),
                                }
                            }
                            _ => return other(),
                        };
                        out.extend_from_slice(c.encode_utf8(&mut [0; 4]).as_bytes());
                    }
                    Some(&b) => {
                        out.push(b);
                        self.at += 1;
                    }
                }
            }
        }

        fn hex4(&mut self) -> Scan<u32> {
            let Some(digits) = self.bytes.get(self.at..self.at + 4) else {
                return other();
            };
            if !digits.iter().all(u8::is_ascii_hexdigit) {
                return other();
            }
            self.at += 4;
            let digits = std::str::from_utf8(digits).expect("ASCII");
            u32::from_str_radix(digits, 16).or_else(|_| other())
        }

        /// A non-negative integer as JSON writes it (no leading zeros).
        fn integer(&mut self) -> Scan<usize> {
            self.space();
            let rest = &self.bytes[self.at..];
            let digits = rest.iter().take_while(|b| b.is_ascii_digit()).count();
            if digits == 0
                || (digits > 1 && rest[0] == b'0')
                || matches!(rest.get(digits), Some(b'.' | b'e' | b'E'))
            {
                return other();
            }
            let mut n: u64 = 0;
            for &d in &rest[..digits] {
                let Some(next) = n
                    .checked_mul(10)
                    .and_then(|n| n.checked_add(u64::from(d - b'0')))
                else {
                    return other();
                };
                n = next;
            }
            self.at += digits;
            usize::try_from(n).or_else(|_| other())
        }

        fn integers(&mut self) -> Scan<Vec<usize>> {
            if !self.eat(b'[') {
                return other();
            }
            let mut out = Vec::new();
            if self.eat(b']') {
                return Ok(out);
            }
            loop {
                out.push(self.integer()?);
                if self.eat(b']') {
                    return Ok(out);
                }
                if !self.eat(b',') {
                    return other();
                }
            }
        }

        /// Any JSON value, passed over (a field the reader does not use).
        fn skip(&mut self, depth: usize) -> Scan<()> {
            if depth > 64 {
                return other();
            }
            match self.peek() {
                Some(b'"') => self.string().map(drop),
                Some(b'{') => self.object(|s, _| s.skip(depth + 1)),
                Some(b'[') => {
                    self.at += 1;
                    if self.eat(b']') {
                        return Ok(());
                    }
                    loop {
                        self.skip(depth + 1)?;
                        if self.eat(b']') {
                            return Ok(());
                        }
                        if !self.eat(b',') {
                            return other();
                        }
                    }
                }
                Some(b't') => self.word(b"true"),
                Some(b'f') => self.word(b"false"),
                Some(b'n') => self.word(b"null"),
                Some(b'-' | b'0'..=b'9') => {
                    // A number as JSON writes it.
                    let rest = &self.bytes[self.at..];
                    let len = rest
                        .iter()
                        .take_while(|b| matches!(b, b'0'..=b'9' | b'-' | b'+' | b'.' | b'e' | b'E'))
                        .count();
                    let number = std::str::from_utf8(&rest[..len]).expect("ASCII");
                    if serde_json::from_str::<serde_json::Number>(number).is_err() {
                        return other();
                    }
                    self.at += len;
                    Ok(())
                }
                _ => other(),
            }
        }

        fn word(&mut self, word: &[u8]) -> Scan<()> {
            if self.bytes[self.at..].starts_with(word) {
                self.at += word.len();
                Ok(())
            } else {
                other()
            }
        }

        /// `{` then `key: value` pairs, each read by `entry`, then `}`.
        fn object(&mut self, mut entry: impl FnMut(&mut Self, &str) -> Scan<()>) -> Scan<()> {
            if !self.eat(b'{') {
                return other();
            }
            if self.eat(b'}') {
                return Ok(());
            }
            loop {
                let key = self.string()?;
                if !self.eat(b':') {
                    return other();
                }
                entry(self, &key)?;
                if self.eat(b'}') {
                    return Ok(());
                }
                if !self.eat(b',') {
                    return other();
                }
            }
        }
    }

    pub(super) fn header(bytes: &[u8]) -> Header {
        let mut s = Scanner { bytes, at: 0 };
        let mut entries = HashMap::new();
        let mut metadata = false;
        let read = s.object(|s, name| {
            if name == "__metadata__" {
                if std::mem::replace(&mut metadata, true) {
                    return Err(Stop::Refused("__metadata__ is in the header twice".into()));
                }
                if s.peek() != Some(b'{') {
                    return Err(Stop::Refused("__metadata__ is not an object".into()));
                }
                let mut keys = HashSet::new();
                return s.object(|s, key| {
                    if s.peek() != Some(b'"') {
                        return Err(Stop::Refused(format!("__metadata__: {key:?} is not text")));
                    }
                    s.string()?;
                    match keys.insert(key.to_string()) {
                        true => Ok(()),
                        false => Err(Stop::Refused(format!(
                            "__metadata__: {key:?} is in it twice"
                        ))),
                    }
                });
            }
            let (mut dtype, mut shape, mut offsets) = (None, None, None);
            s.object(|s, field| {
                let repeated = match field {
                    "dtype" => dtype.replace(s.string()?.into_owned()).is_some(),
                    "shape" => shape.replace(s.integers()?).is_some(),
                    "data_offsets" => offsets.replace(s.integers()?).is_some(),
                    _ => s.skip(0).map(|()| false)?,
                };
                match repeated {
                    false => Ok(()),
                    true => Err(Stop::Refused(format!("{name:?}: {field} is in it twice"))),
                }
            })?;
            let (Some(dtype), Some(shape), Some(offsets)) = (dtype, shape, offsets) else {
                return other();
            };
            let [begin, end] = offsets[..] else {
                return other();
            };
            let entry = Entry {
                dtype,
                shape,
                begin,
                end,
            };
            match entries.insert(name.to_string(), entry) {
                None => Ok(()),
                Some(_) => Err(Stop::Refused(format!(
                    "tensor {name:?} is in the header twice"
                ))),
            }
        });
        match read {
            Ok(()) => {
                s.space();
                if s.at == bytes.len() {
                    Header::Read(entries)
                } else {
                    Header::Other
                }
            }
            Err(Stop::Refused(why)) => Header::Refused(why),
            Err(Stop::Other) => Header::Other,
        }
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

        // The header's reader takes escapes, spacing and fields it does
        // not use; it refuses repeated keys and metadata that is not text.
        let plain = r#"{"__metadata__":{"format":"pt"},"a":{"dtype":"F32","shape":[2,2],"data_offsets":[8,24]},"b":{"dtype":"F16","shape":[4],"data_offsets":[0,8]}}"#;
        let spaced = " {\"\\u0061\" : {\"shape\": [2, 2], \"dtype\": \"F32\",\n \"data_offsets\": [8, 24], \"x\": [null, {\"y\": -1.5e3}]}, \"b\": {\"dtype\":\"F16\",\"shape\":[4],\"data_offsets\":[0,8]}}\n";
        for header in [plain, spaced] {
            assert!(matches!(
                scan::header(header.as_bytes()),
                scan::Header::Read(_)
            ));
            let file = file(header, &data);
            let t = Tensors::parse(&file).unwrap();
            assert_eq!(t.tensor("a").unwrap().data, &data[8..24]);
            assert_eq!(t.tensor("b").unwrap().shape, [4]);
        }
        let tensor = r#"{"dtype":"U8","shape":[24],"data_offsets":[0,24]}"#;
        for (header, why) in [
            (format!(r#"{{"a":{tensor},"\u0061":{tensor}}}"#), "twice"),
            (
                r#"{"a":{"dtype":"U8","dtype":"U8","shape":[24],"data_offsets":[0,24]}}"#
                    .to_string(),
                "twice",
            ),
            (
                r#"{"__metadata__":{"f":"pt","f":"np"}}"#.to_string(),
                "twice",
            ),
            (r#"{"__metadata__":{"n":1}}"#.to_string(), "not text"),
            (r#"{"__metadata__":[]}"#.to_string(), "not an object"),
            (
                r#"{"a":{"dtype":"F32","shape":[0,4294967296,4294967296],"data_offsets":[0,0]}}"#
                    .to_string(),
                "overflows",
            ),
        ] {
            let error = Tensors::parse(&file(&header, &data))
                .err()
                .expect(why)
                .to_string();
            assert!(error.contains(why), "{header}: {error}");
        }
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
