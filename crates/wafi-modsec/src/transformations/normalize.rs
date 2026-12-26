//! Normalization transformations.

use super::Transformation;
use std::borrow::Cow;

/// Whether an ASCII byte is whitespace for `char::is_whitespace`, which the
/// whitespace transformations use: tab, LF, VT, FF, CR and space.
fn is_ascii_whitespace_char(b: u8) -> bool {
    matches!(b, b'\t'..=b'\r' | b' ')
}

/// Whether two adjacent bytes of `input` are `pair`. A plain scan: the values
/// are short, and `str::contains` first builds a searcher for the pattern.
fn contains_pair(input: &str, pair: &[u8; 2]) -> bool {
    input.as_bytes().windows(2).any(|w| w == pair)
}

/// Lowercase transformation.
pub struct Lowercase;

/// As v3 and Coraza lower case a value: `A-Z` only, byte by byte (C's
/// `tolower`); every other byte stays, so a pattern written for the bytes of
/// a character still finds them.
impl Transformation for Lowercase {
    fn transform<'a>(&self, input: &'a str) -> Cow<'a, str> {
        if !input.bytes().any(|b| b.is_ascii_uppercase()) {
            return Cow::Borrowed(input);
        }
        Cow::Owned(input.to_ascii_lowercase())
    }

    // Only `A-Z` change.
    fn leaves_unchanged(&self, input: &str) -> bool {
        !input.bytes().any(|b| b.is_ascii_uppercase())
    }

    fn name(&self) -> &'static str {
        "lowercase"
    }
}

/// Uppercase transformation.
pub struct Uppercase;

/// `a-z` only, as [`Lowercase`] (v3's `toupper`).
impl Transformation for Uppercase {
    fn transform<'a>(&self, input: &'a str) -> Cow<'a, str> {
        if !input.bytes().any(|b| b.is_ascii_lowercase()) {
            return Cow::Borrowed(input);
        }
        Cow::Owned(input.to_ascii_uppercase())
    }

    // As for `lowercase`: in ASCII text only `a-z` change.
    fn leaves_unchanged(&self, input: &str) -> bool {
        !input.bytes().any(|b| b.is_ascii_lowercase())
    }

    fn name(&self) -> &'static str {
        "uppercase"
    }
}

/// Compress whitespace transformation.
pub struct CompressWhitespace;

impl Transformation for CompressWhitespace {
    fn transform<'a>(&self, input: &'a str) -> Cow<'a, str> {
        let mut result = String::new();
        let mut last_was_space = false;
        let mut modified = false;

        for c in input.chars() {
            if c.is_whitespace() {
                if !last_was_space {
                    result.push(' ');
                } else {
                    modified = true;
                }
                last_was_space = true;
            } else {
                result.push(c);
                last_was_space = false;
            }
        }

        if modified || result.chars().any(|c| c.is_whitespace() && c != ' ') {
            Cow::Owned(result)
        } else if result == input {
            Cow::Borrowed(input)
        } else {
            Cow::Owned(result)
        }
    }

    // In ASCII text the result differs only where there is whitespace other
    // than a space, or a space after a space.
    fn leaves_unchanged(&self, input: &str) -> bool {
        let mut after_space = false;
        input.bytes().all(|b| {
            let keeps =
                (b.is_ascii() && !is_ascii_whitespace_char(b)) || (b == b' ' && !after_space);
            after_space = b == b' ';
            keeps
        })
    }

    fn name(&self) -> &'static str {
        "compressWhitespace"
    }
}

/// Remove whitespace transformation.
pub struct RemoveWhitespace;

/// The length of the Unicode space of three bytes `bytes` starts with, if
/// any: U+1680, U+2000..=U+200A, U+2028, U+2029, U+202F, U+205F, U+3000.
fn unicode_space_len(bytes: &[u8]) -> Option<usize> {
    match bytes {
        [0xE1, 0x9A, 0x80, ..]
        | [0xE2, 0x80, 0x80..=0x8A | 0xA8 | 0xA9 | 0xAF, ..]
        | [0xE2, 0x81, 0x9F, ..]
        | [0xE3, 0x80, 0x80, ..] => Some(3),
        _ => None,
    }
}

/// v3's removeWhitespace, on the request's bytes: C's `isspace` and the
/// bytes 0xA0 and 0xC2 (the two of a UTF-8 no-break space, and the lead byte
/// of U+0080..=U+00BF, which v3 drops wherever it is). The other Unicode
/// spaces go too, as Coraza drops them.
impl Transformation for RemoveWhitespace {
    fn transform<'a>(&self, input: &'a str) -> Cow<'a, str> {
        if self.leaves_unchanged(input) {
            return Cow::Borrowed(input);
        }
        let bytes = crate::bytes::request_bytes(input);
        let mut out = Vec::with_capacity(bytes.len());
        let mut i = 0;
        while let Some(&b) = bytes.get(i) {
            if is_ascii_whitespace_char(b) || b == 0xA0 || b == 0xC2 {
                i += 1;
            } else if let Some(n) = unicode_space_len(&bytes[i..]) {
                i += n;
            } else {
                out.push(b);
                i += 1;
            }
        }
        if out.len() == bytes.len() {
            Cow::Borrowed(input)
        } else {
            Cow::Owned(crate::bytes::text_from_vec(out))
        }
    }

    // ASCII text without whitespace has nothing to remove.
    fn leaves_unchanged(&self, input: &str) -> bool {
        input
            .bytes()
            .all(|b| b.is_ascii() && !is_ascii_whitespace_char(b))
    }

    fn name(&self) -> &'static str {
        "removeWhitespace"
    }
}

/// Remove null bytes transformation.
pub struct RemoveNulls;

impl Transformation for RemoveNulls {
    fn transform<'a>(&self, input: &'a str) -> Cow<'a, str> {
        if !input.contains('\0') {
            return Cow::Borrowed(input);
        }
        Cow::Owned(input.replace('\0', ""))
    }

    fn name(&self) -> &'static str {
        "removeNulls"
    }
}

/// Replace null bytes with spaces transformation.
pub struct ReplaceNulls;

impl Transformation for ReplaceNulls {
    fn transform<'a>(&self, input: &'a str) -> Cow<'a, str> {
        if !input.contains('\0') {
            return Cow::Borrowed(input);
        }
        Cow::Owned(input.replace('\0', " "))
    }

    fn name(&self) -> &'static str {
        "replaceNulls"
    }
}

/// Trim transformation.
pub struct Trim;

impl Transformation for Trim {
    fn transform<'a>(&self, input: &'a str) -> Cow<'a, str> {
        let trimmed = input.trim();
        if trimmed.len() == input.len() {
            Cow::Borrowed(input)
        } else {
            Cow::Owned(trimmed.to_string())
        }
    }

    fn name(&self) -> &'static str {
        "trim"
    }
}

/// Trim left transformation.
pub struct TrimLeft;

impl Transformation for TrimLeft {
    fn transform<'a>(&self, input: &'a str) -> Cow<'a, str> {
        let trimmed = input.trim_start();
        if trimmed.len() == input.len() {
            Cow::Borrowed(input)
        } else {
            Cow::Owned(trimmed.to_string())
        }
    }

    fn name(&self) -> &'static str {
        "trimLeft"
    }
}

/// Trim right transformation.
pub struct TrimRight;

impl Transformation for TrimRight {
    fn transform<'a>(&self, input: &'a str) -> Cow<'a, str> {
        let trimmed = input.trim_end();
        if trimmed.len() == input.len() {
            Cow::Borrowed(input)
        } else {
            Cow::Owned(trimmed.to_string())
        }
    }

    fn name(&self) -> &'static str {
        "trimRight"
    }
}

/// libmodsecurity v3.0.19's `normalize_path_inplace` (`normalise_path.cc`,
/// Apache-2.0, Copyright (c) 2015 - 2021 Trustwave Holdings, Inc.), ported
/// step for step on bytes: the path read a segment at a time, runs of
/// separators as one, a self-reference (`.`) dropped, a back-reference
/// (`..`, the whole segment: `name..` is a name) removing the segment before
/// it, however many there are, never above the root; a relative path keeps
/// the back-references it cannot resolve (`../.history` stays). With `win` a
/// backslash is a separator too, written as `/`. A trailing separator is
/// kept when a segment is left. Returns v3's `changed`.
fn normalize_path_inplace(val: &mut Vec<u8>, win: bool) -> bool {
    let input_len = val.len();
    if input_len == 0 {
        return false;
    }
    let is_sep = |c: u8| c == b'/' || (win && c == b'\\');
    let (mut r, mut w) = (0usize, 0usize);
    // Segments in the output, and the leading `..` kept in a relative path
    let (mut nseg, mut nup) = (0usize, 0usize);
    // A backslash separator written as `/`
    let mut converted = false;
    let absolute = is_sep(val[0]);
    let trailing = is_sep(val[input_len - 1]);
    if absolute {
        converted |= val[0] != b'/';
        val[w] = b'/';
        w += 1;
    }
    // The first output position after the root slash
    let base = w;
    while r < input_len {
        while r < input_len && is_sep(val[r]) {
            r += 1;
        }
        if r >= input_len {
            break;
        }
        let start = r;
        while r < input_len && !is_sep(val[r]) {
            r += 1;
        }
        let len = r - start;
        if len == 1 && val[start] == b'.' {
            continue;
        }
        if len == 2 && val[start] == b'.' && val[start + 1] == b'.' {
            if nseg > nup {
                // Remove the last segment and the separator before it
                nseg -= 1;
                w -= 1;
                while w > base && val[w] != b'/' {
                    w -= 1;
                }
                continue;
            }
            if absolute {
                continue;
            }
            nup += 1;
        }
        if nseg > 0 {
            converted |= val[start - 1] != b'/';
            val[w] = b'/';
            w += 1;
        }
        val.copy_within(start..start + len, w);
        w += len;
        nseg += 1;
    }
    if trailing && nseg > 0 {
        converted |= val[input_len - 1] != b'/';
        val[w] = b'/';
        w += 1;
    }
    let changed = w != input_len || converted;
    val.truncate(w);
    changed
}

/// `path` without the directory index stream suffix (`::$INDEX_ALLOCATION`
/// or `:$I30:$INDEX_ALLOCATION`, in any case) of each segment a separator
/// follows, or `None` when it has none. Windows opens the directory itself,
/// so `.ssh::$INDEX_ALLOCATION\id_rsa` is `.ssh\id_rsa`, which a rule for
/// `.ssh/id_rsa` should see (Coraza's normalizePathWin does the same).
fn strip_directory_streams(path: &[u8]) -> Option<Vec<u8>> {
    const SUFFIXES: [&[u8]; 2] = [b"::$INDEX_ALLOCATION", b":$I30:$INDEX_ALLOCATION"];
    memchr::memchr(b'$', path)?;
    let mut out: Option<Vec<u8>> = None;
    let mut start = 0;
    for sep in memchr::memchr2_iter(b'/', b'\\', path) {
        let segment = &path[start..sep];
        let cut = SUFFIXES.iter().find_map(|suffix| {
            let keep = segment.len().checked_sub(suffix.len())?;
            segment[keep..].eq_ignore_ascii_case(suffix).then_some(keep)
        });
        if let Some(keep) = cut {
            let out = out.get_or_insert_with(|| path[..start].to_vec());
            out.extend_from_slice(&segment[..keep]);
        } else if let Some(out) = &mut out {
            out.extend_from_slice(segment);
        }
        if let Some(out) = &mut out {
            out.push(path[sep]);
        }
        start = sep + 1;
    }
    let mut out = out?;
    out.extend_from_slice(&path[start..]);
    Some(out)
}

fn normalize_path(input: &str, win: bool) -> Cow<'_, str> {
    let raw = crate::bytes::request_bytes(input);
    let mut bytes = match win.then(|| strip_directory_streams(&raw)).flatten() {
        Some(stripped) => stripped,
        None => raw.to_vec(),
    };
    // The value as v3 leaves it, whatever its `changed` says: a path ending
    // on a back-reference is normalized without setting it
    normalize_path_inplace(&mut bytes, win);
    if bytes == *raw {
        Cow::Borrowed(input)
    } else {
        // On the request's bytes (crate::bytes), made text again
        Cow::Owned(crate::bytes::text_from_vec(bytes))
    }
}

/// Normalize path transformation (Unix-style): `t:normalizePath`.
pub struct NormalizePath;

impl Transformation for NormalizePath {
    fn transform<'a>(&self, input: &'a str) -> Cow<'a, str> {
        normalize_path(input, false)
    }

    // `normalize_path_inplace` changes a value only at a repeated separator
    // or a `.` or `..` segment (a backslash is a separator for
    // `normalizePathWin`). Without those, nothing can change.
    fn leaves_unchanged(&self, input: &str) -> bool {
        !input.as_bytes().contains(&b'\\')
            && !contains_pair(input, b"//")
            && input.split('/').all(|part| part != "." && part != "..")
    }

    fn name(&self) -> &'static str {
        "normalizePath"
    }
}

/// Normalize path transformation (Windows-style, a backslash is a
/// separator): `t:normalizePathWin`.
pub struct NormalizePathWin;

impl Transformation for NormalizePathWin {
    fn transform<'a>(&self, input: &'a str) -> Cow<'a, str> {
        normalize_path(input, true)
    }

    fn leaves_unchanged(&self, input: &str) -> bool {
        !input.as_bytes().contains(&b'$') && NormalizePath.leaves_unchanged(input)
    }

    fn name(&self) -> &'static str {
        "normalizePathWin"
    }
}

/// The value with comments taken out, on its bytes: v3.0.19's
/// `remove_comments.cc` (`remove`) and `replace_comments.cc` (Apache-2.0,
/// Copyright (c) 2015 - 2021 Trustwave Holdings, Inc.). A comment opens
/// with `/*` (and for `remove`, `<!--`) and closes with `*/` (or `-->`);
/// either closes either, as in v3: closing each only with its own would hide
/// what follows `/* -->` from an HTML reading, or `<!-- */` from a SQL one
/// (Coraza does; the v3 reading loses neither). One left open is a space. For `remove`, `--` and
/// `#` comment to the line feed, which stays; `replace` puts a space where
/// each closed comment was. Openers and closers are ASCII, so the bytes kept
/// are whole characters (a stand-in is kept as it is).
fn strip_comments(input: &str, remove: bool) -> Cow<'_, str> {
    let b = input.as_bytes();
    let n = b.len();
    let at = |i: usize, s: &[u8]| b[i..].starts_with(s);
    let mut out = Vec::with_capacity(n);
    let (mut i, mut changed, mut incomment) = (0, false, false);
    while i < n {
        if !incomment {
            if at(i, b"/*") {
                (incomment, changed) = (true, true);
                i += 2;
            } else if remove && at(i, b"<!--") {
                (incomment, changed) = (true, true);
                i += 4;
            } else if remove && (at(i, b"--") || b[i] == b'#') {
                changed = true;
                i += memchr::memchr(b'\n', &b[i..]).unwrap_or(n - i);
            } else {
                out.push(b[i]);
                i += 1;
            }
        } else if at(i, b"*/") {
            incomment = false;
            i += 2;
            if !remove {
                out.push(b' ');
            }
        } else if remove && at(i, b"-->") {
            incomment = false;
            i += 3;
        } else {
            i += 1;
        }
    }
    if incomment {
        out.push(b' ');
    }
    if changed {
        Cow::Owned(String::from_utf8(out).expect("cut at ASCII bytes only"))
    } else {
        Cow::Borrowed(input)
    }
}

/// Remove comments transformation: `t:removeComments`.
pub struct RemoveComments;

impl Transformation for RemoveComments {
    fn transform<'a>(&self, input: &'a str) -> Cow<'a, str> {
        strip_comments(input, true)
    }

    // Comments open with `/*`, `<!--`, `--` or `#`; without one every
    // character is copied.
    fn leaves_unchanged(&self, input: &str) -> bool {
        !input.as_bytes().contains(&b'#')
            && !contains_pair(input, b"/*")
            && !contains_pair(input, b"--")
    }

    fn name(&self) -> &'static str {
        "removeComments"
    }
}

/// Replace comments transformation (a `/* ... */` comment becomes a space):
/// `t:replaceComments`.
pub struct ReplaceComments;

impl Transformation for ReplaceComments {
    fn transform<'a>(&self, input: &'a str) -> Cow<'a, str> {
        strip_comments(input, false)
    }

    // A comment opens with `/*`; without one every character is copied.
    fn leaves_unchanged(&self, input: &str) -> bool {
        !contains_pair(input, b"/*")
    }

    fn name(&self) -> &'static str {
        "replaceComments"
    }
}

/// Remove comment characters transformation.
pub struct RemoveCommentsChar;

impl Transformation for RemoveCommentsChar {
    fn transform<'a>(&self, input: &'a str) -> Cow<'a, str> {
        // Remove /*, */, --, and #
        let mut result = input.to_string();
        result = result.replace("/*", "");
        result = result.replace("*/", "");
        result = result.replace("--", "");
        result = result.replace('#', "");

        if result == input {
            Cow::Borrowed(input)
        } else {
            Cow::Owned(result)
        }
    }

    // None of the four replaced patterns occurs.
    fn leaves_unchanged(&self, input: &str) -> bool {
        !input.as_bytes().contains(&b'#')
            && !contains_pair(input, b"/*")
            && !contains_pair(input, b"*/")
            && !contains_pair(input, b"--")
    }

    fn name(&self) -> &'static str {
        "removeCommentsChar"
    }
}

/// SQL hex decode transformation, v3.0.19's `sql_hex_decode.cc`
/// (Apache-2.0, Copyright (c) 2015 - 2021 Trustwave Holdings, Inc.): `0x`
/// or `0X` and a hex digit start a literal, all its digits decoded to bytes;
/// an odd number of digits has an implied leading 0 (`0x93c` is `09 3c`,
/// `0x9` is `09`). Everything else is copied as it is.
pub struct SqlHexDecode;

impl Transformation for SqlHexDecode {
    fn transform<'a>(&self, input: &'a str) -> Cow<'a, str> {
        let raw = crate::bytes::request_bytes(input);
        let b = &*raw;
        let digit = |j: usize| b.get(j).copied().and_then(super::decode::hex_value);
        let mut result = Vec::with_capacity(b.len());
        let mut modified = false;
        let mut i = 0;
        while i < b.len() {
            if b[i] == b'0' && matches!(b.get(i + 1), Some(b'x' | b'X')) && digit(i + 2).is_some() {
                i += 2;
                let mut end = i;
                while digit(end).is_some() {
                    end += 1;
                }
                if (end - i) % 2 != 0 {
                    result.push(digit(i).expect("a digit"));
                    i += 1;
                }
                while i < end {
                    // The byte itself, not the character of its number
                    result.push(digit(i).expect("a digit") * 16 + digit(i + 1).expect("a digit"));
                    i += 2;
                }
                modified = true;
            } else {
                result.push(b[i]);
                i += 1;
            }
        }

        if modified {
            Cow::Owned(crate::bytes::text_from_vec(result))
        } else {
            Cow::Borrowed(input)
        }
    }

    // Decoding starts at `0x` or `0X`; without one every character is copied.
    fn leaves_unchanged(&self, input: &str) -> bool {
        !contains_pair(input, b"0x") && !contains_pair(input, b"0X")
    }

    fn name(&self) -> &'static str {
        "sqlHexDecode"
    }
}

/// The 7-bit parity transformations, v3.0.19's `parity_even_7bit.h`,
/// `parity_odd_7bit.cc` and `parity_zero_7bit.cc` (Apache-2.0, Copyright
/// (c) 2015 - 2021 Trustwave Holdings, Inc.), on the request's bytes: the
/// top bit of every byte set to make the byte's parity even or odd, or
/// cleared. Every non-empty value is changed, as in v3.
#[derive(Clone, Copy)]
pub enum Parity7bit {
    /// `t:parityEven7bit`
    Even,
    /// `t:parityOdd7bit`
    Odd,
    /// `t:parityZero7bit`
    Zero,
}

impl Transformation for Parity7bit {
    fn transform<'a>(&self, input: &'a str) -> Cow<'a, str> {
        if input.is_empty() {
            return Cow::Borrowed(input);
        }
        let mut bytes = crate::bytes::request_bytes(input).into_owned();
        for byte in &mut bytes {
            let x = *byte;
            // The parity of all eight bits, the top one included, as in v3
            let odd = (0x6996u16 >> ((x ^ (x >> 4)) & 0xf)) & 1 == 1;
            *byte = match self {
                Parity7bit::Even if odd => x | 0x80,
                Parity7bit::Odd if !odd => x | 0x80,
                _ => x & 0x7f,
            };
        }
        Cow::Owned(crate::bytes::text_from_vec(bytes))
    }

    fn name(&self) -> &'static str {
        match self {
            Parity7bit::Even => "parityEven7bit",
            Parity7bit::Odd => "parityOdd7bit",
            Parity7bit::Zero => "parityZero7bit",
        }
    }
}

/// Serialize non-ASCII code points as IIS-style %u escapes: libmodsecurity
/// v3.0.19's `utf8_to_unicode.cc` (Apache-2.0, Copyright (c) 2015 - 2021
/// Trustwave Holdings, Inc.), ported on the request's bytes. A lead byte
/// with its continuation bytes is that code point, unchecked for overlong
/// forms and surrogates (`C0 AF` is `%u002f`); a lead byte without them is
/// dropped; any other byte from 0x80 up (a continuation byte, `F5`..`FF`,
/// `F4` past U+10FFFF) is kept as it is; a NUL before the last byte is
/// dropped.
pub struct Utf8ToUnicode;

impl Transformation for Utf8ToUnicode {
    fn transform<'a>(&self, input: &'a str) -> Cow<'a, str> {
        // Nothing to do for ASCII without a NUL but at the end (a stand-in
        // is not ASCII), told in one pass
        let ascii = input.as_bytes();
        if let Some((last, rest)) = ascii.split_last() {
            if *last < 0x80 && rest.iter().all(|&c| c.wrapping_sub(1) < 0x7F) {
                return Cow::Borrowed(input);
            }
        } else {
            return Cow::Borrowed(input);
        }
        let b = crate::bytes::request_bytes(input);
        let n = b.len();
        let cont = |i: usize| b.get(i).is_some_and(|&c| c & 0xC0 == 0x80);
        let six = |i: usize| u32::from(b[i] & 0x3F);
        let escape = |out: &mut Vec<u8>, code: u32| {
            use std::io::Write;
            write!(out, "%u{code:04x}").expect("writing to a Vec");
        };
        let mut out = Vec::with_capacity(n * 2);
        let mut i = 0;
        while i < n {
            let c = b[i];
            i += match c {
                // v3 writes it where the next byte goes
                0x00 if i + 1 < n => 1,
                0x00..=0x7F => {
                    out.push(c);
                    1
                }
                0xC0..=0xDF if cont(i + 1) => {
                    escape(&mut out, u32::from(c & 0x1F) << 6 | six(i + 1));
                    2
                }
                0xE0..=0xEF if cont(i + 1) && cont(i + 2) => {
                    escape(
                        &mut out,
                        u32::from(c & 0x0F) << 12 | six(i + 1) << 6 | six(i + 2),
                    );
                    3
                }
                0xF0..=0xF4 if cont(i + 1) && cont(i + 2) && cont(i + 3) => {
                    if c == 0xF4 && b[i + 1] >= 0x90 {
                        out.push(c);
                        1
                    } else {
                        escape(
                            &mut out,
                            u32::from(c & 0x07) << 18
                                | six(i + 1) << 12
                                | six(i + 2) << 6
                                | six(i + 3),
                        );
                        4
                    }
                }
                // A lead byte without its continuation bytes
                0xC0..=0xF4 => 1,
                _ => {
                    out.push(c);
                    1
                }
            };
        }
        // A byte kept that is not UTF-8 stays itself (crate::bytes)
        Cow::Owned(crate::bytes::text_from_vec(out))
    }

    fn name(&self) -> &'static str {
        "utf8ToUnicode"
    }
}

/// Command line normalization transformation.
pub struct CmdLine;

impl Transformation for CmdLine {
    /// Normalise a Windows/Unix command line the way ModSecurity does.
    ///
    /// The steps, and the order, are ModSecurity's:
    ///
    /// 1. delete backslashes, double quotes, single quotes and carets, which
    ///    a shell treats as noise but which break naive pattern matching;
    /// 2. turn commas, semicolons and any run of whitespace into a single
    ///    space;
    /// 3. delete a space that immediately precedes `/` or `(`;
    /// 4. lowercase everything else.
    ///
    /// Step 3 is the one that matters most and was previously missing: CRS
    /// regexes are written against the collapsed form. Rule 932140 looks for
    /// `in\(`, with no space, so `for %v in (set) do cmd` only matches once
    /// `in (set)` has become `in(set)`.
    fn transform<'a>(&self, input: &'a str) -> Cow<'a, str> {
        let mut result = String::with_capacity(input.len());
        // Whether the last character written was a space we introduced, and so
        // may still be removed by a following `/` or `(`.
        let mut pending_space = false;

        for c in input.chars() {
            match c {
                // Deleted outright.
                '\\' | '"' | '\'' | '^' => {}
                // Separators and whitespace collapse to one space.
                ',' | ';' => {
                    if !pending_space {
                        result.push(' ');
                        pending_space = true;
                    }
                }
                c if c.is_whitespace() => {
                    if !pending_space {
                        result.push(' ');
                        pending_space = true;
                    }
                }
                // A space before either of these is dropped.
                '/' | '(' => {
                    if pending_space {
                        result.pop();
                    }
                    pending_space = false;
                    result.push(c);
                }
                _ => {
                    pending_space = false;
                    result.extend(c.to_lowercase());
                }
            }
        }

        if result == input {
            Cow::Borrowed(input)
        } else {
            Cow::Owned(result)
        }
    }

    // The four steps of `transform`, as a test for ASCII text that none of
    // them touches: no deleted character, no separator or whitespace other
    // than a single space, no space before `/` or `(`, no uppercase letter.
    fn leaves_unchanged(&self, input: &str) -> bool {
        let mut after_space = false;
        input.bytes().all(|b| {
            let keeps = match b {
                b'\\' | b'"' | b'\'' | b'^' | b',' | b';' => false,
                b' ' | b'/' | b'(' => !after_space,
                _ => b.is_ascii() && !is_ascii_whitespace_char(b) && !b.is_ascii_uppercase(),
            };
            after_space = b == b' ';
            keeps
        })
    }

    fn name(&self) -> &'static str {
        "cmdLine"
    }
}

/// Escape sequence decode transformation.
pub struct EscapeSeqDecode;

/// libmodsecurity v3's `ansi_c_sequences_decode_inplace`
/// (`escape_seq_decode.cc`, Apache-2.0, Copyright (c) 2015 - 2021 Trustwave
/// Holdings, Inc.), ported on bytes: `\\a \\b \\f \\n \\r \\t \\v \\\\ \\? \\' \\"`,
/// `\\xHH` and up to three octal digits; any other escaped byte is that byte,
/// its backslash dropped; a lone trailing backslash stays.
impl Transformation for EscapeSeqDecode {
    fn transform<'a>(&self, input: &'a str) -> Cow<'a, str> {
        if !input.contains('\\') {
            return Cow::Borrowed(input);
        }
        // The request's bytes (crate::bytes)
        let raw = crate::bytes::request_bytes(input);
        let b = &*raw;
        let len = b.len();
        let hex = |c: u8| (c as char).to_digit(16).map(|d| d as u8);
        let oct = |c: u8| (b'0'..=b'7').contains(&c);
        let mut out = Vec::with_capacity(len);
        let mut i = 0;
        while i < len {
            if b[i] != b'\\' || i + 1 >= len {
                out.push(b[i]);
                i += 1;
                continue;
            }
            let simple = match b[i + 1] {
                b'a' => Some(0x07),
                b'b' => Some(0x08),
                b'f' => Some(0x0c),
                b'n' => Some(b'\n'),
                b'r' => Some(b'\r'),
                b't' => Some(b'\t'),
                b'v' => Some(0x0b),
                b'\\' => Some(b'\\'),
                b'?' => Some(b'?'),
                b'\'' => Some(b'\''),
                b'"' => Some(b'"'),
                _ => None,
            };
            if let Some(c) = simple {
                out.push(c);
                i += 2;
                continue;
            }
            if b[i + 1] == b'x' || b[i + 1] == b'X' {
                if i + 3 < len {
                    if let (Some(h), Some(l)) = (hex(b[i + 2]), hex(b[i + 3])) {
                        out.push(h * 16 + l);
                        i += 4;
                        continue;
                    }
                }
            } else if oct(b[i + 1]) {
                let mut j = 0;
                let mut value: u32 = 0;
                while i + 1 + j < len && j < 3 {
                    value = value * 8 + u32::from(b[i + 1 + j] - b'0');
                    j += 1;
                    if i + 1 + j >= len || !oct(b[i + 1 + j]) {
                        break;
                    }
                }
                out.push(value as u8);
                i += 1 + j;
                continue;
            }
            // Not an encoding: the byte, without its backslash
            out.push(b[i + 1]);
            i += 2;
        }
        // A decoded byte that is not UTF-8 (`\xff`) is kept as itself
        // (crate::bytes)
        Cow::Owned(crate::bytes::text_from_vec(out))
    }

    // Every character but `\` is copied.
    fn leaves_unchanged(&self, input: &str) -> bool {
        !input.as_bytes().contains(&b'\\')
    }

    fn name(&self) -> &'static str {
        "escapeSeqDecode"
    }
}

/// SHA-256 hash transformation.
pub struct Sha256;

impl Transformation for Sha256 {
    fn transform<'a>(&self, input: &'a str) -> Cow<'a, str> {
        use sha2::{Digest, Sha256 as Sha256Hasher};
        let mut hasher = Sha256Hasher::new();
        hasher.update(crate::bytes::request_bytes(input));
        let result = hasher.finalize();
        Cow::Owned(wafi_common::hex::encode(result))
    }

    fn name(&self) -> &'static str {
        "sha256"
    }
}

#[cfg(test)]
mod tests {

    /// `0xHH` is the byte, as v3 writes it (sql_hex_decode.cc:52), not the
    /// Latin-1 character of that number.
    #[test]
    fn sql_hex_decode_writes_bytes() {
        let out = SqlHexDecode.transform("0xff41 0xc3a9");
        assert_eq!(&*crate::bytes::request_bytes(&out), b"\xffA \xc3\xa9");
    }

    /// v3 decodes `0x`/`0X` followed by pairs of hex digits and copies the
    /// rest as it is: an odd trailing digit, and a `0x` before fewer than two
    /// digits (sql_hex_decode.cc:45-58).
    #[test]
    fn sql_hex_decode_copies_what_is_no_literal() {
        let d = |s| SqlHexDecode.transform(s).into_owned();
        // A literal's digits run to the first other byte, an odd count with
        // a leading 0 implied
        assert_eq!(d("0x00exec"), "\0\u{e}xec");
        assert_eq!(d("0x414"), "\u{4}\u{14}");
        assert_eq!(d("0X4142"), "AB");
        assert_eq!(d("0x4"), "\u{4}");
        assert_eq!(d("a0x41b"), "a\u{4}\u{1b}");
        assert_eq!(d("0x"), "0x");
        assert_eq!(d("0xg1 0X"), "0xg1 0X");
        assert!(!SqlHexDecode.leaves_unchanged("0X41"));
        assert!(SqlHexDecode.leaves_unchanged("0 x41"));
        assert!(matches!(SqlHexDecode.transform("0xg"), Cow::Borrowed(_)));
    }

    /// v3.0.19's remove_comments.cc and replace_comments.cc
    #[test]
    fn comments_go_as_v3_takes_them_out() {
        let rm = |s| RemoveComments.transform(s).into_owned();
        let rp = |s| ReplaceComments.transform(s).into_owned();
        assert_eq!(rp("a/*x*/b"), "a b");
        assert_eq!(rp("Before /* Test\nCase"), "Before  ");
        assert_eq!(rm("a/*x*/b"), "ab");
        assert_eq!(rm("Before /* Test\nCase"), "Before  ");
        assert_eq!(rm("foo<!-- c 1 --><!-- c 2 -->bar"), "foobar");
        assert_eq!(rm("0 -- comment\nUNION SELECT"), "0 \nUNION SELECT");
        assert_eq!(rm("0 # comment\r\nUNION SELECT"), "0 \nUNION SELECT");
        assert_eq!(rm("a -- /* x\nb */c"), "a \nb */c");
        assert_eq!(rm("a-->b\nc"), "a\nc");
        assert_eq!(rm("a<!--x\ny-->z"), "az");
        // Either closer ends a comment
        assert_eq!(rm("a/*x-->b"), "ab");
        assert!(matches!(
            RemoveComments.transform("plain"),
            Cow::Borrowed(_)
        ));
        // A stand-in is kept as it is
        let value = crate::bytes::text(b"\xff/*x*/\xfe");
        assert_eq!(rp(&value), crate::bytes::text(b"\xff \xfe"));
    }

    /// v3.0.19's sql_hex_decode.cc: odd lengths have an implied leading 0
    #[test]
    fn sql_hex_literals_of_odd_length_decode() {
        let d = |s| crate::bytes::request_bytes(&SqlHexDecode.transform(s)).into_owned();
        assert_eq!(d("0x9"), b"\t");
        assert_eq!(d("0x93c62 x"), b"\t<b x");
        assert_eq!(d("SELECT 0X94142,0x4344 FROM t"), b"SELECT \tAB,CD FROM t");
        assert_eq!(d("0x0 0x03c"), b"\x00 \x00<");
        assert_eq!(d("0x41420x4344"), b"\x04\x14 x4344");
        assert_eq!(d("0x"), b"0x");
        assert_eq!(d("0xg"), b"0xg");
    }

    /// v3.0.19's parity_even_7bit.h, parity_odd_7bit.cc, parity_zero_7bit.cc
    #[test]
    fn parity_sets_or_clears_the_top_bit() {
        let t = |p: Parity7bit, s: &[u8]| {
            crate::bytes::request_bytes(&p.transform(&crate::bytes::text(s))).into_owned()
        };
        assert_eq!(t(Parity7bit::Even, b"abc0"), b"\xe1\xe2c0");
        assert_eq!(t(Parity7bit::Odd, b"abc0"), b"ab\xe3\xb0");
        assert_eq!(t(Parity7bit::Zero, b"\xc2\x80\x00\xc3\xbf"), b"B\x00\x00C?");
        assert!(matches!(Parity7bit::Even.transform(""), Cow::Borrowed(_)));
    }

    /// libmodsecurity v3.0.19's normalize_path_inplace, as ported
    #[test]
    fn paths_normalize_as_modsecurity() {
        let n = |s| NormalizePath.transform(s).into_owned();
        let w = |s| NormalizePathWin.transform(s).into_owned();
        assert_eq!(n("/a/b/../c"), "/a/c");
        assert_eq!(n("/a/./b"), "/a/b");
        assert_eq!(n("/a//b"), "/a/b");
        assert_eq!(n("/../x"), "/x", "not above the root");
        assert_eq!(
            n("../.history"),
            "../.history",
            "a relative back-reference stays"
        );
        assert_eq!(n("a\\..\\b"), "a\\..\\b", "a backslash is not a separator");
        assert_eq!(w("a\\..\\b"), "b");
        assert_eq!(w("..\\pineapple"), "../pineapple");
        assert_eq!(n("/a/b/"), "/a/b/", "a trailing slash kept");
        // Ending on a back-reference
        assert_eq!(n("/a/b/.."), "/a");
        assert_eq!(n("/foo/.."), "/");
        assert_eq!(n("a/.."), "");
        // A back-reference is the whole segment: `name..` is a name
        assert_eq!(n("/etc/passwd.."), "/etc/passwd..");
        assert_eq!(n("ab../cd"), "ab../cd");
        assert!(NormalizePath.leaves_unchanged("ab../cd"));
        assert!(NormalizePath.leaves_unchanged("/a/file.txt/b"));
        assert!(!NormalizePath.leaves_unchanged("/a/../b"));
        // Back-references resolved however many there are
        assert_eq!(n("a/../b/../secret/x"), "secret/x");
        assert_eq!(n("/a/b/c/../../../../d"), "/d");
        assert_eq!(n("../../a/../b"), "../../b");
        // Runs of separators, backslashes too for Windows, are one
        assert_eq!(w("a\\\\\\b\\/c"), "a/b/c");
        assert_eq!(w("\\\\server\\share"), "/server/share");
        assert_eq!(n("//a///b//"), "/a/b/");
        assert_eq!(n("/"), "/");
        assert_eq!(n("./"), "");
        let mut value = b"/a/b/..".to_vec();
        assert!(normalize_path_inplace(&mut value, false));
        assert_eq!(value, b"/a");
        let mut value = b"/a/b".to_vec();
        assert!(!normalize_path_inplace(&mut value, false));
        let mut value = b"\\a".to_vec();
        assert!(normalize_path_inplace(&mut value, true));
        assert_eq!(value, b"/a");
    }

    /// libmodsecurity v3's ansi_c_sequences_decode_inplace, as ported
    #[test]
    fn escape_sequences_decode_as_modsecurity() {
        let d = |s| EscapeSeqDecode.transform(s).into_owned();
        assert_eq!(d(r#"1;.\"shell"#), r#"1;."shell"#);
        assert_eq!(d(r"1;.\'shell"), "1;.'shell");
        assert_eq!(d(r"\a\b\f\n\r\t\v\\\?"), "\u{7}\u{8}\u{c}\n\r\t\u{b}\\?");
        assert_eq!(d(r"\x41\101\0"), "AA\0");
        assert_eq!(
            d(r"\q\xZZ"),
            "qxZZ",
            "not an encoding: the byte, no backslash"
        );
        assert_eq!(d("tail\\"), "tail\\", "a lone trailing backslash stays");
    }
    use super::*;

    #[test]
    fn utf8_to_unicode_encodes_non_ascii_code_points() {
        let t = Utf8ToUnicode;
        assert_eq!(t.transform("École Ａ 🍺"), "%u00c9cole %uff21 %u1f37a");
        assert!(matches!(t.transform("ASCII%20\0"), Cow::Borrowed(_)));
    }

    /// v3.0.19's reading of bytes that are not UTF-8, on the request's
    /// bytes (stand-ins read back as theirs).
    #[test]
    fn utf8_to_unicode_reads_the_request_bytes_as_v3_does() {
        let t = |bytes: &[u8]| {
            let value = crate::bytes::text(bytes);
            let out = Utf8ToUnicode.transform(&value);
            crate::bytes::request_bytes(&out).into_owned()
        };
        // Overlong and surrogate forms are code points too
        assert_eq!(t(b"/\xc0\xaf"), b"/%u002f");
        assert_eq!(t(b"\xed\xa0\x80"), b"%ud800");
        // A lead byte without its continuation bytes is dropped (the
        // continuation bytes it has are then kept, below)
        assert_eq!(t(b"a\xc3b"), b"ab");
        assert_eq!(t(b"a\xe2\x82"), b"a\x82");
        // Other bytes from 0x80 up are kept, as themselves
        assert_eq!(t(b"\x80x\xff"), b"\x80x\xff");
        assert_eq!(t(b"\xf4\x90\x80\x80"), b"\xf4\x90\x80\x80");
        // A NUL is dropped unless it is the last byte
        assert_eq!(t(b"a\0b\0"), b"ab\0");
        // The UTF-8 of a stand-in is a code point like any other
        assert_eq!(t("\u{f7a0}".as_bytes()), b"%uf7a0");
    }

    #[test]
    fn test_lowercase() {
        let t = Lowercase;
        assert_eq!(t.transform("Hello World"), "hello world");
        assert_eq!(t.transform("already lower"), "already lower");
        // Bytes outside A-Z stay, as v3's `tolower` leaves them.
        assert_eq!(t.transform("ÉCOLE \u{212A}"), "École \u{212A}");
        assert_eq!(Uppercase.transform("école"), "éCOLE");
    }

    #[test]
    fn test_compress_whitespace() {
        let t = CompressWhitespace;
        assert_eq!(t.transform("hello   world"), "hello world");
        assert_eq!(t.transform("a\t\nb"), "a b");
    }

    #[test]
    fn test_remove_whitespace() {
        let t = RemoveWhitespace;
        assert_eq!(t.transform("hello world"), "helloworld");
        let bytes = |v: &[u8]| {
            let out = t.transform(&crate::bytes::text(v)).into_owned();
            crate::bytes::request_bytes(&out).into_owned()
        };
        // v3 drops the bytes 0xA0 and 0xC2 wherever they are.
        assert_eq!(bytes(b"union\xa0select"), b"unionselect");
        assert_eq!(bytes("union\u{a0}select".as_bytes()), b"unionselect");
        assert_eq!(bytes("\u{a9}".as_bytes()), b"\xa9");
        // Other Unicode spaces go as well.
        assert_eq!(t.transform("a\u{2003}b\u{3000}c"), "abc");
        assert_eq!(t.transform("\u{2010}"), "\u{2010}");
    }

    /// Either terminator ends either comment (v3): what an HTML reading of
    /// `/* -->` shows stays.
    #[test]
    fn either_terminator_ends_a_comment() {
        assert_eq!(RemoveComments.transform("<b>/* --><script>"), "<b><script>");
        assert_eq!(RemoveComments.transform("<!-- */SELECT"), "SELECT");
    }

    #[test]
    fn test_normalize_path() {
        let t = NormalizePath;
        assert_eq!(t.transform("/a/b/../c"), "/a/c");
        assert_eq!(t.transform("/a//b/./c"), "/a/b/c");
        // A backslash is a separator for normalizePathWin alone, as in
        // ModSecurity
        assert_eq!(t.transform("a\\b\\c"), "a\\b\\c");
        assert_eq!(NormalizePathWin.transform("a\\b\\c"), "a/b/c");
    }

    /// A directory stream suffix is the directory itself (Coraza's cases).
    #[test]
    fn normalize_path_win_drops_directory_streams() {
        let t = NormalizePathWin;
        assert_eq!(
            t.transform(r".ssh::$INDEX_ALLOCATION\id_rsa"),
            ".ssh/id_rsa"
        );
        assert_eq!(t.transform(".ssh::$index_allocation/id_rsa"), ".ssh/id_rsa");
        assert_eq!(
            t.transform(r"C:\windows::$INDEX_ALLOCATION\repair\setup.log"),
            "C:/windows/repair/setup.log"
        );
        assert_eq!(
            t.transform(r"ab:s1\b:$I30:$INDEX_ALLOCATION\c"),
            "ab:s1/b/c"
        );
        // Only a segment a separator follows, and only for normalizePathWin.
        assert_eq!(
            t.transform("a/b::$INDEX_ALLOCATION"),
            "a/b::$INDEX_ALLOCATION"
        );
        assert_eq!(t.transform("a/$x/b"), "a/$x/b");
        assert_eq!(
            NormalizePath.transform("b::$INDEX_ALLOCATION/c"),
            "b::$INDEX_ALLOCATION/c"
        );
    }

    #[test]
    fn normalize_path_win_uses_forward_slashes() {
        let t = NormalizePathWin;
        assert_eq!(t.transform("/var/log"), "/var/log");
        assert_eq!(t.transform(r"C:\temp\..\docs/file"), "C:/docs/file");
    }

    #[test]
    fn test_cmdline() {
        let t = CmdLine;
        // Caret is the Windows escape character - it is simply removed.
        assert_eq!(t.transform("echo^hello"), "echohello");
        // Backslashes and quotes are deleted, not replaced.
        assert_eq!(t.transform(r"c:\\windows\\system32"), "c:windowssystem32");
        assert_eq!(t.transform("\"cat\" '/etc/passwd'"), "cat/etc/passwd");
        // Commas and semicolons become a space; runs collapse to one.
        assert_eq!(t.transform("DIR,,,X"), "dir x");
        assert_eq!(t.transform("a \t\n b"), "a b");
        // A space before `/` or `(` is deleted -- this is what CRS regexes are
        // written against, e.g. 932140 matching `in\(`.
        assert_eq!(t.transform("CMD;/C"), "cmd/c");
        assert_eq!(t.transform("CMD,/C;DIR"), "cmd/c dir");
        assert_eq!(
            t.transform("for %v in (set) do cmd"),
            "for %v in(set) do cmd"
        );
        assert_eq!(t.transform("cat /etc/passwd"), "cat/etc/passwd");
        // Nothing to change: borrowed, not reallocated.
        assert!(matches!(t.transform("already normal"), Cow::Borrowed(_)));
    }
}
