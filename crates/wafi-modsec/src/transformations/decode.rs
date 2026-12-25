//! Decoding transformations.

use super::Transformation;
use super::unicode_map::UnicodeMap;
use std::borrow::Cow;
use std::sync::Arc;

/// Whether `bytes` has no `byte`: eight bytes at a time with integer
/// arithmetic through a short value, a vector search (memchr's, for the
/// CPU it runs on) through a longer one.
#[inline(always)]
fn lacks(bytes: &[u8], byte: u8) -> bool {
    if bytes.len() >= 64 {
        return memchr::memchr(byte, bytes).is_none();
    }
    let (words, rest) = bytes.as_chunks::<8>();
    let pattern = u64::from_ne_bytes([byte; 8]);
    words
        .iter()
        .all(|w| !has_zero_byte(u64::from_ne_bytes(*w) ^ pattern))
        && !rest.contains(&byte)
}

/// Whether `bytes` has neither `one` nor `other`, as [`lacks`].
#[inline(always)]
fn lacks2(bytes: &[u8], one: u8, other: u8) -> bool {
    if bytes.len() >= 64 {
        return memchr::memchr2(one, other, bytes).is_none();
    }
    let (words, rest) = bytes.as_chunks::<8>();
    let (p, q) = (u64::from_ne_bytes([one; 8]), u64::from_ne_bytes([other; 8]));
    words.iter().all(|w| {
        let w = u64::from_ne_bytes(*w);
        !has_zero_byte(w ^ p) && !has_zero_byte(w ^ q)
    }) && !rest.iter().any(|&b| b == one || b == other)
}

/// Whether a byte of `v` is zero (exact for whether there is one).
#[inline(always)]
fn has_zero_byte(v: u64) -> bool {
    const ONES: u64 = u64::from_ne_bytes([1; 8]);
    v.wrapping_sub(ONES) & !v & (ONES << 7) != 0
}

/// The value of an ASCII hex digit.
pub(super) fn hex_value(c: u8) -> Option<u8> {
    (c as char).to_digit(16).map(|d| d as u8)
}

/// Non-strict URL decoding on the request's bytes, as ModSecurity decodes
/// (v3 `utils::urldecode_nonstrict_inplace`, `UrlDecodeUni::inplace`): `%XX`
/// is the byte it names, an invalid or truncated escape is kept as it is, `+`
/// is a space, and with `unicode`, `%uXXXX` is decoded too, to one byte: the
/// one `map` gives the code point if it gives one. Decoded bytes that do not
/// form UTF-8 are kept as themselves (crate::bytes), so neither the rest of
/// the value nor `@validateUtf8Encoding` loses them. `None` when nothing was
/// decoded.
fn url_decode(input: &str, unicode: bool, map: Option<&UnicodeMap>) -> Option<String> {
    let raw = crate::bytes::request_bytes(input);
    let b = &*raw;
    let mut out = Vec::with_capacity(b.len());
    let mut changed = false;
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'+' {
            out.push(b' ');
            changed = true;
            i += 1;
            continue;
        }
        if b[i] != b'%' {
            out.push(b[i]);
            i += 1;
            continue;
        }
        if unicode && matches!(b.get(i + 1), Some(b'u' | b'U')) {
            // `%uXXXX`: the byte the unicode map gives the code point
            // (`SecUnicodeMapFile`), else its low byte, or the ASCII
            // character of a fullwidth form (url_decode_uni.cc:56-98)
            match hex(b.get(i + 2..i + 6)).and_then(hex_u32) {
                Some(code) => {
                    out.push(map.and_then(|m| m.get(code)).unwrap_or(low_byte(code)));
                    changed = true;
                    i += 6;
                }
                None => {
                    // Invalid or truncated: v3 copies the `%u` and goes on
                    // decoding at the character after it
                    out.extend_from_slice(&b[i..i + 2]);
                    i += 2;
                }
            }
            continue;
        }
        match (
            b.get(i + 1).copied().and_then(hex_value),
            b.get(i + 2).copied().and_then(hex_value),
        ) {
            (Some(h), Some(l)) => {
                out.push(h * 16 + l);
                i += 3;
                changed = true;
            }
            _ => {
                out.push(b'%');
                i += 1;
            }
        }
    }
    changed.then(|| crate::bytes::text_from_vec(out))
}

/// URL decode transformation.
///
/// Decodes `%XX` escapes into bytes and `+` into a space. A result that is not UTF-8 is still
/// the decoded value, its other bytes kept as themselves (crate::bytes): it
/// used to be dropped, leaving the whole value encoded, so one `%ff` hid the
/// rest of the value from every rule that decodes it.
pub struct UrlDecode;

impl Transformation for UrlDecode {
    fn transform<'a>(&self, input: &'a str) -> Cow<'a, str> {
        url_decode(input, false, None).map_or(Cow::Borrowed(input), Cow::Owned)
    }

    // Only `%` and `+` are changed.
    fn leaves_unchanged(&self, input: &str) -> bool {
        lacks2(input.as_bytes(), b'%', b'+')
    }

    fn name(&self) -> &'static str {
        "urlDecode"
    }
}

/// URL decode with Unicode support: `%XX` as bytes, as `t:urlDecode`, and
/// `%uXXXX` as the low byte of the code point, or the ASCII character of a
/// fullwidth form, as `t:jsDecode` writes `\uHHHH`.
pub struct UrlDecodeUni;

impl Transformation for UrlDecodeUni {
    fn transform<'a>(&self, input: &'a str) -> Cow<'a, str> {
        url_decode(input, true, None).map_or(Cow::Borrowed(input), Cow::Owned)
    }

    // Every character but `%` and `+` is copied.
    fn leaves_unchanged(&self, input: &str) -> bool {
        lacks2(input.as_bytes(), b'%', b'+')
    }

    fn name(&self) -> &'static str {
        "urlDecodeUni"
    }
}

/// `t:urlDecodeUni` with the unicode map `SecUnicodeMapFile` loaded: a
/// `%uXXXX` the map has a byte for is that byte, any other is decoded as
/// [`UrlDecodeUni`] decodes it (v3 `url_decode_uni.cc`).
pub(crate) struct MappedUrlDecodeUni(pub(crate) Arc<UnicodeMap>);

impl Transformation for MappedUrlDecodeUni {
    fn transform<'a>(&self, input: &'a str) -> Cow<'a, str> {
        url_decode(input, true, Some(&self.0)).map_or(Cow::Borrowed(input), Cow::Owned)
    }

    fn leaves_unchanged(&self, input: &str) -> bool {
        UrlDecodeUni.leaves_unchanged(input)
    }

    fn name(&self) -> &'static str {
        UrlDecodeUni.name()
    }
}

/// Base64 decode transformation: v3's `Utils::Base64::decode_forgiven_std`
/// (`utils/base64.cc`), the forgiving decoder of `t:base64DecodeExt` over
/// the standard alphabet only. A value is decoded whatever it holds besides
/// digits: unpadded, with padding or other bytes in the middle (a decoder
/// such as Node's reads those too, so a strict one would let them by).
pub struct Base64Decode;

impl Transformation for Base64Decode {
    fn transform<'a>(&self, input: &'a str) -> Cow<'a, str> {
        if input.is_empty() {
            return Cow::Borrowed(input);
        }
        // No part of a character that is not ASCII is a digit, so the
        // stand-in of a byte is skipped as the byte would be.
        let decoded = base64_decode_forgiving(input.as_bytes(), false);
        Cow::Owned(crate::bytes::text_from_vec(decoded))
    }

    fn name(&self) -> &'static str {
        "base64Decode"
    }
}

/// Forgiving base64 decode: `t:base64DecodeExt`.
pub struct Base64DecodeExt;

/// The values of base64 digits, 64 for a byte that is none: the standard
/// alphabet, and with the URL-safe digits (`-` 62, `_` 63) too.
static BASE64_DIGITS: [[u8; 256]; 2] = {
    let mut tables = [[64u8; 256]; 2];
    let mut t = 0;
    while t < 2 {
        let mut i = 0;
        while i < 26 {
            tables[t][b'A' as usize + i] = i as u8;
            tables[t][b'a' as usize + i] = 26 + i as u8;
            i += 1;
        }
        let mut i = 0;
        while i < 10 {
            tables[t][b'0' as usize + i] = 52 + i as u8;
            i += 1;
        }
        tables[t][b'+' as usize] = 62;
        tables[t][b'/' as usize] = 63;
        t += 1;
    }
    tables[1][b'-' as usize] = 62;
    tables[1][b'_' as usize] = 63;
    tables
};

/// As v3's `decodeForgivenTable` (`utils/base64.cc`): the input is one
/// stream of digits; every other byte, padding included, is skipped
/// wherever it is. Digits left at the end make one byte of two, two of
/// three, none of one.
fn base64_decode_forgiving(input: &[u8], url_safe: bool) -> Vec<u8> {
    let digits = &BASE64_DIGITS[usize::from(url_safe)];
    let mut out = Vec::with_capacity(input.len() / 4 * 3 + 3);
    let (mut bits, mut n) = (0u32, 0);
    for &byte in input {
        let digit = digits[usize::from(byte)];
        if digit == 64 {
            continue;
        }
        bits = (bits << 6) | u32::from(digit);
        n += 1;
        if n == 4 {
            out.extend_from_slice(&[(bits >> 16) as u8, (bits >> 8) as u8, bits as u8]);
            (bits, n) = (0, 0);
        }
    }
    match n {
        2 => out.push((bits >> 4) as u8),
        3 => out.extend_from_slice(&[(bits >> 10) as u8, (bits >> 2) as u8]),
        _ => {}
    }
    out
}

impl Transformation for Base64DecodeExt {
    fn transform<'a>(&self, input: &'a str) -> Cow<'a, str> {
        if input.is_empty() {
            return Cow::Borrowed(input);
        }
        let decoded = base64_decode_forgiving(input.as_bytes(), true);
        Cow::Owned(crate::bytes::text_from_vec(decoded))
    }

    fn name(&self) -> &'static str {
        "base64DecodeExt"
    }
}

/// Hex decode transformation, as v3's (`hex_decode.cc`): every pair of
/// bytes is the byte `x2c` makes of it, hexadecimal digits or not, and an
/// odd last byte is dropped. (Leaving a value with one bad pair as it was
/// would let anything through behind it.)
pub struct HexDecode;

/// v3's `xsingle2c`: a hexadecimal digit's value, and for another byte
/// whatever the same arithmetic gives.
fn xsingle2c(c: u8) -> u8 {
    if c >= b'A' {
        (c & 0xdf).wrapping_sub(b'A').wrapping_add(10)
    } else {
        c.wrapping_sub(b'0')
    }
}

impl Transformation for HexDecode {
    fn transform<'a>(&self, input: &'a str) -> Cow<'a, str> {
        if input.is_empty() {
            return Cow::Borrowed(input);
        }
        let bytes = crate::bytes::request_bytes(input);
        let decoded = bytes
            .as_chunks::<2>()
            .0
            .iter()
            .map(|[hi, lo]| xsingle2c(*hi).wrapping_mul(16).wrapping_add(xsingle2c(*lo)))
            .collect();
        Cow::Owned(crate::bytes::text_from_vec(decoded))
    }

    fn name(&self) -> &'static str {
        "hexDecode"
    }
}

/// HTML entity decode transformation, as v3.0.19's (`html_entity_decode.cc`):
/// numeric references, decimal or hexadecimal, with or without `;`, are the
/// byte their number ends in; the 44 named ones v3 knows (those that stand
/// for one ASCII character, NBSP and the soft hyphen, see [`named_entity`])
/// are that byte, their names read without regard to case; `&lt`, `&gt`,
/// `&amp`, `&quot`, `&nbsp` and `&shy` end where their names do, with or
/// without `;` (`&ltimg` is `<img`). Any other `&` is left as it is.
pub struct HtmlEntityDecode;

impl Transformation for HtmlEntityDecode {
    fn transform<'a>(&self, input: &'a str) -> Cow<'a, str> {
        let bytes = crate::bytes::request_bytes(input);
        match decode_entities(&bytes) {
            Some(decoded) => Cow::Owned(crate::bytes::text_from_vec(decoded)),
            None => Cow::Borrowed(input),
        }
    }

    // An entity starts with `&`.
    fn leaves_unchanged(&self, input: &str) -> bool {
        lacks(input.as_bytes(), b'&')
    }

    fn name(&self) -> &'static str {
        "htmlEntityDecode"
    }
}

/// The reference at `b[at]` (an `&`), as v3's `inplace` reads it: its
/// byte and where the text goes on after it, or `None` where there is
/// none. (v3 then copies the `&` and what it read after it, `#`, `x` or a
/// name, none of which is an `&`, so looking for the next `&` from just
/// after this one finds where v3 goes on.)
#[inline(always)]
fn reference_at(b: &[u8], at: usize) -> Option<(u8, usize)> {
    // After the number or name, an optional `;`.
    let after = |end: usize| end + usize::from(b.get(end) == Some(&b';'));
    let first = *b.get(at + 1)?;
    if first == b'#' {
        let (radix, start) = match *b.get(at + 2)? {
            b'x' | b'X' => (16, at + 3),
            _ => (10, at + 2),
        };
        let digits = b
            .get(start..)?
            .iter()
            .take_while(|c| match radix {
                16 => c.is_ascii_hexdigit(),
                _ => c.is_ascii_digit(),
            })
            .count();
        if digits == 0 {
            return None;
        }
        let end = start + digits;
        return Some((strtol(&b[start..end], radix), after(end)));
    }
    // Most `&`s (query strings) start no name: a byte no name starts
    // with, or a name of one letter.
    if !NAME_STARTS[usize::from(first)] || !b.get(at + 2).is_some_and(u8::is_ascii_alphanumeric) {
        return None;
    }
    let mut end = at + 3;
    while b.get(end).is_some_and(u8::is_ascii_alphanumeric) {
        end += 1;
    }
    let (byte, len) = named_entity(b, at + 1, end - at - 1)?;
    Some((byte, after(at + 1 + len)))
}

/// The bytes a name can start with (either case).
static NAME_STARTS: [bool; 256] = {
    let mut starts = [false; 256];
    let letters = b"abcdeghlmnpqrstuv";
    let mut i = 0;
    while i < letters.len() {
        starts[letters[i] as usize] = true;
        starts[letters[i].to_ascii_uppercase() as usize] = true;
        i += 1;
    }
    starts
};

/// The low byte of what C's `strtol` makes of the digits (which saturates
/// at `LONG_MAX` on 64-bit Linux, whose low byte is 0xff).
fn strtol(digits: &[u8], radix: u32) -> u8 {
    let mut value: i64 = 0;
    for &d in digits {
        let digit = i64::from(xsingle2c(d));
        match value
            .checked_mul(i64::from(radix))
            .and_then(|v| v.checked_add(digit))
        {
            Some(v) => value = v,
            None => return 0xff,
        }
    }
    value as u8
}

/// The 44 names v3 knows and their bytes, each name (lower case, at most
/// 16 bytes) as the little-endian number of its bytes, at the slot
/// [`name_slot`] gives it: a hash without collisions among these names
/// (built here; a collision would not compile).
static NAMED: [(u128, u8); 128] = {
    const LIST: [(&[u8], u8); 44] = [
        (b"amp", b'&'),
        (b"apos", b'\''),
        (b"ast", b'*'),
        (b"bsol", b'\\'),
        (b"colon", b':'),
        (b"comma", b','),
        (b"commat", b'@'),
        (b"diacriticalgrave", b'`'),
        (b"dollar", b'$'),
        (b"equals", b'='),
        (b"excl", b'!'),
        (b"grave", b'`'),
        (b"gt", b'>'),
        (b"hat", b'^'),
        (b"lbrace", b'{'),
        (b"lbrack", b'['),
        (b"lcub", b'{'),
        (b"lowbar", b'_'),
        (b"lpar", b'('),
        (b"lsqb", b'['),
        (b"lt", b'<'),
        (b"midast", b'*'),
        (b"nbsp", 0xa0),
        (b"newline", b'\n'),
        (b"nonbreakingspace", 0xa0),
        (b"num", b'#'),
        (b"percnt", b'%'),
        (b"period", b'.'),
        (b"plus", b'+'),
        (b"quest", b'?'),
        (b"quot", b'"'),
        (b"rbrace", b'}'),
        (b"rbrack", b']'),
        (b"rcub", b'}'),
        (b"rpar", b')'),
        (b"rsqb", b']'),
        (b"semi", b';'),
        (b"shy", 0xad),
        (b"sol", b'/'),
        (b"tab", b'\t'),
        (b"underbar", b'_'),
        (b"verbar", b'|'),
        (b"vert", b'|'),
        (b"verticalline", b'|'),
    ];
    let mut table = [(0u128, 0u8); 128];
    let mut i = 0;
    while i < LIST.len() {
        let (name, byte) = LIST[i];
        let mut key = 0u128;
        let mut j = 0;
        while j < name.len() {
            key |= (name[j] as u128) << (8 * j);
            j += 1;
        }
        let slot = name_slot(key);
        assert!(table[slot].0 == 0, "two names in one slot");
        table[slot] = (key, byte);
        i += 1;
    }
    table
};

/// A name's slot in [`NAMED`]: its two halves folded, times a constant
/// found to spread these 44 names over 128 slots without collisions.
const fn name_slot(key: u128) -> usize {
    let folded = (key as u64) ^ ((key >> 64) as u64).rotate_left(17);
    (folded.wrapping_mul(0x4fa1_d41f_bb01_ea75) >> 57) as usize
}

/// The `len` (2 or more) letters and digits at `b[start..]` as a named
/// reference v3 knows: its byte and how many of the letters its name
/// takes. A name matches the whole token, ignoring case; `lt`, `gt`, `amp`,
/// `quot`, `nbsp` and `shy` also match the start of a longer one.
fn named_entity(b: &[u8], start: usize, len: usize) -> Option<(u8, usize)> {
    // Sixteen bytes from the token on as a number (zeros past the end),
    // lower case: for letters and digits, setting 0x20 is that.
    let rest = &b[start..];
    let raw = match rest.first_chunk::<16>() {
        Some(bytes) => u128::from_le_bytes(*bytes),
        None => {
            let mut bytes = [0u8; 16];
            bytes[..rest.len()].copy_from_slice(rest);
            u128::from_le_bytes(bytes)
        }
    };
    let lower = raw | u128::from_ne_bytes([0x20; 16]);
    let first = |n: usize| lower & (u128::MAX >> (128 - 8 * n));
    if len <= 16 {
        let key = first(len);
        let (name, byte) = NAMED[name_slot(key)];
        if name == key {
            return Some((byte, len));
        }
    }
    // The six that also match the start of a longer token.
    const fn key(name: &[u8]) -> u128 {
        let mut key = 0u128;
        let mut j = 0;
        while j < name.len() {
            key |= (name[j] as u128) << (8 * j);
            j += 1;
        }
        key
    }
    const LEGACY: [(u128, usize, u8); 6] = [
        (key(b"nbsp"), 4, 0xa0),
        (key(b"quot"), 4, b'"'),
        (key(b"amp"), 3, b'&'),
        (key(b"shy"), 3, 0xad),
        (key(b"gt"), 2, b'>'),
        (key(b"lt"), 2, b'<'),
    ];
    LEGACY
        .iter()
        .find(|&&(name, n, _)| len > n && first(n) == name)
        .map(|&(_, n, byte)| (byte, n))
}

/// The text with its references decoded, or `None` if it has none.
fn decode_entities(b: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let (mut copied, mut at) = (0, 0);
    // The next `&`: often a few bytes on (query strings, `&` after `&`),
    // where a look beats a call; then a vector search.
    let next = |mut at: usize| {
        let near = (at + 16).min(b.len());
        while at < near {
            if b[at] == b'&' {
                return Some(at);
            }
            at += 1;
        }
        memchr::memchr(b'&', &b[at..]).map(|i| at + i)
    };
    while let Some(amp) = next(at) {
        match reference_at(b, amp) {
            Some((byte, next)) => {
                if out.capacity() == 0 {
                    out.reserve(b.len());
                }
                out.extend_from_slice(&b[copied..amp]);
                out.push(byte);
                (copied, at) = (next, next);
            }
            None => at = amp + 1,
        }
    }
    if out.capacity() == 0 {
        return None;
    }
    out.extend_from_slice(&b[copied..]);
    Some(out)
}

/// The digits of an escape, if every one of them is a hexadecimal digit.
fn hex(digits: Option<&[u8]>) -> Option<&[u8]> {
    digits.filter(|d| d.iter().all(u8::is_ascii_hexdigit))
}

/// The number the hexadecimal digits of an escape write.
fn hex_u32(digits: &[u8]) -> Option<u32> {
    u32::from_str_radix(std::str::from_utf8(digits).ok()?, 16).ok()
}

/// The byte v3 writes for an escaped code point: for a fullwidth form of
/// an ASCII character that character, for any other its low byte.
fn low_byte(code: u32) -> u8 {
    if (0xff01..=0xff5e).contains(&code) {
        (code - 0xfee0) as u8
    } else {
        code as u8
    }
}

/// Run an escape decoder over the bytes of `input`, which holds a
/// backslash. A decoded byte is that byte in the result: with its
/// neighbours it is the text they form, and where they form none it is kept
/// as itself (crate::bytes).
fn decode_escapes(input: &str, decode: fn(&[u8], &mut Vec<u8>)) -> String {
    let input = crate::bytes::request_bytes(input);
    let mut out = Vec::with_capacity(input.len());
    decode(&input, &mut out);
    crate::bytes::text_from_vec(out)
}

/// JavaScript decode transformation.
pub struct JsDecode;

/// Decode the escapes of `input`, which holds a backslash, as `js_decode.cc`
/// reads them: `\uHHHH`, `\xHH`, up to three octal digits (two when three
/// would exceed a byte), and the C escapes `\a \b \f \n \r \t \v`. `\uHHHH`
/// is the low byte of the code point, or the ASCII character of a fullwidth
/// form. A backslash before anything else is dropped and the character after
/// it kept, and one that ends the value stays.
fn js_decode(input: &[u8], out: &mut Vec<u8>) {
    let mut run = 0;
    let mut i = 0;
    while let Some(offset) = memchr::memchr(b'\\', &input[i..]) {
        let at = i + offset;
        let Some(&escaped) = input.get(at + 1) else {
            break;
        };
        out.extend_from_slice(&input[run..at]);
        // Unless an escape is decoded, only the backslash goes.
        run = at + 1;
        i = at + 2;
        match escaped {
            b'u' => {
                if let Some(code) = hex(input.get(at + 2..at + 6)).and_then(hex_u32) {
                    out.push(low_byte(code));
                    i = at + 6;
                    run = i;
                }
            }
            b'x' => {
                if let Some(byte) = hex(input.get(at + 2..at + 4)).and_then(hex_u32) {
                    out.push(byte as u8);
                    i = at + 4;
                    run = i;
                }
            }
            b'0'..=b'7' => {
                let digits = input[at + 1..]
                    .iter()
                    .take(3)
                    .take_while(|b| matches!(b, b'0'..=b'7'))
                    .count();
                let digits = if digits == 3 && escaped > b'3' {
                    2
                } else {
                    digits
                };
                i = at + 1 + digits;
                run = i;
                out.push(
                    input[at + 1..i]
                        .iter()
                        .fold(0, |value, digit| value * 8 + (digit - b'0')),
                );
            }
            b'a' | b'b' | b'f' | b'n' | b'r' | b't' | b'v' => {
                out.push(match escaped {
                    b'a' => 0x07,
                    b'b' => 0x08,
                    b'f' => 0x0c,
                    b'n' => b'\n',
                    b'r' => b'\r',
                    b't' => b'\t',
                    _ => 0x0b,
                });
                run = i;
            }
            _ => {}
        }
    }
    out.extend_from_slice(&input[run..]);
}

impl Transformation for JsDecode {
    fn transform<'a>(&self, input: &'a str) -> Cow<'a, str> {
        if lacks(input.as_bytes(), b'\\') {
            return Cow::Borrowed(input);
        }
        Cow::Owned(decode_escapes(input, js_decode))
    }

    // Every character but `\` is copied.
    fn leaves_unchanged(&self, input: &str) -> bool {
        lacks(input.as_bytes(), b'\\')
    }

    fn name(&self) -> &'static str {
        "jsDecode"
    }
}

/// CSS decode transformation.
pub struct CssDecode;

/// Decode the escapes of `input`, which holds a backslash, as
/// `css_decode_inplace` (`css_decode.cc`) reads them: a backslash and up to
/// six hexadecimal digits are the low byte of that number (or the ASCII
/// character of a fullwidth form), and one
/// whitespace character after the digits belongs to the escape. A backslash
/// before a line feed goes with the line feed, one before any other
/// character is dropped and the character kept, and one that ends the value
/// is dropped.
fn css_decode(input: &[u8], out: &mut Vec<u8>) {
    let mut run = 0;
    let mut i = 0;
    while let Some(offset) = memchr::memchr(b'\\', &input[i..]) {
        let at = i + offset;
        out.extend_from_slice(&input[run..at]);
        let start = at + 1;
        let end = start
            + input[start..]
                .iter()
                .take(6)
                .take_while(|b| b.is_ascii_hexdigit())
                .count();
        // A newline: LF, FF, CR, or CRLF as one.
        let newline = |at: usize| match input.get(at) {
            Some(b'\r') if input.get(at + 1) == Some(&b'\n') => 2,
            Some(b'\n' | b'\x0c' | b'\r') => 1,
            _ => 0,
        };
        if end > start {
            // One whitespace after an escape is part of it (CRLF counts as
            // one).
            let space = match input.get(end) {
                Some(b'\r') => newline(end),
                Some(b' ' | b'\t'..=b'\r') => 1,
                _ => 0,
            };
            i = end + space;
            let code = hex_u32(&input[start..end]).expect("one to six hex digits");
            out.push(low_byte(code));
            run = i;
        } else {
            // A backslash before a newline continues the line: both go.
            run = start + newline(start);
            i = run.max(start + 1).min(input.len());
        }
    }
    out.extend_from_slice(&input[run..]);
}

impl Transformation for CssDecode {
    fn transform<'a>(&self, input: &'a str) -> Cow<'a, str> {
        if lacks(input.as_bytes(), b'\\') {
            return Cow::Borrowed(input);
        }
        Cow::Owned(decode_escapes(input, css_decode))
    }

    // Every character but `\` is copied.
    fn leaves_unchanged(&self, input: &str) -> bool {
        lacks(input.as_bytes(), b'\\')
    }

    fn name(&self) -> &'static str {
        "cssDecode"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_url_decode() {
        let t = UrlDecode;
        assert_eq!(t.transform("hello%20world"), "hello world");
        assert_eq!(t.transform("test%2Fpath"), "test/path");
    }

    /// A decoded byte that is not UTF-8 no longer stops decoding.
    #[test]
    fn url_decoding_keeps_bytes_that_are_not_utf8() {
        for t in [&UrlDecode as &dyn Transformation, &UrlDecodeUni] {
            let out = t.transform("%3Cscript%3E%ff");
            assert_eq!(&*crate::bytes::request_bytes(&out), b"<script>\xff");
            let out = t.transform("%c0%af..%c0%af");
            assert_eq!(&*crate::bytes::request_bytes(&out), b"\xc0\xaf..\xc0\xaf");
            assert_eq!(t.transform("%E2%82%AC"), "\u{20ac}");
            assert_eq!(t.transform("100%"), "100%");
            assert_eq!(t.transform("a%zzb%4"), "a%zzb%4");
            assert_eq!(t.transform("cat+/etc/passwd"), "cat /etc/passwd");
            assert!(matches!(t.transform("plain"), Cow::Borrowed(_)));
        }
        // `%XX` is a byte in t:urlDecodeUni too, not a Latin-1 character
        assert_eq!(UrlDecodeUni.transform("caf%c3%a9"), "caf\u{e9}");
        assert_eq!(UrlDecodeUni.transform("%u0041%u00"), "A%u00");
        assert_eq!(UrlDecode.transform("%u0041"), "%u0041");
    }

    #[test]
    fn url_decode_reads_a_plus_as_a_space() {
        let t = UrlDecode;
        assert_eq!(t.transform("a+b%2Bc"), "a b+c");
        assert_eq!(t.transform("%4+%+5%"), "%4 % 5%");
        assert!(matches!(t.transform("a%zzb"), Cow::Borrowed(_)));
        assert!(!t.leaves_unchanged("a+b"));
        // What does not decode to UTF-8 is kept as the byte it is.
        let out = t.transform("%FF+");
        assert_eq!(&*crate::bytes::request_bytes(&out), b"\xff ");
    }

    #[test]
    fn url_decode_uni_folds_fullwidth_ascii_escapes() {
        let t = UrlDecodeUni;
        for ascii in b'!'..=b'~' {
            let escaped = format!("%u{:04X}", u32::from(ascii) + 0xfee0);
            assert_eq!(t.transform(&escaped), char::from(ascii).to_string());
        }
        assert_eq!(t.transform("%UFF21"), "A");
        assert_eq!(t.transform("Ａ"), "Ａ");
    }

    /// Without a unicode map v3 keeps only the low byte of `%uXXXX`, or the
    /// ASCII character of a fullwidth form (url_decode_uni.cc:83-98), as
    /// t:jsDecode and t:cssDecode do.
    #[test]
    fn url_decode_uni_keeps_only_the_low_byte() {
        assert_eq!(
            decoded_bytes(&UrlDecodeUni, "%u4f60%ud800%uFF00%uff5f%u00e9%u0041"),
            b"`\0\0_\xe9A"
        );
    }

    /// The bytes a transformation makes of `input` (written as bytes).
    fn bytes_of(t: &dyn Transformation, input: &[u8]) -> Vec<u8> {
        let input = crate::bytes::text(input);
        crate::bytes::request_bytes(&t.transform(&input)).into_owned()
    }

    #[test]
    fn html_entities_decode_as_modsecurity_v3() {
        let t = |s: &[u8]| bytes_of(&HtmlEntityDecode, s);
        // v3.0.19's own cases (test/test-cases/unit).
        for (input, want) in [
            (&b"javascript&#58alert(1)"[..], &b"javascript:alert(1)"[..]),
            (
                b"&ltimg src=&quotx&quotonerror=&QUOTalert(1)&quot&GT",
                b"<img src=\"x\"onerror=\"alert(1)\">",
            ),
            (b"&#x0&#X0&#x20&#X20&#0&#32", b"\0\0  \0 "),
            (b"&NewLine;&Tab;&shy;&NonBreakingSpace;", b"\n\t\xad\xa0"),
            (b"&caret;&hyphen;&tilde;", b"&caret;&hyphen;&tilde;"),
            (b"&ltest;&amped;&gtfoo;", b"<est;&ed;>foo;"),
            (b"&COLON;&Apos;", b":'"),
            (b"&lt1&nbspa&shyb&amplt;", b"<1\xa0a\xadb&lt;"),
            (b"&colonx&lparx;&l&ltt", b"&colonx&lparx;&l<t"),
            (b"&Ltx&QUOTy", b"<x\"y"),
            (b"&lte=10&gte=5&ltimes;", b"<e=10>e=5<imes;"),
        ] {
            assert_eq!(t(input), want, "{:?}", String::from_utf8_lossy(input));
        }
        // Numbers: the low byte, as C's strtol gives it (saturated).
        assert_eq!(t(b"&#256;&#x141;&#99999999999999999999999;"), b"\0A\xff");
        // What is no reference stays, and nothing after it is skipped.
        for kept in [
            &b"&"[..],
            b"&;",
            b"&#",
            b"&#;",
            b"&#x",
            b"&#x;",
            b"& lt;",
            b"&unknown;",
        ] {
            assert_eq!(t(kept), kept);
        }
        assert_eq!(t(b"&#&#65;&#x&lt"), b"&#A&#x<");
        assert!(matches!(
            HtmlEntityDecode.transform("no entity"),
            Cow::Borrowed(_)
        ));
        // Every name, any case, with and without `;`.
        for name in ["amp", "Apos", "VERTICALLINE", "diacriticalgrave", "Newline"] {
            assert_eq!(t(format!("&{name};").as_bytes()).len(), 1, "{name}");
            assert_eq!(t(format!("&{name}").as_bytes()).len(), 1, "{name}");
        }
    }

    #[test]
    fn test_base64_decode() {
        let t = Base64Decode;
        assert_eq!(t.transform("aGVsbG8="), "hello");
    }

    /// Both base64 decoders are v3's forgiving one: whatever is no digit is
    /// skipped, wherever it is; the standard alphabet for `base64Decode`,
    /// the URL-safe digits too for `base64DecodeExt`.
    #[test]
    fn base64_decoders_skip_what_is_no_digit() {
        for (input, standard, url_safe) in [
            (&b"PHNjcmlwdD4"[..], &b"<script>"[..], &b"<script>"[..]),
            (b"VGVz dA==", b"Test", b"Test"),
            (b"VGVz=dA==", b"Test", b"Test"),
            (b"\0VGVzdA==", b"Test", b"Test"),
            (b"PHNjc=mlwdD4=", b"<script>", b"<script>"),
            (b"!!!!", b"", b""),
            (b"YWJj??ZGVm", b"abcdef", b"abcdef"),
            (b"YWJj\r\nZGVm", b"abcdef", b"abcdef"),
            (b"YQ", b"a", b"a"),
            (b"YWI", b"ab", b"ab"),
            (b"YWJjZ", b"abc", b"abc"),
            (b"Y=Q", b"a", b"a"),
            (b"/w.\xffCA", b"\xff\0\x80", b"\xff\0\x80"),
            (b"_wCA", b"\xc0 ", b"\xff\0\x80"),
            (
                b"-PHNjcmlwdD4=",
                b"<script>",
                b"\xf8\xf1\xcd\x8d\xc9\xa5\xc1\xd0\xf8",
            ),
        ] {
            let shown = String::from_utf8_lossy(input);
            assert_eq!(bytes_of(&Base64Decode, input), standard, "{shown}");
            assert_eq!(bytes_of(&Base64DecodeExt, input), url_safe, "{shown}");
        }
        assert!(matches!(Base64Decode.transform(""), Cow::Borrowed(_)));
        assert!(matches!(Base64DecodeExt.transform(""), Cow::Borrowed(_)));
    }

    #[test]
    fn byte_checks_find_a_byte_anywhere() {
        for len in 0..70 {
            let clean: Vec<u8> = (0..len).map(|i| b'a' + (i % 26) as u8).collect();
            assert!(lacks(&clean, b'\\') && lacks2(&clean, b'%', b'+'));
            // 0x80 next to the byte: no borrow from it fakes or hides a hit.
            for at in 0..len {
                for (byte, other) in [(b'\\', 0x80), (b'%', b'%'), (b'+', 0x5c)] {
                    let mut text = clean.clone();
                    text[at] = byte;
                    if at + 1 < len {
                        text[at + 1] = other;
                    }
                    assert!(!lacks(&text, byte), "{len} {at}");
                    assert_eq!(lacks2(&text, b'%', b'+'), byte == b'\\', "{len} {at}");
                }
            }
        }
    }

    /// The table decoder against the plain one (a digit at a time) on
    /// pseudo-random bytes of every kind, both alphabets.
    #[test]
    fn base64_decoder_agrees_with_a_digit_at_a_time() {
        fn plain(input: &[u8], url_safe: bool) -> Vec<u8> {
            let digit = |b: u8| match b {
                b'A'..=b'Z' => Some(b - b'A'),
                b'a'..=b'z' => Some(b - b'a' + 26),
                b'0'..=b'9' => Some(b - b'0' + 52),
                b'+' => Some(62),
                b'/' => Some(63),
                b'-' if url_safe => Some(62),
                b'_' if url_safe => Some(63),
                _ => None,
            };
            let (mut out, mut bits, mut n) = (Vec::new(), 0u32, 0);
            for d in input.iter().filter_map(|&b| digit(b)) {
                bits = (bits << 6) | u32::from(d);
                n += 1;
                match n % 4 {
                    2 => out.push((bits >> 4) as u8),
                    3 => out.push((bits >> 2) as u8),
                    0 => out.push(bits as u8),
                    _ => {}
                }
            }
            out
        }
        let mut x = 0x2545_f491_4f6c_dd1du64;
        for _ in 0..20_000 {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            let len = (x % 40) as usize;
            let input: Vec<u8> = (0..len)
                .map(|i| b"QUJD=-_+/ \0\xff7zZ"[((x >> (i % 50)) as usize + i) % 15])
                .collect();
            for url_safe in [false, true] {
                assert_eq!(
                    base64_decode_forgiving(&input, url_safe),
                    plain(&input, url_safe),
                    "{input:?}"
                );
            }
        }
    }

    /// As v3: every pair, hexadecimal or not, through `x2c`; an odd last
    /// byte dropped.
    #[test]
    fn hex_decode_reads_every_pair() {
        for (input, want) in [
            (&b"414243"[..], &b"ABC"[..]),
            (
                b"01234567890a0z01234567890a",
                b"\x01#Eg\x89\n#\x01#Eg\x89\n",
            ),
            (b"01234567890az", b"\x01#Eg\x89\n"),
            (b"a", b""),
        ] {
            assert_eq!(bytes_of(&HexDecode, input), want);
        }
    }

    #[test]
    fn test_html_entity_decode() {
        let t = HtmlEntityDecode;
        assert_eq!(t.transform("&lt;script&gt;"), "<script>");
        assert_eq!(t.transform("&#60;"), "<");
    }

    #[test]
    fn test_js_decode() {
        let t = JsDecode;
        assert_eq!(t.transform(r"\x3cscript\x3e"), "<script>");
        assert_eq!(t.transform(r"\u003c"), "<");
    }

    /// The bytes `t` makes of `input`, a stand-in read as its byte.
    fn decoded_bytes(t: &dyn Transformation, input: &str) -> Vec<u8> {
        crate::bytes::request_bytes(&t.transform(input)).into_owned()
    }

    /// An escape below 256 is the byte of that number, as v3 writes it, not
    /// the two bytes of the Latin-1 character; decoded bytes that form
    /// UTF-8 are that text.
    #[test]
    fn escape_decoders_write_the_byte_an_escape_names() {
        assert_eq!(decoded_bytes(&JsDecode, r"\xff\x00\u00e9"), b"\xff\0\xe9");
        assert_eq!(JsDecode.transform(r"\xc3\xa9"), "\u{e9}");
        assert_eq!(decoded_bytes(&CssDecode, r"\ff \0 \e9"), b"\xff\0\xe9");
        assert_eq!(CssDecode.transform(r"\c3\a9"), "\u{e9}");
        // A byte that was not UTF-8 in the input stays that byte
        let raw = crate::bytes::text(b"\xff\\x41");
        assert_eq!(decoded_bytes(&JsDecode, &raw), b"\xffA");
        assert_eq!(decoded_bytes(&CssDecode, &raw), b"\xffx41");
    }

    #[test]
    fn js_decode_reads_octal_and_c_escapes_and_drops_other_backslashes() {
        let t = JsDecode;
        for (input, decoded) in [
            (&br"\q\?\/"[..], &b"q?/"[..]),
            (br"\a\b\f\n\r\t\v", b"\x07\x08\x0c\n\r\t\x0b"),
            (br"\101\7\18\0", b"A\x07\x018\0"),
            (br"\377\400\777", b"\xff\x200?7"),
            (br"\x4\xzz\u00e\uzzzz", b"x4xzzu00euzzzz"),
            (br"\uff1c\uFF5E\uff5f", b"<~_"),
            (br"\\\'\x22", b"\\'\""),
            (b"\\\xc3\xa9\\", b"\xc3\xa9\\"),
            (b"a\\", b"a\\"),
        ] {
            let input = crate::bytes::text(input);
            let out = t.transform(&input);
            assert_eq!(&*crate::bytes::request_bytes(&out), decoded, "{input:?}");
        }
        assert_eq!(t.transform(r"\xc3\251"), "\u{e9}");
        assert_eq!(t.transform("caf\u{e9}\\\u{e9}\\"), "caf\u{e9}\u{e9}\\");
    }

    #[test]
    fn css_decode_continues_lines_after_a_backslash() {
        for (input, want) in [
            (&b"aler\\\r\nt(1)"[..], &b"alert(1)"[..]),
            (b"aler\\\rt(1)", b"alert(1)"),
            (b"aler\\\x0ct(1)", b"alert(1)"),
            (b"aler\\\r\n\nt(1)", b"aler\nt(1)"),
            (b"aler\\\r", b"aler"),
            (b"aler\\74\r\n(1)", b"alert(1)"),
            (b"@\\69\r\nmport", b"@import"),
            (b"\\41\r\n\n", b"A\n"),
            (b"ab\\\x0c", b"ab"),
            (b"a\\\\b", b"a\\b"),
        ] {
            assert_eq!(bytes_of(&CssDecode, input), want);
        }
    }

    #[test]
    fn css_decode_drops_a_stray_backslash_and_folds_fullwidth_forms() {
        let t = CssDecode;
        for (input, decoded) in [
            (&br"\q\-\\"[..], &b"q-\\"[..]),
            (b"a\\\nb", b"ab"),
            (b"a\\", b"a"),
            (br"\ff1c\00ff1c\FF5E\ff5f", b"<<~_"),
            (b"\\41\rb\\42\x0bc\\43\x0c\\44  d", b"AbBcCD d"),
            (br"\ff\0 \41", b"\xff\0A"),
            (b"\\\xc3\xa9\\ x", b"\xc3\xa9 x"),
        ] {
            let input = crate::bytes::text(input);
            let out = t.transform(&input);
            assert_eq!(&*crate::bytes::request_bytes(&out), decoded, "{input:?}");
        }
        assert_eq!(t.transform("caf\u{e9}\\\u{e9}\\"), "caf\u{e9}\u{e9}");
    }

    /// v3 keeps only the low byte of a code point above 255 that is no
    /// fullwidth form of ASCII (js_decode.cc:41-48, css_decode.cc:58-112).
    #[test]
    fn escapes_above_255_keep_only_the_low_byte() {
        assert_eq!(
            decoded_bytes(&JsDecode, r"\u4f60\ud800\uff00\uff5f\uFF5C"),
            b"`\0\0_|"
        );
        assert_eq!(
            decoded_bytes(&CssDecode, r"\4f60\d800 \fff\1f37a\1ff1c\110000"),
            b"`\0\xffz\x1c\0"
        );
        assert_eq!(
            decoded_bytes(&CssDecode, r"\0ff1c\00ff1c\ff00\ff5f"),
            b"<<\0_"
        );
    }
}
