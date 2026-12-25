//! Hexadecimal, Base64 (RFC 4648), percent-encoding (RFC 3986) and HTML
//! forms (`application/x-www-form-urlencoded`), written here rather than
//! taken from third parties.
//!
//! Hexadecimal, Base64 and the search for escapes run vector kernels where
//! the CPU has them (AVX2 on x86-64-v3, and AVX-512 VBMI for Base64 on
//! x86-64-v4 CPUs with it; NEON on Arm; see `crate::simd`), chosen once;
//! each kernel handles whole blocks and the plain code the rest.
//! `WAFI_SIMD=portable` keeps to the plain code.

use std::sync::OnceLock;

#[cfg(target_arch = "aarch64")]
mod arm;
#[cfg(target_arch = "x86_64")]
mod x86;

/// The kernels the codecs run.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Path {
    Portable,
    /// Made only where AVX2 is detected.
    #[cfg(target_arch = "x86_64")]
    Avx2,
    /// AVX2 with AVX-512 VBMI for Base64: made only where both are detected.
    #[cfg(target_arch = "x86_64")]
    Vbmi,
    /// Made only on Arm, where NEON always is.
    #[cfg(target_arch = "aarch64")]
    Neon,
}

/// Bytes (or characters) from which Base64 runs 512-bit blocks.
#[cfg(target_arch = "x86_64")]
const VBMI_FROM: usize = 256;

impl Path {
    /// The best this CPU has (as `crate::simd` allows), decided once.
    fn chosen() -> Path {
        static PATH: OnceLock<Path> = OnceLock::new();
        *PATH.get_or_init(|| Path::all()[0])
    }

    /// Every path this CPU can run, best first.
    fn all() -> Vec<Path> {
        #[allow(unused_mut)]
        let mut paths = Vec::new();
        #[cfg(target_arch = "x86_64")]
        {
            use crate::simd::{Level, allows};
            if allows(Level::X86V4) && is_x86_feature_detected!("avx512vbmi") {
                paths.push(Path::Vbmi);
            }
            if allows(Level::X86V3) && is_x86_feature_detected!("avx2") {
                paths.push(Path::Avx2);
            }
        }
        #[cfg(target_arch = "aarch64")]
        if crate::simd::allows(crate::simd::Level::Neon) {
            paths.push(Path::Neon);
        }
        paths.push(Path::Portable);
        paths
    }

    /// Base64-encodes whole blocks of `input` into `out`: the bytes done.
    fn base64_encode(self, input: &[u8], out: &mut [u8], alphabet: &[u8; 64]) -> usize {
        match self {
            Path::Portable => 0,
            // SAFETY: `Avx2` is made only where AVX2 is detected.
            #[cfg(target_arch = "x86_64")]
            Path::Avx2 => unsafe { x86::base64_encode(input, out, alphabet) },
            // SAFETY: `Vbmi` is made only where AVX-512 VBMI (and AVX2) is
            // detected.
            #[cfg(target_arch = "x86_64")]
            Path::Vbmi => unsafe {
                // 512-bit blocks pay from a few hundred bytes on (measured).
                let done = match input.len() {
                    VBMI_FROM.. => x86::base64_encode_vbmi(input, out, alphabet),
                    _ => 0,
                };
                let more = x86::base64_encode(&input[done..], &mut out[done / 3 * 4..], alphabet);
                done + more
            },
            // SAFETY: NEON is in every 64-bit Arm CPU.
            #[cfg(target_arch = "aarch64")]
            #[allow(unused_unsafe)]
            Path::Neon => unsafe { arm::base64_encode(input, out, alphabet) },
        }
    }

    /// Base64-decodes whole blocks of `text` into `out`: the characters
    /// done, and whether they all were in the alphabet.
    fn base64_decode(
        self,
        text: &[u8],
        out: &mut [u8],
        alphabet: &[u8; 64],
        values: &[u8; 256],
    ) -> (usize, bool) {
        match self {
            Path::Portable => (0, true),
            // SAFETY: `Avx2` is made only where AVX2 is detected.
            #[cfg(target_arch = "x86_64")]
            Path::Avx2 => unsafe { x86::base64_decode(text, out, alphabet) },
            // SAFETY: `Vbmi` is made only where AVX-512 VBMI (and AVX2) is
            // detected.
            #[cfg(target_arch = "x86_64")]
            Path::Vbmi => unsafe {
                let (done, good) = match text.len() {
                    VBMI_FROM.. => x86::base64_decode_vbmi(text, out, values),
                    _ => (0, true),
                };
                let (more, also) =
                    x86::base64_decode(&text[done..], &mut out[done / 4 * 3..], alphabet);
                (done + more, good && also)
            },
            // SAFETY: NEON is in every 64-bit Arm CPU.
            #[cfg(target_arch = "aarch64")]
            #[allow(unused_unsafe)]
            Path::Neon => {
                let _ = alphabet; // (in `values` too)
                unsafe { arm::base64_decode(text, out, values) }
            }
        }
    }

    /// Hex-encodes whole blocks of `input` into `out`: the bytes done.
    fn hex_encode(self, input: &[u8], out: &mut [u8]) -> usize {
        match self {
            Path::Portable => 0,
            // SAFETY: `Avx2` and `Vbmi` are made only where AVX2 is detected.
            #[cfg(target_arch = "x86_64")]
            Path::Avx2 | Path::Vbmi => unsafe { x86::hex_encode(input, out) },
            // SAFETY: NEON is in every 64-bit Arm CPU.
            #[cfg(target_arch = "aarch64")]
            #[allow(unused_unsafe)]
            Path::Neon => unsafe { arm::hex_encode(input, out) },
        }
    }

    /// Hex-decodes whole blocks of `text` into `out`: the digits done, and
    /// whether they all were digits.
    fn hex_decode(self, text: &[u8], out: &mut [u8]) -> (usize, bool) {
        match self {
            Path::Portable => (0, true),
            // SAFETY: `Avx2` and `Vbmi` are made only where AVX2 is detected.
            #[cfg(target_arch = "x86_64")]
            Path::Avx2 | Path::Vbmi => unsafe { x86::hex_decode(text, out) },
            // SAFETY: NEON is in every 64-bit Arm CPU.
            #[cfg(target_arch = "aarch64")]
            #[allow(unused_unsafe)]
            Path::Neon => unsafe { arm::hex_decode(text, out) },
        }
    }

    /// Looks for `%` (or `+`, if `plus`) in whole blocks of `bytes`: how
    /// far it looked, and where it found one.
    fn find(self, bytes: &[u8], plus: bool) -> (usize, Option<usize>) {
        match self {
            Path::Portable => (0, None),
            // SAFETY: `Avx2` and `Vbmi` are made only where AVX2 is detected.
            #[cfg(target_arch = "x86_64")]
            Path::Avx2 | Path::Vbmi => unsafe { x86::find(bytes, plus) },
            // SAFETY: NEON is in every 64-bit Arm CPU.
            #[cfg(target_arch = "aarch64")]
            #[allow(unused_unsafe)]
            Path::Neon => unsafe { arm::find(bytes, plus) },
        }
    }
}

/// An encoder's output, every byte of which it took from its alphabet
/// (or `=`), as a string, not checked again: checking measured 4 of 34 ns
/// encoding 16 bytes of Base64 (quiet Ice Lake VM), the size of keys and
/// basic credentials.
fn ascii(out: Vec<u8>) -> String {
    debug_assert!(out.is_ascii());
    // SAFETY: callers fill `out` with bytes of their ASCII alphabets only,
    // so it is valid UTF-8.
    unsafe { String::from_utf8_unchecked(out) }
}

/// Each character's value as a hexadecimal digit, or 255.
const HEX_VALUES: [u8; 256] = {
    let mut table = [255; 256];
    let mut i = 0;
    while i < 10 {
        table[b'0' as usize + i] = i as u8;
        i += 1;
    }
    let mut i = 0;
    while i < 6 {
        table[b'a' as usize + i] = 10 + i as u8;
        table[b'A' as usize + i] = 10 + i as u8;
        i += 1;
    }
    table
};

/// Lower-case hexadecimal.
pub mod hex {
    use super::{HEX_VALUES, Path};

    const DIGITS: &[u8; 16] = b"0123456789abcdef";

    /// Each byte's two digits.
    const PAIRS: [[u8; 2]; 256] = {
        let mut table = [[0; 2]; 256];
        let mut i = 0;
        while i < 256 {
            table[i] = [DIGITS[i >> 4], DIGITS[i & 15]];
            i += 1;
        }
        table
    };

    pub fn encode(bytes: impl AsRef<[u8]>) -> String {
        encode_with(bytes.as_ref(), Path::chosen())
    }

    fn encode_with(bytes: &[u8], path: Path) -> String {
        let mut out = vec![0; bytes.len() * 2];
        let done = path.hex_encode(bytes, &mut out);
        let pairs = out[2 * done..].as_chunks_mut::<2>().0;
        for (pair, b) in pairs.iter_mut().zip(&bytes[done..]) {
            *pair = PAIRS[*b as usize];
        }
        super::ascii(out)
    }

    #[derive(Debug, PartialEq, Eq)]
    pub enum Error {
        OddLength,
        InvalidDigit(char),
        WrongLength,
    }

    impl std::fmt::Display for Error {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            match self {
                Self::OddLength => write!(f, "odd number of hexadecimal digits"),
                Self::InvalidDigit(c) => write!(f, "invalid hexadecimal digit {c:?}"),
                Self::WrongLength => write!(f, "wrong number of hexadecimal digits"),
            }
        }
    }

    impl std::error::Error for Error {}

    /// `text` (twice as long as `out`) into `out`, checking the digits all
    /// at once (a failure names the first that is not one).
    fn decode_into(text: &[u8], out: &mut [u8], path: Path) -> Result<(), Error> {
        let (done, mut good) = path.hex_decode(text, out);
        let mut bad = 0;
        let pairs = text[done..].as_chunks::<2>().0;
        for (o, [high, low]) in out[done / 2..].iter_mut().zip(pairs) {
            let (high, low) = (HEX_VALUES[*high as usize], HEX_VALUES[*low as usize]);
            bad |= high | low;
            *o = high << 4 | low;
        }
        good &= bad <= 15;
        if !good {
            let c = text.iter().find(|c| HEX_VALUES[**c as usize] > 15);
            return Err(Error::InvalidDigit(*c.expect("a non-digit") as char));
        }
        Ok(())
    }

    /// Either case.
    pub fn decode(text: impl AsRef<[u8]>) -> Result<Vec<u8>, Error> {
        let text = text.as_ref();
        if text.len() % 2 != 0 {
            return Err(Error::OddLength);
        }
        let mut out = vec![0; text.len() / 2];
        decode_into(text, &mut out, Path::chosen())?;
        Ok(out)
    }

    /// Into `out`, which the digits must fill exactly.
    pub fn decode_to_slice(text: impl AsRef<[u8]>, out: &mut [u8]) -> Result<(), Error> {
        let text = text.as_ref();
        if text.len() % 2 != 0 {
            return Err(Error::OddLength);
        }
        if text.len() / 2 != out.len() {
            return Err(Error::WrongLength);
        }
        decode_into(text, out, Path::chosen())
    }

    #[cfg(test)]
    pub(super) fn with_path(text: &[u8], path: Path) -> (String, Result<Vec<u8>, Error>) {
        let mut out = vec![0; text.len() / 2];
        let decoded = match text.len() % 2 {
            0 => decode_into(text, &mut out, path).map(|()| out),
            _ => Err(Error::OddLength),
        };
        (encode_with(text, path), decoded)
    }
}

/// Base64 (RFC 4648): the standard alphabet with padding, and the URL-safe
/// one without. Decoding is strict, as the encoders write it: padding as
/// the alphabet has it, no stray characters, unused bits zero. Both
/// directions go through tables into output sized beforehand, six bytes to
/// eight characters (or back) at a time: encoding looks up two characters
/// per 12 bits, decoding or-s four pre-shifted values per group and checks
/// the characters all at once.
pub mod base64 {
    use super::Path;

    const STANDARD: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    const URL_SAFE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

    /// Each character's value in `alphabet`, or 255.
    const fn values(alphabet: &[u8; 64]) -> [u8; 256] {
        let mut table = [255; 256];
        let mut i = 0;
        while i < 64 {
            table[alphabet[i] as usize] = i as u8;
            i += 1;
        }
        table
    }

    const STANDARD_VALUES: [u8; 256] = values(STANDARD);
    const URL_SAFE_VALUES: [u8; 256] = values(URL_SAFE);

    /// The two characters of each 12-bit value: encoding looks up two
    /// characters at once.
    const fn pairs(alphabet: &[u8; 64]) -> [[u8; 2]; 4096] {
        let mut table = [[0; 2]; 4096];
        let mut v = 0;
        while v < 4096 {
            table[v] = [alphabet[v >> 6], alphabet[v & 63]];
            v += 1;
        }
        table
    }

    /// Each character's value already shifted to its place in a group of
    /// four (18, 12, 6 or 0 bits), or `0xff00_0000` if not in the
    /// alphabet: decoding a group is four lookups or-ed, the top byte
    /// flagging bad characters (Nick Galbreath's modp_b64 tables).
    const fn place(values: &[u8; 256]) -> [[u32; 256]; 4] {
        let mut table = [[0; 256]; 4];
        let mut k = 0;
        while k < 4 {
            let mut c = 0;
            while c < 256 {
                table[k][c] = match values[c] {
                    255 => 0xff00_0000,
                    v => (v as u32) << (18 - 6 * k),
                };
                c += 1;
            }
            k += 1;
        }
        table
    }

    static STANDARD_PAIRS: [[u8; 2]; 4096] = pairs(STANDARD);
    static URL_SAFE_PAIRS: [[u8; 2]; 4096] = pairs(URL_SAFE);
    static STANDARD_PLACED: [[u32; 256]; 4] = place(&STANDARD_VALUES);
    static URL_SAFE_PLACED: [[u32; 256]; 4] = place(&URL_SAFE_VALUES);

    #[derive(Debug, PartialEq, Eq)]
    pub struct Error;

    impl std::fmt::Display for Error {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            write!(f, "invalid base64")
        }
    }

    impl std::error::Error for Error {}

    fn encode_with(bytes: &[u8], alphabet: &[u8; 64], pad: bool, path: Path) -> String {
        let (triples, rest) = bytes.as_chunks::<3>();
        let len = match (rest.len(), pad) {
            (0, _) => triples.len() * 4,
            (_, true) => triples.len() * 4 + 4,
            (n, false) => triples.len() * 4 + n + 1,
        };
        let mut out = vec![b'='; len];
        // The kernels pay from 28 bytes on (measured).
        let done = match bytes.len() {
            28.. => path.base64_encode(bytes, &mut out, alphabet),
            _ => 0,
        };
        encode_rest(&bytes[done..], &mut out[done / 3 * 4..], alphabet);
        super::ascii(out)
    }

    /// `bytes` into `out` (sized for them, padding already in place).
    fn encode_rest(bytes: &[u8], out: &mut [u8], alphabet: &[u8; 64]) {
        let pairs = match alphabet[62] {
            b'+' => &STANDARD_PAIRS,
            _ => &URL_SAFE_PAIRS,
        };
        let (triples, rest) = bytes.as_chunks::<3>();
        let char = |v: u64, shift: u32| alphabet[(v >> shift & 63) as usize];
        let pair = |v: u64, shift: u32| pairs[(v >> shift & 0xfff) as usize];
        // Twelve bytes (two words, eight bytes read for six used each) to
        // sixteen characters, two by two; then three bytes to four.
        let wide = bytes.len().saturating_sub(4) / 12;
        let (sixteens, _) = out.as_chunks_mut::<16>();
        for (k, sixteen) in sixteens[..wide].iter_mut().enumerate() {
            let word =
                |at: usize| u64::from_be_bytes(bytes[at..][..8].try_into().expect("8 bytes"));
            let (v, w) = (word(12 * k), word(12 * k + 6));
            let [a, b, c, d] = [pair(v, 52), pair(v, 40), pair(v, 28), pair(v, 16)];
            let [e, f, g, h] = [pair(w, 52), pair(w, 40), pair(w, 28), pair(w, 16)];
            *sixteen = [
                a[0], a[1], b[0], b[1], c[0], c[1], d[0], d[1], e[0], e[1], f[0], f[1], g[0], g[1],
                h[0], h[1],
            ];
        }
        let wide = 2 * wide;
        let quads = out[8 * wide..].as_chunks_mut::<4>().0;
        for (quad, [a, b, c]) in quads.iter_mut().zip(&triples[2 * wide..]) {
            let v = u64::from(*a) << 16 | u64::from(*b) << 8 | u64::from(*c);
            let [a, b] = [pair(v, 12), pair(v, 0)];
            *quad = [a[0], a[1], b[0], b[1]];
        }
        if let [a, more @ ..] = rest {
            let v = u64::from(*a) << 16 | u64::from(more.first().copied().unwrap_or(0)) << 8;
            let tail = &mut out[triples.len() * 4..];
            for (i, o) in tail[..=rest.len()].iter_mut().enumerate() {
                *o = char(v, 18 - 6 * i as u32);
            }
        }
    }

    fn decode_with(
        text: &[u8],
        alphabet: &[u8; 64],
        values: &[u8; 256],
        padded: bool,
        path: Path,
    ) -> Result<Vec<u8>, Error> {
        let body = if padded {
            if text.len() % 4 != 0 {
                return Err(Error);
            }
            let pads = text.iter().rev().take_while(|&&c| c == b'=').count();
            if pads > 2 {
                return Err(Error);
            }
            &text[..text.len() - pads]
        } else {
            text
        };
        let (quads, rest) = body.as_chunks::<4>();
        if rest.len() == 1 {
            return Err(Error);
        }
        let len = quads.len() * 3 + rest.len().saturating_sub(1);
        // Short texts are appended to the output, which then needs no
        // zeroing first (`calloc`); longer ones are written into it, which
        // is faster per byte, by the kernels where the CPU has them (all
        // measured: 64 characters is about where each starts to pay).
        let full = quads.as_flattened();
        if full.len() < 64 {
            return decode_plain(body, len, values);
        }
        // Filled with a non-zero byte, which allocates plainly (zeros make
        // it `calloc`, slower for short outputs); every byte is written.
        let mut out = vec![0xff; len];
        let (done, good) = path.base64_decode(full, &mut out, alphabet, values);
        if !good {
            return Err(Error);
        }
        decode_rest(&body[done..], &mut out[done / 4 * 3..], values)?;
        Ok(out)
    }

    /// The pre-shifted tables for the alphabet of `values`.
    fn placed(values: &[u8; 256]) -> &'static [[u32; 256]; 4] {
        match values[usize::from(b'+')] {
            62 => &STANDARD_PLACED,
            _ => &URL_SAFE_PLACED,
        }
    }

    /// A group of four characters' 24 bits (top byte set if one is bad).
    fn group(placed: &[[u32; 256]; 4], q: &[u8; 4]) -> u32 {
        placed[0][q[0] as usize]
            | placed[1][q[1] as usize]
            | placed[2][q[2] as usize]
            | placed[3][q[3] as usize]
    }

    /// The last 2 or 3 characters' one or two bytes (as `group`); the bits
    /// past the last byte must be zero (one encoding each).
    fn last(placed: &[[u32; 256]; 4], rest: &[u8]) -> Result<u32, Error> {
        let mut v = 0;
        for (k, &c) in rest.iter().enumerate() {
            v |= placed[k][c as usize];
        }
        let bytes = rest.len() - 1;
        if v << (8 * bytes) & 0x00ff_ffff != 0 {
            return Err(Error);
        }
        Ok(v)
    }

    /// `body` (unpadded), appended to output of `len` bytes reserved.
    fn decode_plain(body: &[u8], len: usize, values: &[u8; 256]) -> Result<Vec<u8>, Error> {
        let placed = placed(values);
        let (quads, rest) = body.as_chunks::<4>();
        let mut out = Vec::with_capacity(len);
        let mut bad = 0;
        // Eight characters to six bytes, then four to three.
        let (pairs, odd) = quads.as_chunks::<2>();
        for [a, b] in pairs {
            let (a, b) = (group(placed, a), group(placed, b));
            bad |= a | b;
            let v = u64::from(a) << 24 | u64::from(b);
            out.extend_from_slice(&v.to_be_bytes()[2..]);
        }
        for quad in odd {
            let v = group(placed, quad);
            bad |= v;
            out.extend_from_slice(&v.to_be_bytes()[1..]);
        }
        if !rest.is_empty() {
            let v = last(placed, rest)?;
            bad |= v;
            match rest.len() {
                2 => out.push((v >> 16) as u8),
                _ => out.extend_from_slice(&[(v >> 16) as u8, (v >> 8) as u8]),
            }
        }
        match bad >> 24 {
            0 => Ok(out),
            _ => Err(Error),
        }
    }

    /// `body` (unpadded) into `out` (sized for it).
    fn decode_rest(body: &[u8], out: &mut [u8], values: &[u8; 256]) -> Result<(), Error> {
        let placed = placed(values);
        let (quads, rest) = body.as_chunks::<4>();
        // The groups or-ed: the top byte set if any character is not in
        // the alphabet.
        let mut bad = 0;
        // Sixteen characters to twelve bytes (four groups a round, which
        // overlap in the processor), then four to three.
        let (fours, odd) = quads.as_chunks::<4>();
        for (twelve, [a, b, c, d]) in out.as_chunks_mut::<12>().0.iter_mut().zip(fours) {
            let [a, b, c, d] = [a, b, c, d].map(|q| group(placed, q));
            bad |= a | b | c | d;
            let x = (u64::from(a) << 40 | u64::from(b) << 16).to_be_bytes();
            let y = (u64::from(c) << 40 | u64::from(d) << 16).to_be_bytes();
            twelve[..6].copy_from_slice(&x[..6]);
            twelve[6..].copy_from_slice(&y[..6]);
        }
        let (triples, tail) = out[12 * fours.len()..].as_chunks_mut::<3>();
        for (triple, quad) in triples.iter_mut().zip(odd) {
            let v = group(placed, quad);
            bad |= v;
            *triple = [(v >> 16) as u8, (v >> 8) as u8, v as u8];
        }
        if !rest.is_empty() {
            let v = last(placed, rest)?;
            bad |= v;
            for (i, o) in tail.iter_mut().enumerate() {
                *o = (v >> (16 - 8 * i)) as u8;
            }
        }
        match bad >> 24 {
            0 => Ok(()),
            _ => Err(Error),
        }
    }

    /// Standard alphabet, padded.
    pub fn encode(bytes: impl AsRef<[u8]>) -> String {
        encode_with(bytes.as_ref(), STANDARD, true, Path::chosen())
    }

    pub fn decode(text: impl AsRef<[u8]>) -> Result<Vec<u8>, Error> {
        decode_with(
            text.as_ref(),
            STANDARD,
            &STANDARD_VALUES,
            true,
            Path::chosen(),
        )
    }

    /// URL-safe alphabet, unpadded (JWTs, PKCE).
    pub fn encode_url(bytes: impl AsRef<[u8]>) -> String {
        encode_with(bytes.as_ref(), URL_SAFE, false, Path::chosen())
    }

    pub fn decode_url(text: impl AsRef<[u8]>) -> Result<Vec<u8>, Error> {
        decode_with(
            text.as_ref(),
            URL_SAFE,
            &URL_SAFE_VALUES,
            false,
            Path::chosen(),
        )
    }

    /// Both alphabets' encodings and decodings on `path`.
    #[cfg(test)]
    pub(super) fn with_path(bytes: &[u8], path: Path) -> [(String, Result<Vec<u8>, Error>); 2] {
        [
            (
                encode_with(bytes, STANDARD, true, path),
                decode_with(bytes, STANDARD, &STANDARD_VALUES, true, path),
            ),
            (
                encode_with(bytes, URL_SAFE, false, path),
                decode_with(bytes, URL_SAFE, &URL_SAFE_VALUES, false, path),
            ),
        ]
    }
}

/// Percent-encoding (RFC 3986) and HTML forms. Decoding copies the runs
/// between escapes whole.
pub mod percent {
    use super::{HEX_VALUES, Path};
    use std::borrow::Cow;

    const UPPER_DIGITS: &[u8; 16] = b"0123456789ABCDEF";

    /// Where the first `%` is (or `+`, if `plus`): by a kernel, then
    /// eight bytes at a time.
    fn find(bytes: &[u8], plus: bool, path: Path) -> Option<usize> {
        // Below 32 bytes calling a kernel costs more than it saves.
        let (done, found) = match bytes.len() {
            32.. => path.find(bytes, plus),
            _ => (0, None),
        };
        if found.is_some() {
            return found;
        }
        let bytes = &bytes[done..];
        const ONES: u64 = 0x0101_0101_0101_0101;
        // The high bit of each zero byte set (and maybe of bytes after the
        // first: only the lowest counts).
        let zeros = |x: u64| x.wrapping_sub(ONES) & !x & ONES << 7;
        let (words, rest) = bytes.as_chunks::<8>();
        for (i, word) in words.iter().enumerate() {
            let word = u64::from_le_bytes(*word);
            let mut found = zeros(word ^ (ONES * u64::from(b'%')));
            if plus {
                found |= zeros(word ^ (ONES * u64::from(b'+')));
            }
            if found != 0 {
                return Some(done + 8 * i + found.trailing_zeros() as usize / 8);
            }
        }
        let at = rest.iter().position(|&b| b == b'%' || (plus && b == b'+'));
        at.map(|i| done + 8 * words.len() + i)
    }

    /// `%XX` sequences decoded, and `+` as a space if `plus`; anything
    /// else, malformed sequences included, kept as it is.
    pub(super) fn decode_with(bytes: &[u8], plus: bool, path: Path) -> Cow<'_, [u8]> {
        // Whether there is anything to decode: on long texts the standard
        // library's search is faster than `find`; on short ones (form
        // fields) one pass of `find` for both bytes is (measured).
        let plain = bytes.len() >= 64 && !bytes.contains(&b'%') && !(plus && bytes.contains(&b'+'));
        let first = if plain { None } else { find(bytes, plus, path) };
        let Some(first) = first else {
            return Cow::Borrowed(bytes);
        };
        let mut out = Vec::with_capacity(bytes.len());
        out.extend_from_slice(&bytes[..first]);
        let mut rest = &bytes[first..];
        loop {
            match rest {
                [b'%', h, l, tail @ ..]
                    if HEX_VALUES[*h as usize] | HEX_VALUES[*l as usize] < 16 =>
                {
                    out.push(HEX_VALUES[*h as usize] << 4 | HEX_VALUES[*l as usize]);
                    rest = tail;
                }
                [b'+', tail @ ..] if plus => {
                    out.push(b' ');
                    rest = tail;
                }
                [] => break,
                // A run of bytes kept, up to the next `%` or `+` (from a
                // `%` not starting an escape, maybe).
                [_, tail @ ..] => {
                    let run = 1 + find(tail, plus, path).unwrap_or(tail.len());
                    out.extend_from_slice(&rest[..run]);
                    rest = &rest[run..];
                }
            }
        }
        Cow::Owned(out)
    }

    /// `%XX` sequences decoded; anything else, malformed sequences
    /// included, kept as it is.
    pub fn decode(bytes: &[u8]) -> Cow<'_, [u8]> {
        decode_with(bytes, false, Path::chosen())
    }

    /// A form's or query's `name=value` pairs: `+` is a space, `%XX` a
    /// byte, text read as UTF-8 (invalid sequences replaced).
    pub fn parse_form(input: &[u8]) -> Vec<(String, String)> {
        let text = |part: &[u8]| match decode_with(part, true, Path::chosen()) {
            Cow::Borrowed(b) => String::from_utf8_lossy(b).into_owned(),
            Cow::Owned(v) => String::from_utf8(v)
                .unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned()),
        };
        input
            .split(|&b| b == b'&')
            .filter(|pair| !pair.is_empty())
            .map(|pair| match pair.iter().position(|&b| b == b'=') {
                Some(i) => (text(&pair[..i]), text(&pair[i + 1..])),
                None => (text(pair), String::new()),
            })
            .collect()
    }

    /// Bytes form values keep as they are.
    const KEPT: [bool; 256] = {
        let mut table = [false; 256];
        let mut b = 0;
        while b < 256 {
            table[b] = matches!(b as u8, b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'*' | b'-' | b'.' | b'_');
            b += 1;
        }
        table
    };

    fn push_form_value(out: &mut Vec<u8>, mut bytes: &[u8]) {
        loop {
            let run = bytes.iter().position(|b| !KEPT[*b as usize]);
            let run = run.unwrap_or(bytes.len());
            out.extend_from_slice(&bytes[..run]);
            let Some((&b, rest)) = bytes[run..].split_first() else {
                return;
            };
            if b == b' ' {
                out.push(b'+');
            } else {
                let digit = |d: u8| UPPER_DIGITS[usize::from(d)];
                out.extend_from_slice(&[b'%', digit(b >> 4), digit(b & 15)]);
            }
            bytes = rest;
        }
    }

    /// A form value: letters, digits and `*-._` as they are, space as `+`,
    /// every other byte as `%XX`.
    pub fn form_value(bytes: &[u8]) -> String {
        let mut out = Vec::with_capacity(bytes.len());
        push_form_value(&mut out, bytes);
        String::from_utf8(out).expect("ASCII")
    }

    /// A form body from pairs.
    pub fn form<'a>(pairs: impl IntoIterator<Item = (&'a str, &'a str)>) -> String {
        let mut out = Vec::new();
        for (k, v) in pairs {
            if !out.is_empty() {
                out.push(b'&');
            }
            push_form_value(&mut out, k.as_bytes());
            out.push(b'=');
            push_form_value(&mut out, v.as_bytes());
        }
        String::from_utf8(out).expect("ASCII")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hex_round_trips() {
        assert_eq!(hex::encode([0u8, 0x9f, 0xff]), "009fff");
        assert_eq!(hex::decode("009FfF").unwrap(), [0, 0x9f, 0xff]);
        assert_eq!(hex::decode("abc"), Err(hex::Error::OddLength));
        assert_eq!(hex::decode("zz"), Err(hex::Error::InvalidDigit('z')));
        let mut out = [0u8; 2];
        hex::decode_to_slice("beef", &mut out).unwrap();
        assert_eq!(out, [0xbe, 0xef]);
        assert_eq!(
            hex::decode_to_slice("be", &mut out),
            Err(hex::Error::WrongLength)
        );
    }

    #[test]
    fn base64_follows_rfc_4648() {
        // RFC 4648 §10.
        for (plain, coded) in [
            ("", ""),
            ("f", "Zg=="),
            ("fo", "Zm8="),
            ("foo", "Zm9v"),
            ("foob", "Zm9vYg=="),
            ("fooba", "Zm9vYmE="),
            ("foobar", "Zm9vYmFy"),
        ] {
            assert_eq!(base64::encode(plain), coded);
            assert_eq!(base64::decode(coded).unwrap(), plain.as_bytes());
            assert_eq!(base64::encode_url(plain), coded.trim_end_matches('='));
            assert_eq!(
                base64::decode_url(coded.trim_end_matches('=')).unwrap(),
                plain.as_bytes()
            );
        }
        assert_eq!(base64::encode([0xfb, 0xff]), "+/8=");
        assert_eq!(base64::encode_url([0xfb, 0xff]), "-_8");
        // Strict: missing or extra padding, stray characters, other
        // alphabets, non-zero unused bits.
        for bad in [
            "Zg", "Zg=", "Zg===", "Z", "Zm9v!", "-_8=", "Zh==", "Zm9=", " Zm9v",
        ] {
            assert!(base64::decode(bad).is_err(), "{bad}");
        }
        for bad in ["Zg==", "+/8", "Zh", "Z"] {
            assert!(base64::decode_url(bad).is_err(), "{bad}");
        }
    }

    /// Every kernel this CPU runs agrees with the plain code, on random
    /// input, valid and not, of every length around the blocks.
    #[test]
    fn kernels_agree_with_plain_code() {
        let alphabet =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/-_=%+ .\x00\xff";
        for len in (0..300).chain([1000, 4097]) {
            for _ in 0..4 {
                let bytes: Vec<u8> = (0..len).map(|_| crate::rand::u8(..)).collect();
                let mut texts = vec![
                    bytes.clone(),
                    base64::encode(&bytes).into_bytes(),
                    base64::encode_url(&bytes).into_bytes(),
                    hex::encode(&bytes).into_bytes(),
                ];
                let chars = (0..len).map(|_| alphabet[crate::rand::usize(..alphabet.len())]);
                texts.push(chars.collect());
                // A valid text with one character changed.
                for mut t in texts.clone() {
                    if !t.is_empty() {
                        let i = crate::rand::usize(..t.len());
                        t[i] = alphabet[crate::rand::usize(..alphabet.len())];
                        texts.push(t);
                    }
                }
                for t in &texts {
                    let plain = (
                        base64::with_path(t, Path::Portable),
                        hex::with_path(t, Path::Portable),
                        percent::decode_with(t, false, Path::Portable),
                        percent::decode_with(t, true, Path::Portable),
                    );
                    for path in Path::all() {
                        let got = (
                            base64::with_path(t, path),
                            hex::with_path(t, path),
                            percent::decode_with(t, false, path),
                            percent::decode_with(t, true, path),
                        );
                        assert_eq!(got, plain, "{path:?} {t:?}");
                    }
                }
            }
        }
    }

    #[test]
    fn percent_and_forms() {
        assert_eq!(&*percent::decode(b"a%20b%zz%4"), b"a b%zz%4");
        assert!(matches!(
            percent::decode(b"plain"),
            std::borrow::Cow::Borrowed(_)
        ));
        assert_eq!(
            percent::parse_form(b"a=1&b=x+y%21&&c&d=%E2%82%AC&e=%ff"),
            [
                ("a".into(), "1".into()),
                ("b".into(), "x y!".into()),
                ("c".into(), String::new()),
                ("d".into(), "€".into()),
                ("e".into(), "\u{fffd}".into()),
            ]
        );
        assert_eq!(
            percent::form_value("a b&c=d/é*-._~".as_bytes()),
            "a+b%26c%3Dd%2F%C3%A9*-._%7E"
        );
        assert_eq!(
            percent::form([("grant_type", "client_credentials"), ("scope", "a b")]),
            "grant_type=client_credentials&scope=a+b"
        );
    }
}
