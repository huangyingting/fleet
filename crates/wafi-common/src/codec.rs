//! Hexadecimal, Base64 (RFC 4648), percent-encoding (RFC 3986) and HTML
//! forms (`application/x-www-form-urlencoded`), written here rather than
//! taken from third parties.
//!
//! Hexadecimal, Base64 and the search for escapes run vector kernels where
//! the CPU has them (AVX2 on x86-64-v3, and AVX-512 VBMI for Base64 on
//! x86-64-v4 CPUs with it; NEON on Arm; see `crate::simd`), chosen once;
//! each kernel handles whole blocks and the plain code the rest. The
//! hexadecimal and Base64 functions are compiled whole once per path
//! (`Path::run`), so short inputs pay no call into a kernel, and write
//! their output into uninitialised memory (`written`).
//! `WAFI_SIMD=portable` keeps to the plain code.

use std::mem::MaybeUninit;
use std::sync::OnceLock;

#[cfg(target_arch = "aarch64")]
mod arm;
#[cfg(target_arch = "x86_64")]
mod x86;

/// Runs `$body`, with `$p` bound to `$path`, compiled for the path's
/// instructions: `$body` (kernels and plain code alike) is inlined into one
/// copy per path, so calling a kernel costs nothing, even on inputs of a
/// few bytes. (A macro, not a function taking a closure: each copy is then
/// a closure of its own, called once, which the compiler inlines.) Bodies
/// fill output allocated by the caller and return what fits in registers:
/// a `String` returned from the copy through memory, read back at once
/// with wider loads than it was written with, stalled callers about 8 ns
/// (store forwarding failing; quiet Ice Lake VM). For the same reason the
/// public functions, which only allocate and dispatch, are always inlined.
macro_rules! run {
    ($path:expr, |$p:ident| $body:expr) => {{
        use $crate::codec::Path;
        match $path {
            Path::Portable => {
                let f = || {
                    let $p = Path::Portable;
                    $body
                };
                $crate::codec::plain(f)
            }
            #[cfg(target_arch = "x86_64")]
            Path::Avx2 => {
                let f = || {
                    let $p = Path::Avx2;
                    $body
                };
                // SAFETY: `Avx2` is made only where x86-64-v3 is detected.
                unsafe { $crate::codec::x86::avx2(f) }
            }
            #[cfg(target_arch = "x86_64")]
            Path::Vbmi => {
                let f = || {
                    let $p = Path::Vbmi;
                    $body
                };
                // SAFETY: `Vbmi` is made only where x86-64-v4 and AVX-512
                // VBMI are detected.
                unsafe { $crate::codec::x86::vbmi(f) }
            }
            // NEON is in every 64-bit Arm CPU, plain code included.
            #[cfg(target_arch = "aarch64")]
            Path::Neon => {
                let f = || {
                    let $p = Path::Neon;
                    $body
                };
                $crate::codec::plain(f)
            }
        }
    }};
}

/// Runs `f`, kept out of line (as the other paths' copies are), so that
/// callers inline only allocation and dispatch.
#[inline(never)]
fn plain<R>(f: impl FnOnce() -> R) -> R {
    f()
}

/// The kernels the codecs run.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Path {
    Portable,
    /// Made only where AVX2 (and the rest of x86-64-v3) is detected.
    #[cfg(target_arch = "x86_64")]
    Avx2,
    /// AVX2 with AVX-512 VBMI for Base64: made only where both (and the
    /// rest of x86-64-v4) are detected.
    #[cfg(target_arch = "x86_64")]
    Vbmi,
    /// Made only on Arm, where NEON always is.
    #[cfg(target_arch = "aarch64")]
    Neon,
}

/// Characters from which Base64 decoding runs 512-bit blocks (below,
/// 256-bit and masked 128-bit ones are faster; measured). Encoding runs
/// them from the first byte.
#[cfg(target_arch = "x86_64")]
const VBMI_DECODE_FROM: usize = 64;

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
    #[inline(always)]
    fn base64_encode(
        self,
        input: &[u8],
        out: &mut [MaybeUninit<u8>],
        alphabet: &[u8; 64],
        vectors: &Vectors,
    ) -> usize {
        let _ = (alphabet, vectors); // (not all paths use both)
        match self {
            Path::Portable => 0,
            // SAFETY: `Avx2` is made only where AVX2 is detected.
            #[cfg(target_arch = "x86_64")]
            Path::Avx2 => unsafe { x86::base64_encode(input, out, vectors) },
            // SAFETY: `Vbmi` is made only where AVX-512 VBMI (and AVX2) is
            // detected.
            #[cfg(target_arch = "x86_64")]
            Path::Vbmi => unsafe { x86::base64_encode_vbmi(input, out, alphabet) },
            // SAFETY: NEON is in every 64-bit Arm CPU.
            #[cfg(target_arch = "aarch64")]
            #[allow(unused_unsafe)]
            Path::Neon => unsafe { arm::base64_encode(input, out, alphabet) },
        }
    }

    /// Base64-decodes whole blocks of `text` into `out`: the characters
    /// done, and whether they all were in the alphabet (that of `vectors`
    /// and `values`).
    #[inline(always)]
    fn base64_decode(
        self,
        text: &[u8],
        out: &mut [MaybeUninit<u8>],
        vectors: &Vectors,
        values: &[u8; 256],
    ) -> (usize, bool) {
        let _ = (vectors, values); // (not all paths use both)
        match self {
            Path::Portable => (0, true),
            // SAFETY: `Avx2` is made only where AVX2 is detected.
            #[cfg(target_arch = "x86_64")]
            Path::Avx2 => unsafe { x86::base64_decode(text, out, vectors) },
            // SAFETY: `Vbmi` is made only where AVX-512 VBMI (and AVX2) is
            // detected.
            #[cfg(target_arch = "x86_64")]
            Path::Vbmi => unsafe {
                match text.len() {
                    VBMI_DECODE_FROM.. => x86::base64_decode_vbmi(text, out, values),
                    16.. => x86::base64_decode(text, out, vectors),
                    _ => x86::base64_decode_masked(text, out, vectors),
                }
            },
            // SAFETY: NEON is in every 64-bit Arm CPU.
            #[cfg(target_arch = "aarch64")]
            #[allow(unused_unsafe)]
            Path::Neon => unsafe { arm::base64_decode(text, out, vectors) },
        }
    }

    /// Hex-encodes whole blocks of `input` into `out`: the bytes done.
    #[inline(always)]
    fn hex_encode(self, input: &[u8], out: &mut [MaybeUninit<u8>]) -> usize {
        match self {
            Path::Portable => 0,
            // SAFETY: `Avx2` is made only where AVX2 is detected.
            #[cfg(target_arch = "x86_64")]
            Path::Avx2 => unsafe { x86::hex_encode(input, out) },
            // SAFETY: `Vbmi` is made only where x86-64-v4 is detected.
            #[cfg(target_arch = "x86_64")]
            Path::Vbmi => unsafe {
                match input.len() {
                    8.. => x86::hex_encode(input, out),
                    _ => x86::hex_encode_masked(input, out),
                }
            },
            // SAFETY: NEON is in every 64-bit Arm CPU.
            #[cfg(target_arch = "aarch64")]
            #[allow(unused_unsafe)]
            Path::Neon => unsafe { arm::hex_encode(input, out) },
        }
    }

    /// Hex-decodes whole blocks of `text` into `out`: the digits done, and
    /// whether they all were digits.
    #[inline(always)]
    fn hex_decode(self, text: &[u8], out: &mut [MaybeUninit<u8>]) -> (usize, bool) {
        match self {
            Path::Portable => (0, true),
            // SAFETY: `Avx2` is made only where AVX2 is detected.
            #[cfg(target_arch = "x86_64")]
            Path::Avx2 => unsafe { x86::hex_decode(text, out) },
            // SAFETY: `Vbmi` is made only where x86-64-v4 is detected.
            #[cfg(target_arch = "x86_64")]
            Path::Vbmi => unsafe {
                match text.len() {
                    16.. => x86::hex_decode(text, out),
                    _ => x86::hex_decode_masked(text, out),
                }
            },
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

/// `len` bytes, written by `fill` into memory not zeroed first (as zeroing
/// would cost, `calloc` or `memset`): `fill` gets exactly `len` bytes of
/// uninitialised memory, must write every one of them and returns how many
/// it wrote, or fails.
#[inline(always)]
fn written<E>(
    len: usize,
    fill: impl Fn(&mut [MaybeUninit<u8>]) -> Result<usize, E>,
) -> Result<Vec<u8>, E> {
    let mut out = Vec::with_capacity(len);
    let wrote = fill(&mut out.spare_capacity_mut()[..len])?;
    debug_assert_eq!(wrote, len, "every byte written");
    // In debug builds, that every byte is written: two more runs, over
    // memory filled differently, agree.
    #[cfg(debug_assertions)]
    {
        let runs = [0u8, 0xff].map(|byte| {
            let mut run = vec![MaybeUninit::new(byte); len];
            let _ = fill(&mut run);
            // SAFETY: `vec!` initialised every byte, and `fill` writes
            // bytes only.
            run.into_iter()
                .map(|b| unsafe { b.assume_init() })
                .collect::<Vec<u8>>()
        });
        assert!(runs[0] == runs[1], "every byte written");
    }
    // SAFETY: `fill` wrote the first `len` bytes of the capacity, every
    // one (as it promises, checked above in debug builds).
    unsafe { out.set_len(len) };
    Ok(out)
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

/// Tables of a Base64 alphabet for the vector kernels (Wojciech Muła's
/// methods), made once as constants.
///
/// Decoding goes by nibbles: a character is in the alphabet if its low
/// nibble's entry in `low` and its high nibble's in `high` share no bit,
/// and its value is itself plus `roll`'s entry for its high nibble (that
/// plus 8 for the alphabet's last character, `last`). Encoding adds to
/// each 6-bit value the `offsets` entry of its range: 0 for a..z (26 to
/// 51), 1 to 10 for digits, 11 and 12 for the last two, 13 for A..Z.
#[allow(dead_code)] // (not every architecture's kernels use them all)
struct Vectors {
    low: [u8; 16],
    high: [u8; 16],
    roll: [u8; 16],
    last: u8,
    offsets: [u8; 16],
}

impl Vectors {
    /// The tables for `alphabet`, which must have at most eight distinct
    /// sets of low nibbles by high nibble, and one offset from character
    /// to value by high nibble but for its last character, as the RFC 4648
    /// alphabets do (checked as the constants are made).
    const fn of(alphabet: &[u8; 64]) -> Vectors {
        // The low nibbles in the alphabet, by high nibble.
        let mut valid = [0u16; 16];
        let mut k = 0;
        while k < 64 {
            let c = alphabet[k];
            valid[(c >> 4) as usize] |= 1 << (c & 15);
            k += 1;
        }
        // A bit for each distinct set: a high nibble's.
        let mut kinds = [0u16; 8];
        let mut count = 0;
        let mut high = [0u8; 16];
        let mut h = 0;
        while h < 16 {
            let mut kind = 0;
            while kind < count && kinds[kind] != valid[h] {
                kind += 1;
            }
            if kind == count {
                assert!(count < 8, "at most eight kinds of high nibble");
                kinds[count] = valid[h];
                count += 1;
            }
            high[h] = 1 << kind;
            h += 1;
        }
        // A low nibble's: the bits of the sets without it.
        let mut low = [0u8; 16];
        let mut l = 0;
        while l < 16 {
            let mut kind = 0;
            while kind < count {
                if kinds[kind] >> l & 1 == 0 {
                    low[l] |= 1 << kind;
                }
                kind += 1;
            }
            l += 1;
        }
        let mut roll = [0u8; 16];
        let mut set = [false; 16];
        let mut k = 0;
        while k < 64 {
            let c = alphabet[k];
            let at = (c >> 4) as usize + if k == 63 { 8 } else { 0 };
            let offset = (k as u8).wrapping_sub(c);
            assert!(!set[at] || roll[at] == offset, "one offset by high nibble");
            roll[at] = offset;
            set[at] = true;
            k += 1;
        }
        let mut offsets = [0u8; 16];
        offsets[0] = b'a'.wrapping_sub(26);
        let mut k = 1;
        while k <= 10 {
            offsets[k] = b'0'.wrapping_sub(52);
            k += 1;
        }
        offsets[11] = alphabet[62].wrapping_sub(62);
        offsets[12] = alphabet[63].wrapping_sub(63);
        offsets[13] = b'A';
        Vectors {
            low,
            high,
            roll,
            last: alphabet[63],
            offsets,
        }
    }
}

/// Lower-case hexadecimal.
pub mod hex {
    use super::{HEX_VALUES, Path};
    use std::convert::Infallible;
    use std::mem::MaybeUninit;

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

    #[inline(always)]
    pub fn encode(bytes: impl AsRef<[u8]>) -> String {
        encode_with(bytes.as_ref(), Path::chosen())
    }

    #[inline(always)]
    fn encode_with(bytes: &[u8], path: Path) -> String {
        // Compiled for AVX-512, the kernel's interleaving becomes VPERMT2B,
        // which Ice Lake runs on one port only (16% slower there; quiet VM):
        // the AVX2 copy runs it, the AVX-512 one only what is too short.
        #[cfg(target_arch = "x86_64")]
        let path = match path {
            Path::Vbmi if bytes.len() >= 8 => Path::Avx2,
            path => path,
        };
        let Ok(out) = super::written(
            bytes.len() * 2,
            #[inline(always)]
            |out| Ok::<_, Infallible>(run!(path, |path| encode_into(bytes, out, path))),
        );
        super::ascii(out)
    }

    /// `bytes` into `out` (twice as long): the digits written.
    #[inline(always)]
    fn encode_into(bytes: &[u8], out: &mut [MaybeUninit<u8>], path: Path) -> usize {
        let done = path.hex_encode(bytes, out);
        let pairs = out[2 * done..].as_chunks_mut::<2>().0;
        for (pair, b) in pairs.iter_mut().zip(&bytes[done..]) {
            *pair = PAIRS[*b as usize].map(MaybeUninit::new);
        }
        2 * done + 2 * pairs.len().min(bytes.len() - done)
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
    /// at once (a failure names the first that is not one): the bytes
    /// written.
    #[inline(always)]
    fn decode_into(text: &[u8], out: &mut [MaybeUninit<u8>], path: Path) -> Result<usize, Error> {
        let (done, mut good) = path.hex_decode(text, out);
        let mut bad = 0;
        let pairs = text[done..].as_chunks::<2>().0;
        let tail = &mut out[done / 2..];
        for (o, [high, low]) in tail.iter_mut().zip(pairs) {
            let (high, low) = (HEX_VALUES[*high as usize], HEX_VALUES[*low as usize]);
            bad |= high | low;
            *o = MaybeUninit::new(high << 4 | low);
        }
        good &= bad <= 15;
        if !good {
            let c = text.iter().find(|c| HEX_VALUES[**c as usize] > 15);
            return Err(Error::InvalidDigit(*c.expect("a non-digit") as char));
        }
        Ok(done / 2 + tail.len().min(pairs.len()))
    }

    #[inline(always)]
    fn decode_with(text: &[u8], path: Path) -> Result<Vec<u8>, Error> {
        if text.len() % 2 != 0 {
            return Err(Error::OddLength);
        }
        super::written(
            text.len() / 2,
            #[inline(always)]
            |out| run!(path, |path| decode_into(text, out, path)),
        )
    }

    /// Either case.
    #[inline(always)]
    pub fn decode(text: impl AsRef<[u8]>) -> Result<Vec<u8>, Error> {
        decode_with(text.as_ref(), Path::chosen())
    }

    /// Into `out`, which the digits must fill exactly.
    #[inline(always)]
    pub fn decode_to_slice(text: impl AsRef<[u8]>, out: &mut [u8]) -> Result<(), Error> {
        let text = text.as_ref();
        if text.len() % 2 != 0 {
            return Err(Error::OddLength);
        }
        if text.len() / 2 != out.len() {
            return Err(Error::WrongLength);
        }
        // SAFETY: the decoder writes initialised bytes only, so `out`
        // stays initialised.
        let out = unsafe { &mut *(out as *mut [u8] as *mut [MaybeUninit<u8>]) };
        run!(Path::chosen(), |path| decode_into(text, out, path)
            .map(|_| ()))
    }

    #[cfg(test)]
    pub(super) fn with_path(text: &[u8], path: Path) -> (String, Result<Vec<u8>, Error>) {
        (encode_with(text, path), decode_with(text, path))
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
    use super::{Path, Vectors};
    use std::convert::Infallible;
    use std::mem::MaybeUninit;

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
    static STANDARD_VECTORS: Vectors = Vectors::of(STANDARD);
    static URL_SAFE_VECTORS: Vectors = Vectors::of(URL_SAFE);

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

    /// The standard alphabet, padded, or the URL-safe one, unpadded (a
    /// constant, so that each copy's tables are too).
    #[inline(always)]
    fn encode_with<const URL: bool>(bytes: &[u8], path: Path) -> String {
        let (triples, rest) = bytes.as_chunks::<3>();
        let len = match (rest.len(), !URL) {
            (0, _) => triples.len() * 4,
            (_, true) => triples.len() * 4 + 4,
            (n, false) => triples.len() * 4 + n + 1,
        };
        let Ok(out) = super::written(
            len,
            #[inline(always)]
            |out| Ok::<_, Infallible>(run!(path, |path| encode_into::<URL>(bytes, out, path))),
        );
        super::ascii(out)
    }

    /// `bytes` into `out` (sized for them): the characters written. The
    /// alphabet's tables are chosen here, in each path's copy, so that they
    /// are constants there.
    #[inline(always)]
    fn encode_into<const URL: bool>(
        bytes: &[u8],
        out: &mut [MaybeUninit<u8>],
        path: Path,
    ) -> usize {
        let (alphabet, vectors, pad) = match URL {
            false => (STANDARD, &STANDARD_VECTORS, true),
            true => (URL_SAFE, &URL_SAFE_VECTORS, false),
        };
        let done = path.base64_encode(bytes, out, alphabet, vectors);
        let more = encode_rest(&bytes[done..], &mut out[done / 3 * 4..], alphabet, pad);
        done / 3 * 4 + more
    }

    /// `bytes` into `out` (sized for them), padded if `pad`: the
    /// characters written.
    #[inline(always)]
    fn encode_rest(
        bytes: &[u8],
        out: &mut [MaybeUninit<u8>],
        alphabet: &[u8; 64],
        pad: bool,
    ) -> usize {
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
            ]
            .map(MaybeUninit::new);
        }
        let wide = 2 * wide;
        let quads = out[8 * wide..].as_chunks_mut::<4>().0;
        for (quad, [a, b, c]) in quads.iter_mut().zip(&triples[2 * wide..]) {
            let v = u64::from(*a) << 16 | u64::from(*b) << 8 | u64::from(*c);
            let [a, b] = [pair(v, 12), pair(v, 0)];
            *quad = [a[0], a[1], b[0], b[1]].map(MaybeUninit::new);
        }
        let wrote = 4 * triples.len();
        // The last one or two bytes, spelled out (see `last`).
        let [a, b] = match *rest {
            [] => return wrote,
            [a] => [a, 0],
            [a, b, ..] => [a, b],
        };
        let v = u64::from(a) << 16 | u64::from(b) << 8;
        let third = if rest.len() > 1 { char(v, 6) } else { b'=' };
        let tail = &mut out[wrote..];
        tail[0] = MaybeUninit::new(char(v, 18));
        tail[1] = MaybeUninit::new(char(v, 12));
        let three = pad || rest.len() > 1;
        if three {
            tail[2] = MaybeUninit::new(third);
        }
        if pad {
            tail[3] = MaybeUninit::new(b'=');
        }
        wrote + 2 + usize::from(three) + usize::from(pad)
    }

    /// As `encode_with`.
    #[inline(always)]
    fn decode_with<const URL: bool>(text: &[u8], path: Path) -> Result<Vec<u8>, Error> {
        let body = if !URL {
            if text.len() % 4 != 0 {
                return Err(Error);
            }
            let pads = match text {
                [.., b'=', b'=', b'='] => return Err(Error),
                [.., b'=', b'='] => 2,
                [.., b'='] => 1,
                _ => 0,
            };
            &text[..text.len() - pads]
        } else {
            text
        };
        let (quads, rest) = body.as_chunks::<4>();
        if rest.len() == 1 {
            return Err(Error);
        }
        let len = quads.len() * 3 + rest.len().saturating_sub(1);
        super::written(
            len,
            #[inline(always)]
            |out| {
                run!(path, |path| decode_into::<URL>(
                    body,
                    quads.len(),
                    out,
                    path
                ))
            },
        )
    }

    /// `body` (unpadded, `quads` whole groups of four, then the rest) into
    /// `out` (sized for it): the bytes written. As `encode_into`.
    #[inline(always)]
    fn decode_into<const URL: bool>(
        body: &[u8],
        quads: usize,
        out: &mut [MaybeUninit<u8>],
        path: Path,
    ) -> Result<usize, Error> {
        let (values, vectors) = match URL {
            false => (&STANDARD_VALUES, &STANDARD_VECTORS),
            true => (&URL_SAFE_VALUES, &URL_SAFE_VECTORS),
        };
        match path.base64_decode(&body[..4 * quads], out, vectors, values) {
            (done, true) => {
                let more = decode_rest(&body[done..], &mut out[done / 4 * 3..], values)?;
                Ok(done / 4 * 3 + more)
            }
            (_, false) => Err(Error),
        }
    }

    /// The pre-shifted tables for the alphabet of `values`.
    fn placed(values: &[u8; 256]) -> &'static [[u32; 256]; 4] {
        match values[usize::from(b'+')] {
            62 => &STANDARD_PLACED,
            _ => &URL_SAFE_PLACED,
        }
    }

    /// A group of four characters' 24 bits (top byte set if one is bad).
    #[inline(always)]
    fn group(placed: &[[u32; 256]; 4], q: &[u8; 4]) -> u32 {
        placed[0][q[0] as usize]
            | placed[1][q[1] as usize]
            | placed[2][q[2] as usize]
            | placed[3][q[3] as usize]
    }

    /// The last 2 or 3 characters' one or two bytes (as `group`); the bits
    /// past the last byte must be zero (one encoding each).
    fn last(placed: &[[u32; 256]; 4], rest: &[u8]) -> Result<u32, Error> {
        // Spelled out, not a loop: loops this short the compiler would
        // otherwise make AVX-512 gathers of, several times slower.
        let at = |k: usize| placed[k][rest[k] as usize];
        let v = at(0) | at(1) | if rest.len() > 2 { at(2) } else { 0 };
        let bytes = rest.len() - 1;
        if v << (8 * bytes) & 0x00ff_ffff != 0 {
            return Err(Error);
        }
        Ok(v)
    }

    /// `body` (unpadded) into `out` (sized for it): the bytes written.
    #[inline(always)]
    fn decode_rest(
        body: &[u8],
        out: &mut [MaybeUninit<u8>],
        values: &[u8; 256],
    ) -> Result<usize, Error> {
        let placed = placed(values);
        let (quads, rest) = body.as_chunks::<4>();
        // The groups or-ed: the top byte set if any character is not in
        // the alphabet.
        let mut bad = 0;
        // Sixteen characters to twelve bytes (four groups a round, which
        // overlap in the processor), then four to three.
        let (fours, odd) = quads.as_chunks::<4>();
        let (twelves, _) = out.as_chunks_mut::<12>();
        for (twelve, [a, b, c, d]) in twelves.iter_mut().zip(fours) {
            let [a, b, c, d] = [a, b, c, d].map(|q| group(placed, q));
            bad |= a | b | c | d;
            // Eight bytes and four, two stores (twelve single-byte stores
            // on Arm otherwise, slower than the base64 crate there; quiet
            // Cobalt 100 VM). The top bytes, set if a group is bad, spoil
            // only output then dropped.
            let (a, b, c, d) = (u64::from(a), u64::from(b), u64::from(c), d & 0xff_ffff);
            let high = (a << 40 | b << 16 | c >> 8).to_be_bytes();
            let low = ((c as u32) << 24 | d).to_be_bytes();
            twelve[..8].write_copy_of_slice(&high);
            twelve[8..].write_copy_of_slice(&low);
        }
        let (triples, tail) = out[12 * fours.len()..].as_chunks_mut::<3>();
        // At most three groups, spelled out (see `last`).
        let mut triple = |k: usize| {
            let v = group(placed, &odd[k]);
            bad |= v;
            triples[k] = [(v >> 16) as u8, (v >> 8) as u8, v as u8].map(MaybeUninit::new);
        };
        if !odd.is_empty() {
            triple(0);
        }
        if odd.len() > 1 {
            triple(1);
        }
        if odd.len() > 2 {
            triple(2);
        }
        if !rest.is_empty() {
            let v = last(placed, rest)?;
            bad |= v;
            // One or two bytes, spelled out (see `last`).
            tail[0] = MaybeUninit::new((v >> 16) as u8);
            if let Some(o) = tail.get_mut(1) {
                *o = MaybeUninit::new((v >> 8) as u8);
            }
        }
        match bad >> 24 {
            0 => Ok(12 * fours.len() + 3 * odd.len() + tail.len()),
            _ => Err(Error),
        }
    }

    /// Standard alphabet, padded.
    #[inline(always)]
    pub fn encode(bytes: impl AsRef<[u8]>) -> String {
        encode_with::<false>(bytes.as_ref(), Path::chosen())
    }

    #[inline(always)]
    pub fn decode(text: impl AsRef<[u8]>) -> Result<Vec<u8>, Error> {
        decode_with::<false>(text.as_ref(), Path::chosen())
    }

    /// URL-safe alphabet, unpadded (JWTs, PKCE).
    #[inline(always)]
    pub fn encode_url(bytes: impl AsRef<[u8]>) -> String {
        encode_with::<true>(bytes.as_ref(), Path::chosen())
    }

    #[inline(always)]
    pub fn decode_url(text: impl AsRef<[u8]>) -> Result<Vec<u8>, Error> {
        decode_with::<true>(text.as_ref(), Path::chosen())
    }

    /// Both alphabets' encodings and decodings on `path`.
    #[cfg(test)]
    pub(super) fn with_path(bytes: &[u8], path: Path) -> [(String, Result<Vec<u8>, Error>); 2] {
        [
            (
                encode_with::<false>(bytes, path),
                decode_with::<false>(bytes, path),
            ),
            (
                encode_with::<true>(bytes, path),
                decode_with::<true>(bytes, path),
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

    /// One part of a form pair, decoded: `+` is a space, `%XX` a byte;
    /// borrowed when there is nothing to decode.
    pub fn decode_form_part(bytes: &[u8]) -> Cow<'_, [u8]> {
        decode_with(bytes, true, Path::chosen())
    }

    /// `bytes` as a form value, appended to `out` (see [`form_value`]).
    pub fn push_form_value(out: &mut Vec<u8>, mut bytes: &[u8]) {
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
