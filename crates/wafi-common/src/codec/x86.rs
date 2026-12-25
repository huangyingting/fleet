//! AVX2 (x86-64-v3) and AVX-512 VBMI kernels for the codecs: each handles
//! the whole blocks of its input (with 128-bit steps from 16 bytes, and
//! the last block again, overlapping, where that gives the same output)
//! and returns how much it consumed, leaving the rest (and the reporting
//! of errors) to the plain code. They write into uninitialised output.
//!
//! `avx2` and `vbmi` run a whole codec function compiled for their
//! instructions, the kernels inlined into it.
//!
//! The main loops step pointers rather than index from a base: Intel's
//! store address units take only simple addresses, and indexed stores
//! compete with loads for the others (hexadecimal encoding was a third
//! slower so on a quiet Ice Lake VM).

use std::arch::x86_64::*;
use std::mem::MaybeUninit;

/// Runs `f` with AVX2 (and the rest of x86-64-v3 the codecs use): `f` is
/// inlined here, so what it calls is compiled for AVX2 too.
#[target_feature(enable = "avx2,bmi1,bmi2,lzcnt,popcnt")]
pub(super) fn avx2<R>(f: impl FnOnce() -> R) -> R {
    f()
}

/// Runs `f` with AVX-512 VBMI (and AVX2), as `avx2` does.
#[target_feature(enable = "avx2,bmi1,bmi2,lzcnt,popcnt,avx512f,avx512bw,avx512vl,avx512vbmi")]
pub(super) fn vbmi<R>(f: impl FnOnce() -> R) -> R {
    f()
}

/// Stores the low 16 bytes of `v` at `out[o..]`.
///
/// # Safety
/// `o + 16 <= out.len()`.
#[inline(always)]
#[target_feature(enable = "avx2")]
unsafe fn store16(out: &mut [MaybeUninit<u8>], o: usize, v: __m128i) {
    debug_assert!(o + 16 <= out.len());
    // SAFETY: as the caller promises.
    unsafe { _mm_storeu_si128(out.as_mut_ptr().add(o).cast(), v) }
}

/// 16 bytes of `bytes` from `i`, in the low half (the high half zero:
/// 128-bit steps run the 256-bit code, which costs the same).
#[inline(always)]
#[target_feature(enable = "avx2")]
fn load16(bytes: &[u8], i: usize) -> __m256i {
    assert!(i + 16 <= bytes.len());
    // SAFETY: i + 16 <= bytes.len().
    _mm256_zextsi128_si256(unsafe { _mm_loadu_si128(bytes.as_ptr().add(i).cast()) })
}

/// 32 bytes of `bytes` from `i`.
#[inline(always)]
#[target_feature(enable = "avx2")]
fn load32(bytes: &[u8], i: usize) -> __m256i {
    debug_assert!(i + 32 <= bytes.len());
    // SAFETY: callers keep i + 32 <= bytes.len() (their loop conditions).
    unsafe { _mm256_loadu_si256(bytes.as_ptr().add(i).cast()) }
}

/// Base64: the 12 bytes at the start of each 128-bit lane of `v` to 16
/// characters (Wojciech Muła's method: bytes moved into place by a
/// shuffle, 6-bit fields cut out by two multiplications, characters made
/// by adding a per-range offset looked up by a shuffle).
#[inline(always)]
#[target_feature(enable = "avx2")]
fn base64_encode_lanes(v: __m256i, offsets: __m256i) -> __m256i {
    let shuffle = _mm256_setr_epi8(
        1, 0, 2, 1, 4, 3, 5, 4, 7, 6, 8, 7, 10, 9, 11, 10, //
        1, 0, 2, 1, 4, 3, 5, 4, 7, 6, 8, 7, 10, 9, 11, 10,
    );
    let v = _mm256_shuffle_epi8(v, shuffle);
    let t0 = _mm256_and_si256(v, _mm256_set1_epi32(0x0fc0_fc00));
    let t1 = _mm256_mulhi_epu16(t0, _mm256_set1_epi32(0x0400_0040));
    let t2 = _mm256_and_si256(v, _mm256_set1_epi32(0x003f_03f0));
    let t3 = _mm256_mullo_epi16(t2, _mm256_set1_epi32(0x0100_0010));
    let fields = _mm256_or_si256(t1, t3);
    let mut range = _mm256_subs_epu8(fields, _mm256_set1_epi8(51));
    let upper = _mm256_cmpgt_epi8(_mm256_set1_epi8(26), fields);
    range = _mm256_or_si256(range, _mm256_and_si256(upper, _mm256_set1_epi8(13)));
    _mm256_add_epi8(_mm256_shuffle_epi8(offsets, range), fields)
}

/// A 16-byte table, in each lane.
#[inline(always)]
#[target_feature(enable = "avx2")]
fn table(t: &[u8; 16]) -> __m256i {
    // SAFETY: 16 bytes read from a 16-byte array.
    _mm256_broadcastsi128_si256(unsafe { _mm_loadu_si128(t.as_ptr().cast()) })
}

/// The first `n` (at most 16) lanes of a mask.
#[inline(always)]
fn first(n: usize) -> u16 {
    debug_assert!(n <= 16);
    (((1u32 << n) - 1) & 0xffff) as u16
}

/// Base64: 24 bytes to 32 characters at a time, then 12 to 16. Returns
/// the bytes consumed (a multiple of 3).
#[inline(always)]
#[target_feature(enable = "avx2")]
pub(super) fn base64_encode(
    input: &[u8],
    out: &mut [MaybeUninit<u8>],
    vectors: &super::Vectors,
) -> usize {
    let offsets = table(&vectors.offsets);
    if out.len() < input.len() / 3 * 4 {
        return 0;
    }
    // Blocks k reading input[24k..24k + 28] (and writing out[32k..32k +
    // 32], within input.len() / 3 * 4).
    let blocks = match input.len() {
        28.. => (input.len() - 28) / 24 + 1,
        _ => 0,
    };
    let (mut from, mut to) = (input.as_ptr(), out.as_mut_ptr());
    for _ in 0..blocks {
        // SAFETY: within the blocks (above): both 16-byte reads (at 24k
        // and 24k + 12) and the 32-byte write.
        unsafe {
            let v = _mm256_loadu2_m128i(from.add(12).cast(), from.cast());
            _mm256_storeu_si256(to.cast(), base64_encode_lanes(v, offsets));
            (from, to) = (from.add(24), to.add(32));
        }
    }
    let (mut i, mut o) = (24 * blocks, 32 * blocks);
    while i + 16 <= input.len() && o + 16 <= out.len() {
        let chars = base64_encode_lanes(load16(input, i), offsets);
        // SAFETY: o + 16 <= out.len().
        unsafe { store16(out, o, _mm256_castsi256_si128(chars)) };
        i += 12;
        o += 16;
    }
    i
}

/// Base64: the 32 characters of `c` to their 6-bit fields, and a non-zero
/// byte for each not in the alphabet.
#[inline(always)]
#[target_feature(enable = "avx2")]
fn base64_fields(c: __m256i, tables: &super::Vectors) -> (__m256i, __m256i) {
    let nibble = _mm256_set1_epi8(0x0f);
    let high = _mm256_and_si256(_mm256_srli_epi32(c, 4), nibble);
    let low = _mm256_and_si256(c, nibble);
    let bad = _mm256_and_si256(
        _mm256_shuffle_epi8(table(&tables.low), low),
        _mm256_shuffle_epi8(table(&tables.high), high),
    );
    let last = _mm256_cmpeq_epi8(c, _mm256_set1_epi8(tables.last as i8));
    let at = _mm256_add_epi8(high, _mm256_and_si256(last, _mm256_set1_epi8(8)));
    let fields = _mm256_add_epi8(c, _mm256_shuffle_epi8(table(&tables.roll), at));
    (fields, bad)
}

/// Base64: 32 fields to 24 bytes, packed at the start of each 128-bit
/// lane (12 each), by two multiply-adds and a shuffle.
#[inline(always)]
#[target_feature(enable = "avx2")]
fn base64_join(fields: __m256i) -> __m256i {
    let gather = _mm256_setr_epi8(
        2, 1, 0, 6, 5, 4, 10, 9, 8, 14, 13, 12, -1, -1, -1, -1, //
        2, 1, 0, 6, 5, 4, 10, 9, 8, 14, 13, 12, -1, -1, -1, -1,
    );
    let pairs = _mm256_maddubs_epi16(fields, _mm256_set1_epi32(0x0140_0140));
    let words = _mm256_madd_epi16(pairs, _mm256_set1_epi32(0x0001_1000));
    _mm256_shuffle_epi8(words, gather)
}

/// Base64: 32 characters to 24 bytes at a time, then 16 to 12, then the
/// last 16 again if some are left (overlapping: the same bytes come out).
/// Returns the characters consumed (a multiple of 4) and whether they
/// were all in the alphabet.
#[inline(always)]
#[target_feature(enable = "avx2")]
pub(super) fn base64_decode(
    text: &[u8],
    out: &mut [MaybeUninit<u8>],
    tables: &super::Vectors,
) -> (usize, bool) {
    if out.len() < text.len() / 4 * 3 {
        return (0, true);
    }
    let lanes = _mm256_setr_epi32(0, 1, 2, 4, 5, 6, 3, 7);
    let mut bad = _mm256_setzero_si256();
    // Blocks k reading text[32k..32k + 32] and writing out[24k..24k + 32]
    // (24 bytes kept, 8 overwritten next).
    let blocks = match out.len() {
        32.. => (text.len() / 32).min((out.len() - 32) / 24 + 1),
        _ => 0,
    };
    let (mut from, mut to) = (text.as_ptr(), out.as_mut_ptr());
    for _ in 0..blocks {
        // SAFETY: within the blocks (above).
        unsafe {
            let (fields, wrong) = base64_fields(_mm256_loadu_si256(from.cast()), tables);
            bad = _mm256_or_si256(bad, wrong);
            let bytes = _mm256_permutevar8x32_epi32(base64_join(fields), lanes);
            _mm256_storeu_si256(to.cast(), bytes);
            (from, to) = (from.add(32), to.add(24));
        }
    }
    let mut i = 32 * blocks;
    // Only the low lane is of `text` in 128-bit steps.
    let mut bad = _mm_or_si128(
        _mm256_castsi256_si128(bad),
        _mm256_extracti128_si256(bad, 1),
    );
    let mut block = |i: usize, bad: &mut __m128i| {
        let (fields, wrong) = base64_fields(load16(text, i), tables);
        *bad = _mm_or_si128(*bad, _mm256_castsi256_si128(wrong));
        let bytes = _mm256_castsi256_si128(base64_join(fields));
        let o = i / 4 * 3;
        match o + 16 <= out.len() {
            // SAFETY: o + 16 <= out.len() (12 bytes kept).
            true => unsafe { store16(out, o, bytes) },
            false => {
                assert!(o + 12 <= out.len());
                // SAFETY: o + 12 <= out.len(): eight bytes, then four.
                unsafe {
                    let at = out.as_mut_ptr().add(o);
                    _mm_storel_epi64(at.cast(), bytes);
                    at.add(8)
                        .cast::<i32>()
                        .write_unaligned(_mm_extract_epi32(bytes, 2));
                }
            }
        }
    };
    while i + 16 <= text.len() {
        block(i, &mut bad);
        i += 16;
    }
    if i < text.len() && text.len() >= 16 && text.len() % 4 == 0 {
        block(text.len() - 16, &mut bad);
        i = text.len();
    }
    (i, _mm_testz_si128(bad, bad) == 1)
}

/// Hexadecimal: each byte of the low 16 of `v` to two digits, in order
/// (low 16 digits, high 16), each nibble looked up by a shuffle.
#[inline(always)]
#[target_feature(enable = "avx2")]
fn hex_encode_lane(v: __m256i) -> (__m128i, __m128i) {
    let (high, low) = hex_digits(v);
    let (high, low) = (_mm256_castsi256_si128(high), _mm256_castsi256_si128(low));
    (_mm_unpacklo_epi8(high, low), _mm_unpackhi_epi8(high, low))
}

/// Hexadecimal: the digits of each byte's high and low nibbles.
#[inline(always)]
#[target_feature(enable = "avx2")]
fn hex_digits(v: __m256i) -> (__m256i, __m256i) {
    let digits = _mm256_broadcastsi128_si256(_mm_setr_epi8(
        b'0' as i8, b'1' as i8, b'2' as i8, b'3' as i8, b'4' as i8, b'5' as i8, b'6' as i8,
        b'7' as i8, b'8' as i8, b'9' as i8, b'a' as i8, b'b' as i8, b'c' as i8, b'd' as i8,
        b'e' as i8, b'f' as i8,
    ));
    let nibble = _mm256_set1_epi8(0x0f);
    let high = _mm256_shuffle_epi8(digits, _mm256_and_si256(_mm256_srli_epi16(v, 4), nibble));
    let low = _mm256_shuffle_epi8(digits, _mm256_and_si256(v, nibble));
    (high, low)
}

/// Hexadecimal: 32 bytes to 64 digits at a time, then 16 to 32, then the
/// last 16 (or 8) again if some are left (overlapping: the same digits
/// come out). Returns the bytes consumed.
#[inline(always)]
#[target_feature(enable = "avx2")]
pub(super) fn hex_encode(input: &[u8], out: &mut [MaybeUninit<u8>]) -> usize {
    let n = input.len();
    if out.len() < 2 * n {
        return 0;
    }
    let (mut from, mut to) = (input.as_ptr(), out.as_mut_ptr());
    for _ in 0..n / 32 {
        // SAFETY: 32 bytes read within the n / 32 blocks of `input`, 64
        // written within the first 2n of `out`.
        unsafe {
            let (high, low) = hex_digits(_mm256_loadu_si256(from.cast()));
            let (a, b) = (
                _mm256_unpacklo_epi8(high, low),
                _mm256_unpackhi_epi8(high, low),
            );
            _mm256_storeu_si256(to.cast(), _mm256_permute2x128_si256(a, b, 0x20));
            _mm256_storeu_si256(to.add(32).cast(), _mm256_permute2x128_si256(a, b, 0x31));
            (from, to) = (from.add(32), to.add(64));
        }
    }
    let mut i = n / 32 * 32;
    let mut block = |i: usize| {
        let (a, b) = hex_encode_lane(load16(input, i));
        // SAFETY: 2 * (i + 16) <= 2 * n <= out.len() (`load16` checked
        // i + 16 <= n).
        unsafe {
            store16(out, 2 * i, a);
            store16(out, 2 * i + 16, b);
        }
    };
    if i + 16 <= n {
        block(i);
        i += 16;
    }
    if i < n && n >= 16 {
        block(n - 16);
        i = n;
    }
    if i < n && n >= 8 {
        // Eight bytes, then the last eight again.
        let mut eight = |i: usize| {
            assert!(i + 8 <= n);
            // SAFETY: i + 8 <= n.
            let v = unsafe { _mm_loadl_epi64(input.as_ptr().add(i).cast()) };
            let (a, _) = hex_encode_lane(_mm256_zextsi128_si256(v));
            // SAFETY: 2 * (i + 8) <= 2 * n <= out.len().
            unsafe { store16(out, 2 * i, a) };
        };
        eight(i);
        eight(n - 8);
        i = n;
    }
    i
}

/// Hexadecimal: the 32 digits (either case) of `c` to their values, and
/// all ones in each byte that is a digit.
#[inline(always)]
#[target_feature(enable = "avx2")]
fn hex_values(c: __m256i) -> (__m256i, __m256i) {
    let set = |b: u8| _mm256_set1_epi8(b as i8);
    // Unsigned ranges as signed comparisons: x - 0x80 below -128 + n.
    let digit = _mm256_sub_epi8(c, set(b'0' + 0x80));
    let is_digit = _mm256_cmpgt_epi8(set(0x80 + 10), digit);
    let letter = _mm256_sub_epi8(_mm256_or_si256(c, set(0x20)), set(b'a' + 0x80));
    let is_letter = _mm256_cmpgt_epi8(set(0x80 + 6), letter);
    let values = _mm256_blendv_epi8(
        _mm256_add_epi8(letter, set(0x80 + 10)),
        _mm256_xor_si256(digit, set(0x80)),
        is_digit,
    );
    (values, _mm256_or_si256(is_digit, is_letter))
}

/// Hexadecimal: 32 digit values to 16 bytes, in 16-bit words (high digit
/// times 16 plus the low), packed to bytes by the caller.
#[inline(always)]
#[target_feature(enable = "avx2")]
fn hex_join(values: __m256i) -> __m256i {
    _mm256_maddubs_epi16(values, _mm256_set1_epi16(0x0110))
}

/// Hexadecimal: 64 digits (either case) to 32 bytes at a time, then 32 to
/// 16, then 16 to 8, then the last 16 again if some are left (overlapping:
/// the same bytes come out). Returns the digits consumed and whether they
/// all were digits.
#[inline(always)]
#[target_feature(enable = "avx2")]
pub(super) fn hex_decode(text: &[u8], out: &mut [MaybeUninit<u8>]) -> (usize, bool) {
    let n = text.len();
    if out.len() < n / 2 {
        return (0, true);
    }
    let mut good = _mm256_set1_epi8(-1);
    let (mut from, mut to) = (text.as_ptr(), out.as_mut_ptr());
    for _ in 0..n / 64 {
        // SAFETY: 64 digits read within the n / 64 blocks of `text`, 32
        // bytes written within the first n / 2 of `out`.
        unsafe {
            let (a, ga) = hex_values(_mm256_loadu_si256(from.cast()));
            let (b, gb) = hex_values(_mm256_loadu_si256(from.add(32).cast()));
            good = _mm256_and_si256(good, _mm256_and_si256(ga, gb));
            let bytes = _mm256_packus_epi16(hex_join(a), hex_join(b));
            let bytes = _mm256_permute4x64_epi64(bytes, 0b1101_1000);
            _mm256_storeu_si256(to.cast(), bytes);
            (from, to) = (from.add(64), to.add(32));
        }
    }
    let mut i = n / 64 * 64;
    if i + 32 <= n {
        let (a, ga) = hex_values(load32(text, i));
        good = _mm256_and_si256(good, ga);
        let words = hex_join(a);
        let bytes = _mm256_permute4x64_epi64(_mm256_packus_epi16(words, words), 0b1000);
        // SAFETY: (i + 32) / 2 <= n / 2 <= out.len().
        unsafe { store16(out, i / 2, _mm256_castsi256_si128(bytes)) };
        i += 32;
    }
    // Only the low lane is of `text` in 128-bit steps.
    let mut good = _mm_and_si128(
        _mm256_castsi256_si128(good),
        _mm256_extracti128_si256(good, 1),
    );
    let mut block = |i: usize, good: &mut __m128i| {
        let (a, ga) = hex_values(load16(text, i));
        *good = _mm_and_si128(*good, _mm256_castsi256_si128(ga));
        let words = _mm256_castsi256_si128(hex_join(a));
        let bytes = _mm_packus_epi16(words, words);
        assert!(i / 2 + 8 <= out.len());
        // SAFETY: i / 2 + 8 <= out.len().
        unsafe { _mm_storel_epi64(out.as_mut_ptr().add(i / 2).cast(), bytes) };
    };
    if i + 16 <= n {
        block(i, &mut good);
        i += 16;
    }
    if i < n && n >= 16 && n % 2 == 0 {
        block(n - 16, &mut good);
        i = n;
    }
    (i, _mm_testc_si128(good, _mm_set1_epi8(-1)) == 1)
}

/// The first `%` (or `+`, if `plus`), 32 bytes at a time: how far whole
/// blocks were searched, and where it is if found there.
#[inline(always)]
#[target_feature(enable = "avx2")]
pub(super) fn find(bytes: &[u8], plus: bool) -> (usize, Option<usize>) {
    let percent = _mm256_set1_epi8(b'%' as i8);
    let space = _mm256_set1_epi8(if plus { b'+' } else { b'%' } as i8);
    let mut i = 0;
    while i + 32 <= bytes.len() {
        let v = load32(bytes, i);
        let hits = _mm256_or_si256(_mm256_cmpeq_epi8(v, percent), _mm256_cmpeq_epi8(v, space));
        let mask = _mm256_movemask_epi8(hits) as u32;
        if mask != 0 {
            return (i, Some(i + mask.trailing_zeros() as usize));
        }
        i += 32;
    }
    (i, None)
}

/// Base64 with AVX-512 masks (x86-64-v4), for texts too short for
/// `base64_decode` (fewer than 16 characters): whole groups of four, read
/// and written through masks. Returns the characters consumed and whether
/// they all were in the alphabet.
#[inline(always)]
#[target_feature(enable = "avx2,avx512bw,avx512vl")]
pub(super) fn base64_decode_masked(
    text: &[u8],
    out: &mut [MaybeUninit<u8>],
    tables: &super::Vectors,
) -> (usize, bool) {
    let take = text.len().min(12) / 4 * 4;
    if take == 0 || take / 4 * 3 > out.len() {
        return (0, true);
    }
    // SAFETY: the masks read `take` characters (take <= text.len()) and
    // write take / 4 * 3 bytes (no more than out.len()). Lanes not read are
    // `A`, in both alphabets and worth 0.
    let bad = unsafe {
        let c = _mm_mask_loadu_epi8(_mm_set1_epi8(b'A' as i8), first(take), text.as_ptr().cast());
        let (fields, wrong) = base64_fields(_mm256_zextsi128_si256(c), tables);
        let bytes = _mm256_castsi256_si128(base64_join(fields));
        _mm_mask_storeu_epi8(out.as_mut_ptr().cast(), first(take / 4 * 3), bytes);
        _mm256_castsi256_si128(wrong)
    };
    (take, _mm_testz_si128(bad, bad) == 1)
}

/// Hexadecimal with AVX-512 masks (x86-64-v4), for inputs too short for
/// `hex_encode` (fewer than 8 bytes). Returns the bytes consumed.
#[inline(always)]
#[target_feature(enable = "avx2,avx512bw,avx512vl")]
pub(super) fn hex_encode_masked(input: &[u8], out: &mut [MaybeUninit<u8>]) -> usize {
    let n = input.len().min(8);
    if n == 0 || 2 * n > out.len() {
        return 0;
    }
    // SAFETY: the masks read n bytes (n <= input.len()) and write 2 * n
    // (no more than out.len()).
    unsafe {
        let v = _mm_maskz_loadu_epi8(first(n), input.as_ptr().cast());
        let (a, _) = hex_encode_lane(_mm256_zextsi128_si256(v));
        _mm_mask_storeu_epi8(out.as_mut_ptr().cast(), first(2 * n), a);
    }
    n
}

/// Hexadecimal with AVX-512 masks (x86-64-v4), for texts too short for
/// `hex_decode` (fewer than 16 digits). Returns the digits consumed and
/// whether they all were digits.
#[inline(always)]
#[target_feature(enable = "avx2,avx512bw,avx512vl")]
pub(super) fn hex_decode_masked(text: &[u8], out: &mut [MaybeUninit<u8>]) -> (usize, bool) {
    let n = text.len().min(16) / 2 * 2;
    if n == 0 || n / 2 > out.len() {
        return (0, true);
    }
    // SAFETY: the masks read n digits (n <= text.len()) and write n / 2
    // bytes (no more than out.len()). Lanes not read are `0`, a digit.
    let good = unsafe {
        let c = _mm_mask_loadu_epi8(_mm_set1_epi8(b'0' as i8), first(n), text.as_ptr().cast());
        let (a, good) = hex_values(_mm256_zextsi128_si256(c));
        let words = _mm256_castsi256_si128(hex_join(a));
        let bytes = _mm_packus_epi16(words, words);
        _mm_mask_storeu_epi8(out.as_mut_ptr().cast(), first(n / 2), bytes);
        _mm256_castsi256_si128(good)
    };
    (n, _mm_testc_si128(good, _mm_set1_epi8(-1)) == 1)
}

/// Base64 with AVX-512 VBMI: 48 bytes to 64 characters at a time (Muła
/// and Lemire's method: bytes moved into place by a byte permutation, the
/// 6-bit fields cut out by a multishift, characters looked up by a second
/// permutation in the 64-byte alphabet), four blocks a round; then the
/// remaining whole groups of three by masked loads and stores. Returns the
/// bytes consumed (a multiple of 3).
#[inline(always)]
#[target_feature(enable = "avx512f,avx512bw,avx512vbmi")]
pub(super) fn base64_encode_vbmi(
    input: &[u8],
    out: &mut [MaybeUninit<u8>],
    alphabet: &[u8; 64],
) -> usize {
    let n = input.len();
    if out.len() < n / 3 * 4 {
        return 0;
    }
    let place = _mm512_setr_epi32(
        0x0102_0001,
        0x0405_0304,
        0x0708_0607,
        0x0a0b_090a,
        0x0d0e_0c0d,
        0x1011_0f10,
        0x1314_1213,
        0x1617_1516,
        0x191a_1819,
        0x1c1d_1b1c,
        0x1f20_1e1f,
        0x2223_2122,
        0x2526_2425,
        0x2829_2728,
        0x2b2c_2a2b,
        0x2e2f_2d2e,
    );
    let shifts = _mm512_set1_epi64(0x3036_242a_1016_040a);
    // SAFETY: 64 bytes read from a 64-byte array.
    let lookup = unsafe { _mm512_loadu_si512(alphabet.as_ptr().cast()) };
    let chars = |v: __m512i| {
        let fields = _mm512_multishift_epi64_epi8(shifts, _mm512_permutexvar_epi8(place, v));
        _mm512_permutexvar_epi8(fields, lookup)
    };
    // Rounds r of four blocks, whole 64-byte reads (48 bytes used) within
    // input[192r..192r + 208], writes within out[256r..256r + 256] (within
    // (192r + 192) / 3 * 4).
    let rounds = match n {
        208.. => (n - 208) / 192 + 1,
        _ => 0,
    };
    let (mut from, mut to) = (input.as_ptr(), out.as_mut_ptr());
    for _ in 0..rounds {
        for k in 0..4 {
            // SAFETY: within the rounds (above).
            unsafe {
                let v = _mm512_loadu_si512(from.add(48 * k).cast());
                _mm512_storeu_si512(to.add(64 * k).cast(), chars(v));
            }
        }
        // SAFETY: as above.
        (from, to) = unsafe { (from.add(4 * 48), to.add(4 * 64)) };
    }
    let (mut i, mut o) = (4 * 48 * rounds, 4 * 64 * rounds);
    loop {
        let take = (n - i).min(48) / 3 * 3;
        if take == 0 {
            break;
        }
        let (into, from) = (u64::MAX >> (64 - take), u64::MAX >> (64 - take / 3 * 4));
        // SAFETY: the masks read `take` bytes from i (i + take <= n) and
        // write take / 3 * 4 characters from o (within (i + take) / 3 * 4
        // <= out.len()).
        unsafe {
            let v = _mm512_maskz_loadu_epi8(into, input.as_ptr().add(i).cast());
            _mm512_mask_storeu_epi8(out.as_mut_ptr().add(o).cast(), from, chars(v));
        }
        i += take;
        o += take / 3 * 4;
    }
    i
}

/// Base64 with AVX-512 VBMI: 64 characters to 48 bytes at a time (Muła
/// and Lemire's method: values looked up by a two-table byte permutation
/// in `values` (255 for what is not in the alphabet; characters from 0x80
/// are caught by their own high bit); fields joined by two multiply-adds;
/// bytes gathered by a permutation), four blocks a round; then the
/// remaining whole groups of four by masked loads and stores. Returns the
/// characters consumed (a multiple of 4) and whether they all were in the
/// alphabet.
#[inline(always)]
#[target_feature(enable = "avx512f,avx512bw,avx512vbmi")]
pub(super) fn base64_decode_vbmi(
    text: &[u8],
    out: &mut [MaybeUninit<u8>],
    values: &[u8; 256],
) -> (usize, bool) {
    let n = text.len();
    if out.len() < n / 4 * 3 {
        return (0, true);
    }
    // SAFETY: each read is 64 bytes within the first 128 of `values`.
    let (low, high) = unsafe {
        let at = values.as_ptr();
        (
            _mm512_loadu_si512(at.cast()),
            _mm512_loadu_si512(at.add(64).cast()),
        )
    };
    let gather = _mm512_setr_epi32(
        0x0600_0102,
        0x090a_0405,
        0x0c0d_0e08,
        0x1610_1112,
        0x191a_1415,
        0x1c1d_1e18,
        0x2620_2122,
        0x292a_2425,
        0x2c2d_2e28,
        0x3630_3132,
        0x393a_3435,
        0x3c3d_3e38,
        0,
        0,
        0,
        0,
    );
    let mut bad = _mm512_setzero_si512();
    let mut bytes = |c: __m512i| {
        let fields = _mm512_permutex2var_epi8(low, c, high);
        bad = _mm512_or_si512(bad, _mm512_or_si512(fields, c));
        let pairs = _mm512_maddubs_epi16(fields, _mm512_set1_epi32(0x0140_0140));
        let words = _mm512_madd_epi16(pairs, _mm512_set1_epi32(0x0001_1000));
        _mm512_permutexvar_epi8(gather, words)
    };
    // Rounds r of four blocks reading text[256r..256r + 256], whole
    // 64-byte writes (48 bytes kept) within out[192r..192r + 208].
    let rounds = match out.len() {
        208.. => (n / 256).min((out.len() - 208) / 192 + 1),
        _ => 0,
    };
    let (mut from, mut to) = (text.as_ptr(), out.as_mut_ptr());
    for _ in 0..rounds {
        for k in 0..4 {
            // SAFETY: within the rounds (above).
            unsafe {
                let c = _mm512_loadu_si512(from.add(64 * k).cast());
                _mm512_storeu_si512(to.add(48 * k).cast(), bytes(c));
            }
        }
        // SAFETY: as above.
        (from, to) = unsafe { (from.add(4 * 64), to.add(4 * 48)) };
    }
    let (mut i, mut o) = (4 * 64 * rounds, 4 * 48 * rounds);
    loop {
        let take = (n - i).min(64) / 4 * 4;
        if take == 0 {
            break;
        }
        let (from, into) = (u64::MAX >> (64 - take), u64::MAX >> (64 - take / 4 * 3));
        // SAFETY: the masks read `take` characters from i (i + take <= n)
        // and write take / 4 * 3 bytes from o (within (i + take) / 4 * 3
        // <= out.len()). Lanes not read are `A`, worth 0.
        unsafe {
            let c = _mm512_mask_loadu_epi8(
                _mm512_set1_epi8(b'A' as i8),
                from,
                text.as_ptr().add(i).cast(),
            );
            _mm512_mask_storeu_epi8(out.as_mut_ptr().add(o).cast(), into, bytes(c));
        }
        i += take;
        o += take / 4 * 3;
    }
    (i, _mm512_movepi8_mask(bad) == 0)
}
