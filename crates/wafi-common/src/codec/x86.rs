//! AVX2 kernels (x86-64-v3) for the codecs: each handles the whole blocks
//! of its input and returns how much it consumed, leaving the rest (and
//! the reporting of errors) to the plain code.

use std::arch::x86_64::*;

/// Base64: 24 bytes to 32 characters at a time (Wojciech Muła's method:
/// bytes moved into place by a shuffle, 6-bit fields cut out by two
/// multiplications, characters made by adding a per-range offset looked up
/// by a shuffle). Returns the bytes consumed (a multiple of 3).
#[target_feature(enable = "avx2")]
pub(super) fn base64_encode(input: &[u8], out: &mut [u8], alphabet: &[u8; 64]) -> usize {
    let shuffle = _mm256_setr_epi8(
        1, 0, 2, 1, 4, 3, 5, 4, 7, 6, 8, 7, 10, 9, 11, 10, //
        1, 0, 2, 1, 4, 3, 5, 4, 7, 6, 8, 7, 10, 9, 11, 10,
    );
    let (c62, c63) = (alphabet[62].wrapping_sub(62), alphabet[63].wrapping_sub(63));
    // The offset from a field to its character, by range: 0 for a..z (26
    // to 51), 1 to 10 for digits, 11 and 12 for the last two, 13 for A..Z.
    let lut = |c62: u8, c63: u8| {
        [
            71u8, 252, 252, 252, 252, 252, 252, 252, 252, 252, 252, c62, c63, 65, 0, 0,
        ]
        .map(|b| b as i8)
    };
    let l = lut(c62, c63);
    let offsets = _mm256_setr_epi8(
        l[0], l[1], l[2], l[3], l[4], l[5], l[6], l[7], l[8], l[9], l[10], l[11], l[12], l[13],
        l[14], l[15], l[0], l[1], l[2], l[3], l[4], l[5], l[6], l[7], l[8], l[9], l[10], l[11],
        l[12], l[13], l[14], l[15],
    );
    let (mut i, mut o) = (0, 0);
    while i + 28 <= input.len() && o + 32 <= out.len() {
        // SAFETY: i + 28 <= input.len(), so both 16-byte reads (at i and
        // i + 12) are within `input`.
        let (low, high) = unsafe {
            let at = input.as_ptr().add(i);
            (
                _mm_loadu_si128(at.cast()),
                _mm_loadu_si128(at.add(12).cast()),
            )
        };
        let v = _mm256_shuffle_epi8(_mm256_set_m128i(high, low), shuffle);
        let t0 = _mm256_and_si256(v, _mm256_set1_epi32(0x0fc0_fc00));
        let t1 = _mm256_mulhi_epu16(t0, _mm256_set1_epi32(0x0400_0040));
        let t2 = _mm256_and_si256(v, _mm256_set1_epi32(0x003f_03f0));
        let t3 = _mm256_mullo_epi16(t2, _mm256_set1_epi32(0x0100_0010));
        let fields = _mm256_or_si256(t1, t3);
        let mut range = _mm256_subs_epu8(fields, _mm256_set1_epi8(51));
        let upper = _mm256_cmpgt_epi8(_mm256_set1_epi8(26), fields);
        range = _mm256_or_si256(range, _mm256_and_si256(upper, _mm256_set1_epi8(13)));
        let chars = _mm256_add_epi8(_mm256_shuffle_epi8(offsets, range), fields);
        // SAFETY: o + 32 <= out.len().
        unsafe { _mm256_storeu_si256(out.as_mut_ptr().add(o).cast(), chars) };
        i += 24;
        o += 32;
    }
    // Then 12 bytes to 16 characters (short inputs).
    let (shuffle, offsets) = (
        _mm256_castsi256_si128(shuffle),
        _mm256_castsi256_si128(offsets),
    );
    while i + 16 <= input.len() && o + 16 <= out.len() {
        // SAFETY: i + 16 <= input.len().
        let v = unsafe { _mm_loadu_si128(input.as_ptr().add(i).cast()) };
        let v = _mm_shuffle_epi8(v, shuffle);
        let t0 = _mm_and_si128(v, _mm_set1_epi32(0x0fc0_fc00));
        let t1 = _mm_mulhi_epu16(t0, _mm_set1_epi32(0x0400_0040));
        let t2 = _mm_and_si128(v, _mm_set1_epi32(0x003f_03f0));
        let t3 = _mm_mullo_epi16(t2, _mm_set1_epi32(0x0100_0010));
        let fields = _mm_or_si128(t1, t3);
        let mut range = _mm_subs_epu8(fields, _mm_set1_epi8(51));
        let upper = _mm_cmpgt_epi8(_mm_set1_epi8(26), fields);
        range = _mm_or_si128(range, _mm_and_si128(upper, _mm_set1_epi8(13)));
        let chars = _mm_add_epi8(_mm_shuffle_epi8(offsets, range), fields);
        // SAFETY: o + 16 <= out.len().
        unsafe { _mm_storeu_si128(out.as_mut_ptr().add(o).cast(), chars) };
        i += 12;
        o += 16;
    }
    i
}

/// Base64: 32 characters to 24 bytes at a time, the characters checked by
/// range (the alphabet's last two compared alone) and turned into fields
/// by an offset per range, fields joined by two multiply-adds and the
/// bytes gathered by shuffles. Returns the characters consumed (a multiple
/// of 4) and whether they were all in the alphabet.
#[target_feature(enable = "avx2")]
pub(super) fn base64_decode(text: &[u8], out: &mut [u8], alphabet: &[u8; 64]) -> (usize, bool) {
    let set = |b: u8| _mm256_set1_epi8(b as i8);
    let (c62, c63) = (alphabet[62], alphabet[63]);
    let gather = _mm256_setr_epi8(
        2, 1, 0, 6, 5, 4, 10, 9, 8, 14, 13, 12, -1, -1, -1, -1, //
        2, 1, 0, 6, 5, 4, 10, 9, 8, 14, 13, 12, -1, -1, -1, -1,
    );
    let lanes = _mm256_setr_epi32(0, 1, 2, 4, 5, 6, 3, 7);
    let mut bad = _mm256_setzero_si256();
    let (mut i, mut o) = (0, 0);
    while i + 32 <= text.len() && o + 32 <= out.len() {
        // SAFETY: i + 32 <= text.len().
        let c = unsafe { _mm256_loadu_si256(text.as_ptr().add(i).cast()) };
        // Signed comparisons: bytes from 0x80 are below every range.
        let within = |low: u8, high: u8| {
            let above = _mm256_cmpgt_epi8(c, set(low - 1));
            _mm256_andnot_si256(_mm256_cmpgt_epi8(c, set(high)), above)
        };
        let upper = within(b'A', b'Z');
        let lower = within(b'a', b'z');
        let digit = within(b'0', b'9');
        let is62 = _mm256_cmpeq_epi8(c, set(c62));
        let is63 = _mm256_cmpeq_epi8(c, set(c63));
        let valid = _mm256_or_si256(
            _mm256_or_si256(upper, lower),
            _mm256_or_si256(digit, _mm256_or_si256(is62, is63)),
        );
        bad = _mm256_or_si256(bad, _mm256_xor_si256(valid, set(0xff)));
        let offset = _mm256_or_si256(
            _mm256_or_si256(
                _mm256_and_si256(upper, set(0u8.wrapping_sub(b'A'))),
                _mm256_and_si256(lower, set(26u8.wrapping_sub(b'a'))),
            ),
            _mm256_or_si256(
                _mm256_and_si256(digit, set(52u8.wrapping_sub(b'0'))),
                _mm256_or_si256(
                    _mm256_and_si256(is62, set(62u8.wrapping_sub(c62))),
                    _mm256_and_si256(is63, set(63u8.wrapping_sub(c63))),
                ),
            ),
        );
        let fields = _mm256_add_epi8(c, offset);
        let pairs = _mm256_maddubs_epi16(fields, _mm256_set1_epi32(0x0140_0140));
        let words = _mm256_madd_epi16(pairs, _mm256_set1_epi32(0x0001_1000));
        let bytes = _mm256_shuffle_epi8(words, gather);
        let bytes = _mm256_permutevar8x32_epi32(bytes, lanes);
        // SAFETY: o + 32 <= out.len() (24 bytes kept, 8 overwritten next).
        unsafe { _mm256_storeu_si256(out.as_mut_ptr().add(o).cast(), bytes) };
        i += 32;
        o += 24;
    }
    // Then 16 characters to 12 bytes (short inputs), the last 16 again if
    // some are left (overlapping: the same bytes come out).
    let set = |b: u8| _mm_set1_epi8(b as i8);
    let gather = _mm256_castsi256_si128(gather);
    let mut bad = _mm_or_si128(
        _mm256_castsi256_si128(bad),
        _mm256_extracti128_si256(bad, 1),
    );
    let mut block = |i: usize, bad: &mut __m128i| {
        // SAFETY: callers keep i + 16 <= text.len().
        let c = unsafe { _mm_loadu_si128(text.as_ptr().add(i).cast()) };
        let within = |low: u8, high: u8| {
            let above = _mm_cmpgt_epi8(c, set(low - 1));
            _mm_andnot_si128(_mm_cmpgt_epi8(c, set(high)), above)
        };
        let upper = within(b'A', b'Z');
        let lower = within(b'a', b'z');
        let digit = within(b'0', b'9');
        let is62 = _mm_cmpeq_epi8(c, set(c62));
        let is63 = _mm_cmpeq_epi8(c, set(c63));
        let valid = _mm_or_si128(
            _mm_or_si128(upper, lower),
            _mm_or_si128(digit, _mm_or_si128(is62, is63)),
        );
        *bad = _mm_or_si128(*bad, _mm_xor_si128(valid, set(0xff)));
        let offset = _mm_or_si128(
            _mm_or_si128(
                _mm_and_si128(upper, set(0u8.wrapping_sub(b'A'))),
                _mm_and_si128(lower, set(26u8.wrapping_sub(b'a'))),
            ),
            _mm_or_si128(
                _mm_and_si128(digit, set(52u8.wrapping_sub(b'0'))),
                _mm_or_si128(
                    _mm_and_si128(is62, set(62u8.wrapping_sub(c62))),
                    _mm_and_si128(is63, set(63u8.wrapping_sub(c63))),
                ),
            ),
        );
        let fields = _mm_add_epi8(c, offset);
        let pairs = _mm_maddubs_epi16(fields, _mm_set1_epi32(0x0140_0140));
        let words = _mm_madd_epi16(pairs, _mm_set1_epi32(0x0001_1000));
        let bytes = _mm_shuffle_epi8(words, gather);
        let mut twelve = [0u8; 16];
        // SAFETY: 16 bytes written to a 16-byte array.
        unsafe { _mm_storeu_si128(twelve.as_mut_ptr().cast(), bytes) };
        out[i / 4 * 3..][..12].copy_from_slice(&twelve[..12]);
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

/// Hexadecimal: 32 bytes to 64 digits at a time, each nibble looked up by
/// a shuffle. Returns the bytes consumed.
#[target_feature(enable = "avx2")]
pub(super) fn hex_encode(input: &[u8], out: &mut [u8]) -> usize {
    let digits = _mm256_broadcastsi128_si256(_mm_setr_epi8(
        b'0' as i8, b'1' as i8, b'2' as i8, b'3' as i8, b'4' as i8, b'5' as i8, b'6' as i8,
        b'7' as i8, b'8' as i8, b'9' as i8, b'a' as i8, b'b' as i8, b'c' as i8, b'd' as i8,
        b'e' as i8, b'f' as i8,
    ));
    let nibble = _mm256_set1_epi8(0x0f);
    let (mut i, mut o) = (0, 0);
    while i + 32 <= input.len() && o + 64 <= out.len() {
        // SAFETY: i + 32 <= input.len().
        let v = unsafe { _mm256_loadu_si256(input.as_ptr().add(i).cast()) };
        let high = _mm256_shuffle_epi8(digits, _mm256_and_si256(_mm256_srli_epi16(v, 4), nibble));
        let low = _mm256_shuffle_epi8(digits, _mm256_and_si256(v, nibble));
        let (a, b) = (
            _mm256_unpacklo_epi8(high, low),
            _mm256_unpackhi_epi8(high, low),
        );
        // SAFETY: o + 64 <= out.len().
        unsafe {
            let at = out.as_mut_ptr().add(o);
            _mm256_storeu_si256(at.cast(), _mm256_permute2x128_si256(a, b, 0x20));
            _mm256_storeu_si256(at.add(32).cast(), _mm256_permute2x128_si256(a, b, 0x31));
        }
        i += 32;
        o += 64;
    }
    i
}

/// Hexadecimal: 32 digits (either case) to 16 bytes at a time. Returns the
/// digits consumed and whether they all were digits.
#[target_feature(enable = "avx2")]
pub(super) fn hex_decode(text: &[u8], out: &mut [u8]) -> (usize, bool) {
    let set = |b: u8| _mm256_set1_epi8(b as i8);
    let mut bad = _mm256_setzero_si256();
    let (mut i, mut o) = (0, 0);
    while i + 32 <= text.len() && o + 16 <= out.len() {
        // SAFETY: i + 32 <= text.len().
        let c = unsafe { _mm256_loadu_si256(text.as_ptr().add(i).cast()) };
        let within = |c: __m256i, low: u8, high: u8| {
            let above = _mm256_cmpgt_epi8(c, set(low - 1));
            _mm256_andnot_si256(_mm256_cmpgt_epi8(c, set(high)), above)
        };
        let digit = within(c, b'0', b'9');
        let folded = _mm256_or_si256(c, set(0x20));
        let letter = within(folded, b'a', b'f');
        bad = _mm256_or_si256(
            bad,
            _mm256_xor_si256(_mm256_or_si256(digit, letter), set(0xff)),
        );
        let values = _mm256_or_si256(
            _mm256_and_si256(digit, _mm256_sub_epi8(c, set(b'0'))),
            _mm256_and_si256(letter, _mm256_sub_epi8(folded, set(b'a' - 10))),
        );
        // High nibble times 16 plus the low one, in 16 bits; then bytes.
        let words = _mm256_maddubs_epi16(values, _mm256_set1_epi16(0x0110));
        let bytes = _mm256_packus_epi16(words, words);
        let bytes = _mm256_permute4x64_epi64(bytes, 0b1000);
        // SAFETY: o + 16 <= out.len().
        unsafe {
            _mm_storeu_si128(
                out.as_mut_ptr().add(o).cast(),
                _mm256_castsi256_si128(bytes),
            )
        };
        i += 32;
        o += 16;
    }
    (i, _mm256_testz_si256(bad, bad) == 1)
}

/// The first `%` (or `+`, if `plus`), 32 bytes at a time: how far whole
/// blocks were searched, and where it is if found there.
#[target_feature(enable = "avx2")]
pub(super) fn find(bytes: &[u8], plus: bool) -> (usize, Option<usize>) {
    let percent = _mm256_set1_epi8(b'%' as i8);
    let space = _mm256_set1_epi8(if plus { b'+' } else { b'%' } as i8);
    let mut i = 0;
    while i + 32 <= bytes.len() {
        // SAFETY: i + 32 <= bytes.len().
        let v = unsafe { _mm256_loadu_si256(bytes.as_ptr().add(i).cast()) };
        let hits = _mm256_or_si256(_mm256_cmpeq_epi8(v, percent), _mm256_cmpeq_epi8(v, space));
        let mask = _mm256_movemask_epi8(hits) as u32;
        if mask != 0 {
            return (i, Some(i + mask.trailing_zeros() as usize));
        }
        i += 32;
    }
    (i, None)
}

/// Base64 with AVX-512 VBMI: 48 bytes to 64 characters at a time (Muła
/// and Lemire's method: bytes moved into place by a byte permutation, the
/// 6-bit fields cut out by a multishift, characters looked up by a second
/// permutation in the 64-byte alphabet). Returns the bytes consumed.
#[target_feature(enable = "avx512f,avx512bw,avx512vbmi")]
pub(super) fn base64_encode_vbmi(input: &[u8], out: &mut [u8], alphabet: &[u8; 64]) -> usize {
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
    let (mut i, mut o) = (0, 0);
    while i + 48 <= input.len() && o + 64 <= out.len() {
        // SAFETY: i + 48 <= input.len(); the mask reads 48 bytes only.
        let v = unsafe { _mm512_maskz_loadu_epi8(0xffff_ffff_ffff, input.as_ptr().add(i).cast()) };
        let fields = _mm512_multishift_epi64_epi8(shifts, _mm512_permutexvar_epi8(place, v));
        let chars = _mm512_permutexvar_epi8(fields, lookup);
        // SAFETY: o + 64 <= out.len().
        unsafe { _mm512_storeu_si512(out.as_mut_ptr().add(o).cast(), chars) };
        i += 48;
        o += 64;
    }
    i
}

/// Base64 with AVX-512 VBMI: 64 characters to 48 bytes at a time (Muła
/// and Lemire's method: values looked up by a two-table byte permutation
/// in `values` (255 for what is not in the alphabet; characters from 0x80
/// are caught by their own high bit); fields joined by two
/// multiply-adds; bytes gathered by a permutation). Returns the characters
/// consumed (a multiple of 4) and whether they all were in the alphabet.
#[target_feature(enable = "avx512f,avx512bw,avx512vbmi")]
pub(super) fn base64_decode_vbmi(text: &[u8], out: &mut [u8], values: &[u8; 256]) -> (usize, bool) {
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
    let (mut i, mut o) = (0, 0);
    while i + 64 <= text.len() && o + 48 <= out.len() {
        // SAFETY: i + 64 <= text.len().
        let c = unsafe { _mm512_loadu_si512(text.as_ptr().add(i).cast()) };
        let fields = _mm512_permutex2var_epi8(low, c, high);
        bad = _mm512_or_si512(bad, _mm512_or_si512(fields, c));
        let pairs = _mm512_maddubs_epi16(fields, _mm512_set1_epi32(0x0140_0140));
        let words = _mm512_madd_epi16(pairs, _mm512_set1_epi32(0x0001_1000));
        let bytes = _mm512_permutexvar_epi8(gather, words);
        // SAFETY: o + 48 <= out.len(); the mask writes 48 bytes only.
        unsafe { _mm512_mask_storeu_epi8(out.as_mut_ptr().add(o).cast(), 0xffff_ffff_ffff, bytes) };
        i += 64;
        o += 48;
    }
    (i, _mm512_movepi8_mask(bad) == 0)
}
