//! NEON kernels (Armv8-A Advanced SIMD, in every 64-bit Arm CPU) for the
//! codecs: each handles the whole blocks of its input (with 128-bit steps
//! from 16 bytes, and the last block again, overlapping, where that gives
//! the same output) and returns how much it consumed, leaving the rest (and
//! the reporting of errors) to the plain code. They write into
//! uninitialised output.

use std::arch::aarch64::*;
use std::mem::MaybeUninit;

/// 16 bytes of `bytes` from `i`.
#[inline(always)]
#[target_feature(enable = "neon")]
fn load16(bytes: &[u8], i: usize) -> uint8x16_t {
    assert!(i + 16 <= bytes.len());
    // SAFETY: i + 16 <= bytes.len().
    unsafe { vld1q_u8(bytes.as_ptr().add(i)) }
}

/// Stores `v` at `out[o..]`.
///
/// # Safety
/// `o + 16 <= out.len()`.
#[inline(always)]
#[target_feature(enable = "neon")]
unsafe fn store16(out: &mut [MaybeUninit<u8>], o: usize, v: uint8x16_t) {
    debug_assert!(o + 16 <= out.len());
    // SAFETY: as the caller promises.
    unsafe { vst1q_u8(out.as_mut_ptr().add(o).cast(), v) }
}

/// A 16-byte table.
#[inline(always)]
#[target_feature(enable = "neon")]
fn table(t: &[u8; 16]) -> uint8x16_t {
    // SAFETY: 16 bytes read from a 16-byte array.
    unsafe { vld1q_u8(t.as_ptr()) }
}

/// The alphabet as four 16-byte tables, for 64-entry lookups.
#[inline(always)]
#[target_feature(enable = "neon")]
fn alphabet_table(alphabet: &[u8; 64]) -> uint8x16x4_t {
    // SAFETY: each read is 16 bytes within the 64 of `alphabet`.
    unsafe {
        let at = alphabet.as_ptr();
        uint8x16x4_t(
            vld1q_u8(at),
            vld1q_u8(at.add(16)),
            vld1q_u8(at.add(32)),
            vld1q_u8(at.add(48)),
        )
    }
}

/// Base64: 48 bytes to 64 characters at a time, the bytes split three ways
/// as they load, the four 6-bit fields cut from them and looked up in the
/// alphabet whole, the characters interleaved as they store; then 12 bytes
/// (of 16 loaded) to 16 characters, each group of three in a 32-bit lane.
/// Returns the bytes consumed (a multiple of 3).
#[inline(always)]
#[target_feature(enable = "neon")]
pub(super) fn base64_encode(
    input: &[u8],
    out: &mut [MaybeUninit<u8>],
    alphabet: &[u8; 64],
) -> usize {
    let table4 = alphabet_table(alphabet);
    let (mut i, mut o) = (0, 0);
    while i + 48 <= input.len() && o + 64 <= out.len() {
        // SAFETY: i + 48 <= input.len().
        let uint8x16x3_t(a, b, c) = unsafe { vld3q_u8(input.as_ptr().add(i)) };
        let f0 = vshrq_n_u8(a, 2);
        let f1 = vorrq_u8(vshlq_n_u8(vandq_u8(a, vdupq_n_u8(3)), 4), vshrq_n_u8(b, 4));
        let f2 = vorrq_u8(vshlq_n_u8(vandq_u8(b, vdupq_n_u8(15)), 2), vshrq_n_u8(c, 6));
        let f3 = vandq_u8(c, vdupq_n_u8(63));
        let chars = uint8x16x4_t(
            vqtbl4q_u8(table4, f0),
            vqtbl4q_u8(table4, f1),
            vqtbl4q_u8(table4, f2),
            vqtbl4q_u8(table4, f3),
        );
        // SAFETY: o + 64 <= out.len().
        unsafe { vst4q_u8(out.as_mut_ptr().add(o).cast(), chars) };
        i += 48;
        o += 64;
    }
    // Each group of three bytes as a 24-bit number in a 32-bit lane; the
    // fields shifted into its four bytes, first to last.
    let spread = table(&[2, 1, 0, 255, 5, 4, 3, 255, 8, 7, 6, 255, 11, 10, 9, 255]);
    while i + 16 <= input.len() && o + 16 <= out.len() {
        let x = vreinterpretq_u32_u8(vqtbl1q_u8(load16(input, i), spread));
        let fields = vorrq_u32(
            vorrq_u32(
                vshrq_n_u32::<18>(x),
                vandq_u32(vshrq_n_u32::<4>(x), vdupq_n_u32(0x3f00)),
            ),
            vorrq_u32(
                vandq_u32(vshlq_n_u32::<10>(x), vdupq_n_u32(0x3f_0000)),
                vandq_u32(vshlq_n_u32::<24>(x), vdupq_n_u32(0x3f00_0000)),
            ),
        );
        let chars = vqtbl4q_u8(table4, vreinterpretq_u8_u32(fields));
        // SAFETY: o + 16 <= out.len().
        unsafe { store16(out, o, chars) };
        i += 12;
        o += 16;
    }
    i
}

/// `Vectors`' decoding tables in registers.
struct Tables {
    low: uint8x16_t,
    high: uint8x16_t,
    roll: uint8x16_t,
    last: uint8x16_t,
}

/// Base64: the characters of `c` to their 6-bit fields, and a non-zero
/// byte for each not in the alphabet (by nibbles: see `Vectors`).
#[inline(always)]
#[target_feature(enable = "neon")]
fn base64_fields(c: uint8x16_t, tables: &Tables) -> (uint8x16_t, uint8x16_t) {
    let high = vshrq_n_u8(c, 4);
    let low = vandq_u8(c, vdupq_n_u8(15));
    let bad = vandq_u8(vqtbl1q_u8(tables.low, low), vqtbl1q_u8(tables.high, high));
    let last = vandq_u8(vceqq_u8(c, tables.last), vdupq_n_u8(8));
    let fields = vaddq_u8(c, vqtbl1q_u8(tables.roll, vaddq_u8(high, last)));
    (fields, bad)
}

/// Base64: 64 characters to 48 bytes at a time, the characters split four
/// ways as they load and turned into fields by nibbles (see `Vectors`),
/// the bytes joined from the fields and interleaved as they store; then 16
/// characters to 12 bytes, each group of four in a 32-bit lane, and the
/// last 16 again if some are left (overlapping: the same bytes come out).
/// Returns the characters consumed (a multiple of 4) and whether they all
/// were in the alphabet.
#[inline(always)]
#[target_feature(enable = "neon")]
pub(super) fn base64_decode(
    text: &[u8],
    out: &mut [MaybeUninit<u8>],
    vectors: &super::Vectors,
) -> (usize, bool) {
    if out.len() < text.len() / 4 * 3 {
        return (0, true);
    }
    let tables = Tables {
        low: table(&vectors.low),
        high: table(&vectors.high),
        roll: table(&vectors.roll),
        last: vdupq_n_u8(vectors.last),
    };
    let mut bad = vdupq_n_u8(0);
    let (mut i, mut o) = (0, 0);
    while i + 64 <= text.len() && o + 48 <= out.len() {
        // SAFETY: i + 64 <= text.len().
        let uint8x16x4_t(a, b, c, d) = unsafe { vld4q_u8(text.as_ptr().add(i)) };
        let [(a, ba), (b, bb), (c, bc), (d, bd)] = [a, b, c, d].map(|v| base64_fields(v, &tables));
        bad = vorrq_u8(bad, vorrq_u8(vorrq_u8(ba, bb), vorrq_u8(bc, bd)));
        let bytes = uint8x16x3_t(
            vorrq_u8(vshlq_n_u8(a, 2), vshrq_n_u8(b, 4)),
            vorrq_u8(vshlq_n_u8(b, 4), vshrq_n_u8(c, 2)),
            vorrq_u8(vshlq_n_u8(c, 6), d),
        );
        // SAFETY: o + 48 <= out.len().
        unsafe { vst3q_u8(out.as_mut_ptr().add(o).cast(), bytes) };
        i += 64;
        o += 48;
    }
    // Each group's fields, first to last in the bytes of a 32-bit lane,
    // joined into a 24-bit number whose bytes are then gathered.
    let gather = table(&[2, 1, 0, 6, 5, 4, 10, 9, 8, 14, 13, 12, 255, 255, 255, 255]);
    let mut block = |i: usize, bad: &mut uint8x16_t| {
        let (fields, wrong) = base64_fields(load16(text, i), &tables);
        *bad = vorrq_u8(*bad, wrong);
        let v = vreinterpretq_u32_u8(fields);
        let x = vorrq_u32(
            vorrq_u32(
                vandq_u32(vshlq_n_u32::<18>(v), vdupq_n_u32(0xfc_0000)),
                vandq_u32(vshlq_n_u32::<4>(v), vdupq_n_u32(0x03_f000)),
            ),
            vorrq_u32(
                vandq_u32(vshrq_n_u32::<10>(v), vdupq_n_u32(0x00_0fc0)),
                vshrq_n_u32::<24>(v),
            ),
        );
        let bytes = vqtbl1q_u8(vreinterpretq_u8_u32(x), gather);
        let o = i / 4 * 3;
        match o + 16 <= out.len() {
            // SAFETY: o + 16 <= out.len() (12 bytes kept).
            true => unsafe { store16(out, o, bytes) },
            false => {
                assert!(o + 12 <= out.len());
                // SAFETY: o + 12 <= out.len(): eight bytes, then four.
                unsafe {
                    let at = out.as_mut_ptr().add(o);
                    vst1_u8(at.cast(), vget_low_u8(bytes));
                    vst1q_lane_u32::<2>(at.add(8).cast(), vreinterpretq_u32_u8(bytes));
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
    (i, vmaxvq_u8(bad) == 0)
}

/// Hexadecimal: 16 bytes to 32 digits at a time, each nibble looked up in
/// a table, the digits interleaved as they store; then the last 16 again
/// (or 8, and the last 8) if some are left (overlapping: the same digits
/// come out). Returns the bytes consumed.
#[inline(always)]
#[target_feature(enable = "neon")]
pub(super) fn hex_encode(input: &[u8], out: &mut [MaybeUninit<u8>]) -> usize {
    let n = input.len();
    if out.len() < 2 * n {
        return 0;
    }
    let digits = table(b"0123456789abcdef");
    let block = |i: usize, out: &mut [MaybeUninit<u8>]| {
        let v = load16(input, i);
        let pairs = uint8x16x2_t(
            vqtbl1q_u8(digits, vshrq_n_u8(v, 4)),
            vqtbl1q_u8(digits, vandq_u8(v, vdupq_n_u8(15))),
        );
        // SAFETY: 2 * (i + 16) <= 2 * n <= out.len() (`load16` checked
        // i + 16 <= n).
        unsafe { vst2q_u8(out.as_mut_ptr().add(2 * i).cast(), pairs) };
    };
    let mut i = 0;
    while i + 16 <= n {
        block(i, out);
        i += 16;
    }
    if i < n && n >= 16 {
        block(n - 16, out);
        i = n;
    }
    if i < n && n >= 8 {
        let mut eight = |i: usize| {
            assert!(i + 8 <= n);
            // SAFETY: i + 8 <= n.
            let v = unsafe { vld1_u8(input.as_ptr().add(i)) };
            let pairs = uint8x8x2_t(
                vqtbl1_u8(digits, vshr_n_u8(v, 4)),
                vqtbl1_u8(digits, vand_u8(v, vdup_n_u8(15))),
            );
            // SAFETY: 2 * (i + 8) <= 2 * n <= out.len().
            unsafe { vst2_u8(out.as_mut_ptr().add(2 * i).cast(), pairs) };
        };
        eight(i);
        eight(n - 8);
        i = n;
    }
    i
}

/// Hexadecimal: digits (either case) to their values, and all ones in
/// each byte that is not a digit.
#[inline(always)]
#[target_feature(enable = "neon")]
fn hex_values(c: uint8x16_t) -> (uint8x16_t, uint8x16_t) {
    let digit = vsubq_u8(c, vdupq_n_u8(b'0'));
    let letter = vsubq_u8(vorrq_u8(c, vdupq_n_u8(0x20)), vdupq_n_u8(b'a'));
    let is_digit = vcltq_u8(digit, vdupq_n_u8(10));
    let is_letter = vcltq_u8(letter, vdupq_n_u8(6));
    let v = vbslq_u8(is_digit, digit, vaddq_u8(letter, vdupq_n_u8(10)));
    (v, vmvnq_u8(vorrq_u8(is_digit, is_letter)))
}

/// Hexadecimal: 32 digits (either case) to 16 bytes at a time, high and
/// low digits split as they load; then 16 to 8, and the last 16 again if
/// some are left (overlapping: the same bytes come out). Returns the
/// digits consumed and whether they all were digits.
#[inline(always)]
#[target_feature(enable = "neon")]
pub(super) fn hex_decode(text: &[u8], out: &mut [MaybeUninit<u8>]) -> (usize, bool) {
    let n = text.len();
    if out.len() < n / 2 {
        return (0, true);
    }
    let mut bad = vdupq_n_u8(0);
    let mut i = 0;
    while i + 32 <= n {
        // SAFETY: i + 32 <= n.
        let uint8x16x2_t(high, low) = unsafe { vld2q_u8(text.as_ptr().add(i)) };
        let ((high, bh), (low, bl)) = (hex_values(high), hex_values(low));
        bad = vorrq_u8(bad, vorrq_u8(bh, bl));
        // SAFETY: (i + 32) / 2 <= n / 2 <= out.len().
        unsafe { store16(out, i / 2, vorrq_u8(vshlq_n_u8(high, 4), low)) };
        i += 32;
    }
    let mut block = |i: usize, bad: &mut uint8x16_t| {
        assert!(i + 16 <= n);
        // Sixteen digits, high and low split as they load, in one vector.
        // SAFETY: i + 16 <= n.
        let uint8x8x2_t(high, low) = unsafe { vld2_u8(text.as_ptr().add(i)) };
        let (v, wrong) = hex_values(vcombine_u8(high, low));
        *bad = vorrq_u8(*bad, wrong);
        let bytes = vorr_u8(vshl_n_u8(vget_low_u8(v), 4), vget_high_u8(v));
        assert!(i / 2 + 8 <= out.len());
        // SAFETY: i / 2 + 8 <= out.len().
        unsafe { vst1_u8(out.as_mut_ptr().add(i / 2).cast(), bytes) };
    };
    if i + 16 <= n {
        block(i, &mut bad);
        i += 16;
    }
    if i < n && n >= 16 && n % 2 == 0 {
        block(n - 16, &mut bad);
        i = n;
    }
    (i, vmaxvq_u8(bad) == 0)
}

/// The first `%` (or `+`, if `plus`), 16 bytes at a time: how far whole
/// blocks were searched, and where it is if found there.
#[inline]
#[target_feature(enable = "neon")]
pub(super) fn find(bytes: &[u8], plus: bool) -> (usize, Option<usize>) {
    let percent = vdupq_n_u8(b'%');
    let space = vdupq_n_u8(if plus { b'+' } else { b'%' });
    let mut i = 0;
    while i + 16 <= bytes.len() {
        let v = load16(bytes, i);
        let hits = vorrq_u8(vceqq_u8(v, percent), vceqq_u8(v, space));
        // Four bits a byte, by narrowing shift.
        let mask = vget_lane_u64::<0>(vreinterpret_u64_u8(vshrn_n_u16::<4>(vreinterpretq_u16_u8(
            hits,
        ))));
        if mask != 0 {
            return (i, Some(i + mask.trailing_zeros() as usize / 4));
        }
        i += 16;
    }
    (i, None)
}
