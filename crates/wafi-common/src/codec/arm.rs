//! NEON kernels (Armv8-A Advanced SIMD, in every 64-bit Arm CPU) for the
//! codecs: each handles the whole blocks of its input and returns how much
//! it consumed, leaving the rest (and the reporting of errors) to the plain
//! code.

use std::arch::aarch64::*;

/// The alphabet as four 16-byte tables, for 64-entry lookups.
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
/// alphabet whole, the characters interleaved as they store. Returns the
/// bytes consumed (a multiple of 3).
#[target_feature(enable = "neon")]
pub(super) fn base64_encode(input: &[u8], out: &mut [u8], alphabet: &[u8; 64]) -> usize {
    let table = alphabet_table(alphabet);
    let (mut i, mut o) = (0, 0);
    while i + 48 <= input.len() && o + 64 <= out.len() {
        // SAFETY: i + 48 <= input.len().
        let uint8x16x3_t(a, b, c) = unsafe { vld3q_u8(input.as_ptr().add(i)) };
        let f0 = vshrq_n_u8(a, 2);
        let f1 = vorrq_u8(vshlq_n_u8(vandq_u8(a, vdupq_n_u8(3)), 4), vshrq_n_u8(b, 4));
        let f2 = vorrq_u8(vshlq_n_u8(vandq_u8(b, vdupq_n_u8(15)), 2), vshrq_n_u8(c, 6));
        let f3 = vandq_u8(c, vdupq_n_u8(63));
        let chars = uint8x16x4_t(
            vqtbl4q_u8(table, f0),
            vqtbl4q_u8(table, f1),
            vqtbl4q_u8(table, f2),
            vqtbl4q_u8(table, f3),
        );
        // SAFETY: o + 64 <= out.len().
        unsafe { vst4q_u8(out.as_mut_ptr().add(o), chars) };
        i += 48;
        o += 64;
    }
    i
}

/// Base64: 64 characters to 48 bytes at a time, the characters split four
/// ways as they load and looked up in the first 128 entries of `values`
/// (255: not in the alphabet), the bytes joined from the fields and
/// interleaved as they store. Returns the characters consumed (a multiple
/// of 4) and whether they all were in the alphabet.
#[target_feature(enable = "neon")]
pub(super) fn base64_decode(text: &[u8], out: &mut [u8], values: &[u8; 256]) -> (usize, bool) {
    // SAFETY: each read is 16 bytes within the first 128 of `values`.
    let (low, high) = unsafe {
        let at = values.as_ptr();
        (
            uint8x16x4_t(
                vld1q_u8(at),
                vld1q_u8(at.add(16)),
                vld1q_u8(at.add(32)),
                vld1q_u8(at.add(48)),
            ),
            uint8x16x4_t(
                vld1q_u8(at.add(64)),
                vld1q_u8(at.add(80)),
                vld1q_u8(at.add(96)),
                vld1q_u8(at.add(112)),
            ),
        )
    };
    // A character's value: from the low half below 64, the high half from
    // 64 to 127 (out-of-range indices look up 0); not one if 255 or from
    // 0x80.
    let look_up = |c: uint8x16_t| {
        let v = vorrq_u8(
            vqtbl4q_u8(low, c),
            vqtbl4q_u8(high, veorq_u8(c, vdupq_n_u8(0x40))),
        );
        (
            v,
            vorrq_u8(vceqq_u8(v, vdupq_n_u8(255)), vcgeq_u8(c, vdupq_n_u8(0x80))),
        )
    };
    let mut bad = vdupq_n_u8(0);
    let (mut i, mut o) = (0, 0);
    while i + 64 <= text.len() && o + 48 <= out.len() {
        // SAFETY: i + 64 <= text.len().
        let uint8x16x4_t(a, b, c, d) = unsafe { vld4q_u8(text.as_ptr().add(i)) };
        let ((a, ma), (b, mb), (c, mc), (d, md)) = (look_up(a), look_up(b), look_up(c), look_up(d));
        bad = vorrq_u8(bad, vorrq_u8(vorrq_u8(ma, mb), vorrq_u8(mc, md)));
        let bytes = uint8x16x3_t(
            vorrq_u8(vshlq_n_u8(a, 2), vshrq_n_u8(b, 4)),
            vorrq_u8(vshlq_n_u8(b, 4), vshrq_n_u8(c, 2)),
            vorrq_u8(vshlq_n_u8(c, 6), d),
        );
        // SAFETY: o + 48 <= out.len().
        unsafe { vst3q_u8(out.as_mut_ptr().add(o), bytes) };
        i += 64;
        o += 48;
    }
    (i, vmaxvq_u8(bad) == 0)
}

/// Hexadecimal: 16 bytes to 32 digits at a time, each nibble looked up in
/// a table, the digits interleaved as they store. Returns the bytes
/// consumed.
#[target_feature(enable = "neon")]
pub(super) fn hex_encode(input: &[u8], out: &mut [u8]) -> usize {
    // SAFETY: 16 bytes read from a 16-byte array.
    let digits = unsafe { vld1q_u8(b"0123456789abcdef".as_ptr()) };
    let (mut i, mut o) = (0, 0);
    while i + 16 <= input.len() && o + 32 <= out.len() {
        // SAFETY: i + 16 <= input.len().
        let v = unsafe { vld1q_u8(input.as_ptr().add(i)) };
        let pairs = uint8x16x2_t(
            vqtbl1q_u8(digits, vshrq_n_u8(v, 4)),
            vqtbl1q_u8(digits, vandq_u8(v, vdupq_n_u8(15))),
        );
        // SAFETY: o + 32 <= out.len().
        unsafe { vst2q_u8(out.as_mut_ptr().add(o), pairs) };
        i += 16;
        o += 32;
    }
    i
}

/// Hexadecimal: 32 digits (either case) to 16 bytes at a time, high and
/// low digits split as they load. Returns the digits consumed and whether
/// they all were digits.
#[target_feature(enable = "neon")]
pub(super) fn hex_decode(text: &[u8], out: &mut [u8]) -> (usize, bool) {
    let value = |c: uint8x16_t| {
        let digit = vsubq_u8(c, vdupq_n_u8(b'0'));
        let letter = vsubq_u8(vorrq_u8(c, vdupq_n_u8(0x20)), vdupq_n_u8(b'a'));
        let is_digit = vcltq_u8(digit, vdupq_n_u8(10));
        let is_letter = vcltq_u8(letter, vdupq_n_u8(6));
        let v = vbslq_u8(is_digit, digit, vaddq_u8(letter, vdupq_n_u8(10)));
        (v, vmvnq_u8(vorrq_u8(is_digit, is_letter)))
    };
    let mut bad = vdupq_n_u8(0);
    let (mut i, mut o) = (0, 0);
    while i + 32 <= text.len() && o + 16 <= out.len() {
        // SAFETY: i + 32 <= text.len().
        let uint8x16x2_t(high, low) = unsafe { vld2q_u8(text.as_ptr().add(i)) };
        let ((high, bh), (low, bl)) = (value(high), value(low));
        bad = vorrq_u8(bad, vorrq_u8(bh, bl));
        // SAFETY: o + 16 <= out.len().
        unsafe { vst1q_u8(out.as_mut_ptr().add(o), vorrq_u8(vshlq_n_u8(high, 4), low)) };
        i += 32;
        o += 16;
    }
    (i, vmaxvq_u8(bad) == 0)
}

/// The first `%` (or `+`, if `plus`), 16 bytes at a time: how far whole
/// blocks were searched, and where it is if found there.
#[target_feature(enable = "neon")]
pub(super) fn find(bytes: &[u8], plus: bool) -> (usize, Option<usize>) {
    let percent = vdupq_n_u8(b'%');
    let space = vdupq_n_u8(if plus { b'+' } else { b'%' });
    let mut i = 0;
    while i + 16 <= bytes.len() {
        // SAFETY: i + 16 <= bytes.len().
        let v = unsafe { vld1q_u8(bytes.as_ptr().add(i)) };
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
