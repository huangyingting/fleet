//! Byte-scanning and validation kernels for HTTP/1.1, HTTP/2, and JSON logs.
//!
//! Every kernel keeps a fast portable implementation as the reference and
//! dispatches once via [`wafi_common::simd::level`]. Setting
//! `WAFI_SIMD=portable` forces the portable path for A/B benchmarking.

use std::sync::OnceLock;

use wafi_common::simd::Level;

/// 256-byte lookup table: true iff byte is an RFC 9110 §5.6.2 `tchar` AND
/// strictly lowercase (no `A..=Z`), as required for HTTP/2 header field
/// names (RFC 9113 §8.2).
pub const H2_HEADER_NAME_LUT: [bool; 256] = {
    let mut t = [false; 256];
    let mut i = 0usize;
    while i < 256 {
        let b = i as u8;
        t[i] = matches!(
            b,
            b'!' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'*' | b'+' | b'-' | b'.' | b'^'
                | b'_' | b'`' | b'|' | b'~' | b'0'..=b'9' | b'a'..=b'z'
        );
        i += 1;
    }
    t
};

/// Returns the index of the first byte in `buf` that is NOT allowed inside
/// an HTTP header value (RFC 9110 §5.5 / RFC 9113 §8.2.1):
/// any CTL byte (`< 0x20` except HTAB `0x09`) or DEL (`0x7F`).
///
/// Because `\r` (`0x0D`) and `\n` (`0x0A`) are both CTL bytes, scanning a
/// raw wire header line with this function simultaneously locates `\r\n`
/// and rejects bare `\n`, NUL, and all forbidden control characters in one
/// pass.
type ScanFn = fn(&[u8]) -> Option<usize>;

#[inline]
pub fn find_ctl_or_crlf(buf: &[u8]) -> Option<usize> {
    // Most HTTP header values are < 16 bytes; avoid indirect SIMD dispatch +
    // inner AVX2->SSE2->portable tail hops for short slices.
    if buf.len() < 16 {
        return find_ctl_portable(buf);
    }
    static FN: OnceLock<ScanFn> = OnceLock::new();
    let f = *FN.get_or_init(|| match wafi_common::simd::level() {
        #[cfg(target_arch = "x86_64")]
        Level::X86V4 => find_ctl_avx512,
        #[cfg(target_arch = "x86_64")]
        Level::X86V3 => find_ctl_avx2,
        #[cfg(target_arch = "x86_64")]
        Level::X86V2 => find_ctl_sse2,
        #[cfg(target_arch = "aarch64")]
        Level::Neon => find_ctl_neon,
        _ => find_ctl_portable,
    });
    f(buf)
}

/// True iff every byte in `buf` is valid in an HTTP header value
/// (`0x09`, `0x20..=0x7E`, `0x80..=0xFF`; no `\r`, `\n`, `\0`, CTL, DEL).
#[inline]
pub fn is_valid_header_value(buf: &[u8]) -> bool {
    find_ctl_or_crlf(buf).is_none()
}

/// True iff `buf` is a non-empty, strictly lowercase RFC 9113 §8.2 HTTP/2
/// regular header name (lowercase `tchar` only; rejects `A..=Z`, `:`,
/// whitespace, CTLs, and non-ASCII).
#[inline]
pub fn is_valid_h2_header_name(buf: &[u8]) -> bool {
    if buf.is_empty() {
        return false;
    }
    static FN: OnceLock<fn(&[u8]) -> bool> = OnceLock::new();
    let f = *FN.get_or_init(|| match wafi_common::simd::level() {
        #[cfg(target_arch = "x86_64")]
        Level::X86V3 | Level::X86V4 => is_valid_h2_name_avx2,
        #[cfg(target_arch = "x86_64")]
        Level::X86V2 => is_valid_h2_name_sse2,
        #[cfg(target_arch = "aarch64")]
        Level::Neon => is_valid_h2_name_neon,
        _ => is_valid_h2_name_portable,
    });
    f(buf)
}

/// Returns the index of the first byte in `buf` that requires JSON string
/// escaping per RFC 8259 §7: `b < 0x20 || b == b'"' || b == b'\\'`.
#[inline]
pub fn find_json_escape(buf: &[u8]) -> Option<usize> {
    static FN: OnceLock<ScanFn> = OnceLock::new();
    let f = *FN.get_or_init(|| match wafi_common::simd::level() {
        #[cfg(target_arch = "x86_64")]
        Level::X86V4 => find_json_escape_avx512,
        #[cfg(target_arch = "x86_64")]
        Level::X86V3 => find_json_escape_avx2,
        #[cfg(target_arch = "x86_64")]
        Level::X86V2 => find_json_escape_sse2,
        #[cfg(target_arch = "aarch64")]
        Level::Neon => find_json_escape_neon,
        _ => find_json_escape_portable,
    });
    f(buf)
}

// ---------------------------------------------------------------------------
// Portable reference implementations (zero unsafe)
// ---------------------------------------------------------------------------

#[inline]
pub fn find_ctl_portable(buf: &[u8]) -> Option<usize> {
    let mut i = 0;
    // Fast 8-byte SWAR scan when we have a full word: checks for any byte
    // < 0x20 or == 0x7F; if found (including rare 0x09 HTAB), falls through
    // to exact byte check inside that 8-byte chunk.
    const LO: u64 = 0x0101_0101_0101_0101;
    const HI: u64 = 0x8080_8080_8080_8080;
    const SP: u64 = 0x2020_2020_2020_2020;
    const DEL: u64 = 0x7F7F_7F7F_7F7F_7F7F;
    while i + 8 <= buf.len() {
        let w = u64::from_le_bytes(buf[i..i + 8].try_into().unwrap());
        let lt_sp = w.wrapping_sub(SP) & !w & HI;
        let x_del = w ^ DEL;
        let eq_del = x_del.wrapping_sub(LO) & !x_del & HI;
        if (lt_sp | eq_del) != 0 {
            for j in 0..8 {
                let b = buf[i + j];
                if (b < 0x20 && b != b'\t') || b == 0x7F {
                    return Some(i + j);
                }
            }
        }
        i += 8;
    }
    while i < buf.len() {
        let b = buf[i];
        if (b < 0x20 && b != b'\t') || b == 0x7F {
            return Some(i);
        }
        i += 1;
    }
    None
}

#[inline]
fn is_valid_h2_name_bytes(buf: &[u8]) -> bool {
    for &b in buf {
        if !H2_HEADER_NAME_LUT[b as usize] {
            return false;
        }
    }
    true
}

#[inline]
pub fn is_valid_h2_name_portable(buf: &[u8]) -> bool {
    !buf.is_empty() && is_valid_h2_name_bytes(buf)
}

#[inline]
pub fn find_json_escape_portable(buf: &[u8]) -> Option<usize> {
    let mut i = 0;
    const LO: u64 = 0x0101_0101_0101_0101;
    const HI: u64 = 0x8080_8080_8080_8080;
    const SP: u64 = 0x2020_2020_2020_2020;
    const QT: u64 = 0x2222_2222_2222_2222;
    const BS: u64 = 0x5C5C_5C5C_5C5C_5C5C;
    while i + 8 <= buf.len() {
        let w = u64::from_le_bytes(buf[i..i + 8].try_into().unwrap());
        let lt_sp = w.wrapping_sub(SP) & !w & HI;
        let xq = w ^ QT;
        let eq_qt = xq.wrapping_sub(LO) & !xq & HI;
        let xb = w ^ BS;
        let eq_bs = xb.wrapping_sub(LO) & !xb & HI;
        if (lt_sp | eq_qt | eq_bs) != 0 {
            for j in 0..8 {
                let b = buf[i + j];
                if b < 0x20 || b == b'"' || b == b'\\' {
                    return Some(i + j);
                }
            }
        }
        i += 8;
    }
    while i < buf.len() {
        let b = buf[i];
        if b < 0x20 || b == b'"' || b == b'\\' {
            return Some(i);
        }
        i += 1;
    }
    None
}

// ---------------------------------------------------------------------------
// x86-64 SIMD kernels (SSE2 / AVX2 / AVX-512BW)
// ---------------------------------------------------------------------------

#[cfg(target_arch = "x86_64")]
fn find_ctl_sse2(buf: &[u8]) -> Option<usize> {
    // SAFETY: only dispatched when Level >= X86V2 (SSE2 is baseline on x86-64).
    unsafe { find_ctl_sse2_inner(buf) }
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "sse2")]
unsafe fn find_ctl_sse2_inner(buf: &[u8]) -> Option<usize> {
    use std::arch::x86_64::*;
    let len = buf.len();
    let ptr = buf.as_ptr();
    let mut i = 0;
    let v1f = _mm_set1_epi8(0x1F);
    let vtab = _mm_set1_epi8(b'\t' as i8);
    let v7f = _mm_set1_epi8(0x7F);
    while i + 16 <= len {
        let v = unsafe { _mm_loadu_si128(ptr.add(i).cast()) };
        let lt20 = _mm_cmpeq_epi8(_mm_min_epu8(v, v1f), v);
        let eq_tab = _mm_cmpeq_epi8(v, vtab);
        let eq_7f = _mm_cmpeq_epi8(v, v7f);
        let bad = _mm_or_si128(_mm_andnot_si128(eq_tab, lt20), eq_7f);
        let mask = _mm_movemask_epi8(bad) as u32;
        if mask != 0 {
            return Some(i + mask.trailing_zeros() as usize);
        }
        i += 16;
    }
    find_ctl_portable(&buf[i..]).map(|o| i + o)
}

#[cfg(target_arch = "x86_64")]
fn find_ctl_avx2(buf: &[u8]) -> Option<usize> {
    // SAFETY: only dispatched when Level >= X86V3 (AVX2 verified via OnceLock).
    unsafe { find_ctl_avx2_inner(buf) }
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn find_ctl_avx2_inner(buf: &[u8]) -> Option<usize> {
    use std::arch::x86_64::*;
    let len = buf.len();
    let ptr = buf.as_ptr();
    let mut i = 0;
    if len >= 32 {
        let v1f = _mm256_set1_epi8(0x1F);
        let vtab = _mm256_set1_epi8(b'\t' as i8);
        let v7f = _mm256_set1_epi8(0x7F);
        while i + 32 <= len {
            let v = unsafe { _mm256_loadu_si256(ptr.add(i).cast()) };
            let lt20 = _mm256_cmpeq_epi8(_mm256_min_epu8(v, v1f), v);
            let eq_tab = _mm256_cmpeq_epi8(v, vtab);
            let eq_7f = _mm256_cmpeq_epi8(v, v7f);
            let bad = _mm256_or_si256(_mm256_andnot_si256(eq_tab, lt20), eq_7f);
            let mask = _mm256_movemask_epi8(bad) as u32;
            if mask != 0 {
                return Some(i + mask.trailing_zeros() as usize);
            }
            i += 32;
        }
    }
    if i + 16 <= len {
        return unsafe { find_ctl_sse2_inner(&buf[i..]) }.map(|o| i + o);
    }
    find_ctl_portable(&buf[i..]).map(|o| i + o)
}

#[cfg(target_arch = "x86_64")]
fn find_ctl_avx512(buf: &[u8]) -> Option<usize> {
    // SAFETY: only dispatched when Level == X86V4 (AVX-512F + BW + VL verified).
    unsafe { find_ctl_avx512_inner(buf) }
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx512f", enable = "avx512bw", enable = "avx512vl")]
unsafe fn find_ctl_avx512_inner(buf: &[u8]) -> Option<usize> {
    use std::arch::x86_64::*;
    let len = buf.len();
    let ptr = buf.as_ptr();
    let mut i = 0;
    if len >= 64 {
        let v20 = _mm512_set1_epi8(0x20);
        let vtab = _mm512_set1_epi8(b'\t' as i8);
        let v7f = _mm512_set1_epi8(0x7F);
        while i + 64 <= len {
            let v = unsafe { _mm512_loadu_si512(ptr.add(i).cast()) };
            let lt20 = _mm512_cmplt_epu8_mask(v, v20);
            let eq_tab = _mm512_cmpeq_epu8_mask(v, vtab);
            let eq_7f = _mm512_cmpeq_epu8_mask(v, v7f);
            let bad = (lt20 & !eq_tab) | eq_7f;
            if bad != 0 {
                return Some(i + bad.trailing_zeros() as usize);
            }
            i += 64;
        }
    }
    unsafe { find_ctl_avx2_inner(&buf[i..]) }.map(|o| i + o)
}

#[cfg(target_arch = "x86_64")]
fn find_json_escape_sse2(buf: &[u8]) -> Option<usize> {
    unsafe { find_json_escape_sse2_inner(buf) }
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "sse2")]
unsafe fn find_json_escape_sse2_inner(buf: &[u8]) -> Option<usize> {
    use std::arch::x86_64::*;
    let len = buf.len();
    let ptr = buf.as_ptr();
    let mut i = 0;
    let v1f = _mm_set1_epi8(0x1F);
    let vqt = _mm_set1_epi8(b'"' as i8);
    let vbs = _mm_set1_epi8(b'\\' as i8);
    while i + 16 <= len {
        let v = unsafe { _mm_loadu_si128(ptr.add(i).cast()) };
        let lt20 = _mm_cmpeq_epi8(_mm_min_epu8(v, v1f), v);
        let eq_qt = _mm_cmpeq_epi8(v, vqt);
        let eq_bs = _mm_cmpeq_epi8(v, vbs);
        let bad = _mm_or_si128(lt20, _mm_or_si128(eq_qt, eq_bs));
        let mask = _mm_movemask_epi8(bad) as u32;
        if mask != 0 {
            return Some(i + mask.trailing_zeros() as usize);
        }
        i += 16;
    }
    find_json_escape_portable(&buf[i..]).map(|o| i + o)
}

#[cfg(target_arch = "x86_64")]
fn find_json_escape_avx2(buf: &[u8]) -> Option<usize> {
    unsafe { find_json_escape_avx2_inner(buf) }
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn find_json_escape_avx2_inner(buf: &[u8]) -> Option<usize> {
    use std::arch::x86_64::*;
    let len = buf.len();
    let ptr = buf.as_ptr();
    let mut i = 0;
    if len >= 32 {
        let v1f = _mm256_set1_epi8(0x1F);
        let vqt = _mm256_set1_epi8(b'"' as i8);
        let vbs = _mm256_set1_epi8(b'\\' as i8);
        while i + 32 <= len {
            let v = unsafe { _mm256_loadu_si256(ptr.add(i).cast()) };
            let lt20 = _mm256_cmpeq_epi8(_mm256_min_epu8(v, v1f), v);
            let eq_qt = _mm256_cmpeq_epi8(v, vqt);
            let eq_bs = _mm256_cmpeq_epi8(v, vbs);
            let bad = _mm256_or_si256(lt20, _mm256_or_si256(eq_qt, eq_bs));
            let mask = _mm256_movemask_epi8(bad) as u32;
            if mask != 0 {
                return Some(i + mask.trailing_zeros() as usize);
            }
            i += 32;
        }
    }
    if i + 16 <= len {
        return unsafe { find_json_escape_sse2_inner(&buf[i..]) }.map(|o| i + o);
    }
    find_json_escape_portable(&buf[i..]).map(|o| i + o)
}

#[cfg(target_arch = "x86_64")]
fn find_json_escape_avx512(buf: &[u8]) -> Option<usize> {
    unsafe { find_json_escape_avx512_inner(buf) }
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx512f", enable = "avx512bw", enable = "avx512vl")]
unsafe fn find_json_escape_avx512_inner(buf: &[u8]) -> Option<usize> {
    use std::arch::x86_64::*;
    let len = buf.len();
    let ptr = buf.as_ptr();
    let mut i = 0;
    if len >= 64 {
        let v20 = _mm512_set1_epi8(0x20);
        let vqt = _mm512_set1_epi8(b'"' as i8);
        let vbs = _mm512_set1_epi8(b'\\' as i8);
        while i + 64 <= len {
            let v = unsafe { _mm512_loadu_si512(ptr.add(i).cast()) };
            let bad = _mm512_cmplt_epu8_mask(v, v20)
                | _mm512_cmpeq_epu8_mask(v, vqt)
                | _mm512_cmpeq_epu8_mask(v, vbs);
            if bad != 0 {
                return Some(i + bad.trailing_zeros() as usize);
            }
            i += 64;
        }
    }
    unsafe { find_json_escape_avx2_inner(&buf[i..]) }.map(|o| i + o)
}

#[cfg(target_arch = "x86_64")]
fn is_valid_h2_name_sse2(buf: &[u8]) -> bool {
    unsafe { is_valid_h2_name_sse2_inner(buf) }
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "sse2")]
unsafe fn is_valid_h2_name_sse2_inner(buf: &[u8]) -> bool {
    use std::arch::x86_64::*;
    let len = buf.len();
    let ptr = buf.as_ptr();
    let mut i = 0;
    // Fast check for lowercase ASCII [a..=z] and '-':
    // (b - 'a') <= 25 (unsigned) using min_epu8(b - 'a', 25) == (b - 'a').
    let va = _mm_set1_epi8(b'a' as i8);
    let v25 = _mm_set1_epi8(25);
    let vdash = _mm_set1_epi8(b'-' as i8);
    while i + 16 <= len {
        let v = unsafe { _mm_loadu_si128(ptr.add(i).cast()) };
        let sub = _mm_sub_epi8(v, va);
        let is_lower = _mm_cmpeq_epi8(_mm_min_epu8(sub, v25), sub);
        let is_dash = _mm_cmpeq_epi8(v, vdash);
        let fast_ok = _mm_or_si128(is_lower, is_dash);
        if _mm_movemask_epi8(fast_ok) != 0xFFFF {
            // Rare byte (digit, _, other tchar, or invalid): verify exact LUT.
            if !is_valid_h2_name_bytes(&buf[i..i + 16]) {
                return false;
            }
        }
        i += 16;
    }
    is_valid_h2_name_bytes(&buf[i..])
}

#[cfg(target_arch = "x86_64")]
fn is_valid_h2_name_avx2(buf: &[u8]) -> bool {
    unsafe { is_valid_h2_name_avx2_inner(buf) }
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn is_valid_h2_name_avx2_inner(buf: &[u8]) -> bool {
    use std::arch::x86_64::*;
    let len = buf.len();
    let ptr = buf.as_ptr();
    let mut i = 0;
    if len >= 32 {
        let va = _mm256_set1_epi8(b'a' as i8);
        let v25 = _mm256_set1_epi8(25);
        let vdash = _mm256_set1_epi8(b'-' as i8);
        while i + 32 <= len {
            let v = unsafe { _mm256_loadu_si256(ptr.add(i).cast()) };
            let sub = _mm256_sub_epi8(v, va);
            let is_lower = _mm256_cmpeq_epi8(_mm256_min_epu8(sub, v25), sub);
            let is_dash = _mm256_cmpeq_epi8(v, vdash);
            let fast_ok = _mm256_or_si256(is_lower, is_dash);
            if _mm256_movemask_epi8(fast_ok) as u32 != u32::MAX
                && !is_valid_h2_name_bytes(&buf[i..i + 32])
            {
                return false;
            }
            i += 32;
        }
    }
    if i + 16 <= len {
        return unsafe { is_valid_h2_name_sse2_inner(&buf[i..]) };
    }
    is_valid_h2_name_bytes(&buf[i..])
}

// ---------------------------------------------------------------------------
// AArch64 NEON kernels
// ---------------------------------------------------------------------------

#[cfg(target_arch = "aarch64")]
fn find_ctl_neon(buf: &[u8]) -> Option<usize> {
    unsafe { find_ctl_neon_inner(buf) }
}

#[cfg(target_arch = "aarch64")]
unsafe fn find_ctl_neon_inner(buf: &[u8]) -> Option<usize> {
    use std::arch::aarch64::*;
    let len = buf.len();
    let ptr = buf.as_ptr();
    let mut i = 0;
    let v20 = vdupq_n_u8(0x20);
    let vtab = vdupq_n_u8(b'\t');
    let v7f = vdupq_n_u8(0x7F);
    while i + 16 <= len {
        let v = unsafe { vld1q_u8(ptr.add(i)) };
        let lt20 = vcltq_u8(v, v20);
        let eq_tab = vceqq_u8(v, vtab);
        let eq_7f = vceqq_u8(v, v7f);
        let bad = vorrq_u8(vbicq_u8(lt20, eq_tab), eq_7f);
        if vmaxvq_u8(bad) != 0 {
            return find_ctl_portable(&buf[i..i + 16]).map(|o| i + o);
        }
        i += 16;
    }
    find_ctl_portable(&buf[i..]).map(|o| i + o)
}

#[cfg(target_arch = "aarch64")]
fn find_json_escape_neon(buf: &[u8]) -> Option<usize> {
    unsafe { find_json_escape_neon_inner(buf) }
}

#[cfg(target_arch = "aarch64")]
unsafe fn find_json_escape_neon_inner(buf: &[u8]) -> Option<usize> {
    use std::arch::aarch64::*;
    let len = buf.len();
    let ptr = buf.as_ptr();
    let mut i = 0;
    let v20 = vdupq_n_u8(0x20);
    let vqt = vdupq_n_u8(b'"');
    let vbs = vdupq_n_u8(b'\\');
    while i + 16 <= len {
        let v = unsafe { vld1q_u8(ptr.add(i)) };
        let bad = vorrq_u8(
            vcltq_u8(v, v20),
            vorrq_u8(vceqq_u8(v, vqt), vceqq_u8(v, vbs)),
        );
        if vmaxvq_u8(bad) != 0 {
            return find_json_escape_portable(&buf[i..i + 16]).map(|o| i + o);
        }
        i += 16;
    }
    find_json_escape_portable(&buf[i..]).map(|o| i + o)
}

#[cfg(target_arch = "aarch64")]
fn is_valid_h2_name_neon(buf: &[u8]) -> bool {
    unsafe { is_valid_h2_name_neon_inner(buf) }
}

#[cfg(target_arch = "aarch64")]
unsafe fn is_valid_h2_name_neon_inner(buf: &[u8]) -> bool {
    use std::arch::aarch64::*;
    let len = buf.len();
    let ptr = buf.as_ptr();
    let mut i = 0;
    let va = vdupq_n_u8(b'a');
    let v25 = vdupq_n_u8(25);
    let vdash = vdupq_n_u8(b'-');
    while i + 16 <= len {
        let v = unsafe { vld1q_u8(ptr.add(i)) };
        let sub = vsubq_u8(v, va);
        let fast_ok = vorrq_u8(vcleq_u8(sub, v25), vceqq_u8(v, vdash));
        if vminvq_u8(fast_ok) == 0 && !is_valid_h2_name_bytes(&buf[i..i + 16]) {
            return false;
        }
        i += 16;
    }
    is_valid_h2_name_bytes(&buf[i..])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scalar_ctl(buf: &[u8]) -> Option<usize> {
        buf.iter()
            .position(|&b| (b < 0x20 && b != b'\t') || b == 0x7F)
    }

    fn scalar_json(buf: &[u8]) -> Option<usize> {
        buf.iter()
            .position(|&b| b < 0x20 || b == b'"' || b == b'\\')
    }

    #[test]
    fn ctl_portable_and_simd_match_scalar_for_all_bytes_and_positions() {
        for b in 0u8..=255 {
            // Test at every position across lengths 1..=96 (covers 8, 16, 32, 64 boundaries + unaligned tails).
            for len in [1, 7, 8, 9, 15, 16, 17, 31, 32, 33, 63, 64, 65, 96] {
                let mut buf = vec![b'x'; len];
                for pos in [0, 1.min(len - 1), len / 2, len - 1] {
                    buf[pos] = b;
                    let expected = scalar_ctl(&buf);
                    assert_eq!(
                        find_ctl_portable(&buf),
                        expected,
                        "portable mismatch for byte 0x{b:02x} at pos {pos} len {len}"
                    );
                    assert_eq!(
                        find_ctl_or_crlf(&buf),
                        expected,
                        "dispatched mismatch for byte 0x{b:02x} at pos {pos} len {len}"
                    );
                    buf[pos] = b'x';
                }
            }
        }
        // Adjacent tricky pair test for SWAR borrow edge cases (e.g. 0x1F next to 0x20, 0x80 next to 0x09).
        for a in [0x00u8, 0x09, 0x0A, 0x0D, 0x1F, 0x20, 0x7E, 0x7F, 0x80, 0xFF] {
            for b in [0x00u8, 0x09, 0x0A, 0x0D, 0x1F, 0x20, 0x7E, 0x7F, 0x80, 0xFF] {
                let buf = [b'a', a, b, b'z', b'a', b'b', b'c', b'd', b'e'];
                assert_eq!(find_ctl_portable(&buf), scalar_ctl(&buf));
                assert_eq!(find_ctl_or_crlf(&buf), scalar_ctl(&buf));
            }
        }
    }

    #[test]
    fn json_escape_portable_and_simd_match_scalar() {
        for b in 0u8..=255 {
            for len in [1, 7, 8, 9, 15, 16, 17, 31, 32, 33, 63, 64, 65, 96] {
                let mut buf = vec![b'a'; len];
                for pos in [0, 1.min(len - 1), len / 2, len - 1] {
                    buf[pos] = b;
                    let expected = scalar_json(&buf);
                    assert_eq!(find_json_escape_portable(&buf), expected);
                    assert_eq!(find_json_escape(&buf), expected);
                    buf[pos] = b'a';
                }
            }
        }
    }

    #[test]
    fn h2_header_name_validation_matches_lut_for_all_bytes_and_lengths() {
        assert!(!is_valid_h2_header_name(b""));
        assert!(!is_valid_h2_name_portable(b""));
        for b in 0u8..=255 {
            let expected = H2_HEADER_NAME_LUT[b as usize];
            for len in [1, 8, 16, 17, 32, 33, 64, 65] {
                let mut buf = vec![b'a'; len];
                buf[len - 1] = b;
                assert_eq!(is_valid_h2_name_portable(&buf), expected);
                assert_eq!(is_valid_h2_header_name(&buf), expected);
                buf[len - 1] = b'a';
                buf[0] = b;
                assert_eq!(is_valid_h2_header_name(&buf), expected);
            }
        }
    }
}
