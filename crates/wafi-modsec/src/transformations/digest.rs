//! MD5 (RFC 1321) and SHA-1 (FIPS 180-4) for the `t:md5` and `t:sha1`
//! transformations. Neither is a secure hash any more; ModSecurity rules
//! use them to fingerprint values, which is all they are for here.
//!
//! Whole blocks are compressed straight from the input; only the last one
//! or two, with the padding, are copied (to the stack). The steps are
//! written out four (MD5) or five (SHA-1) at a time, so the working
//! variables never move, and SHA-1's message schedule is kept as its last
//! 16 words. SHA-1 runs on the CPU's SHA instructions where it has them
//! (x86-64 SHA extensions, Armv8 SHA1; detected once, at first use), about
//! three times as fast; `WAFI_SIMD=portable` keeps to the portable rounds.
//! MD5 has no such instructions anywhere.

/// The 16-byte MD5 digest.
pub fn md5(data: &[u8]) -> [u8; 16] {
    let mut h: [u32; 4] = [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476];
    let (blocks, rest) = data.as_chunks::<64>();
    for block in blocks {
        md5_block(&mut h, block);
    }
    let (tail, n) = last_blocks(rest, data.len(), false);
    for block in &tail.as_chunks::<64>().0[..n] {
        md5_block(&mut h, block);
    }
    let mut out = [0u8; 16];
    for (chunk, word) in out.as_chunks_mut::<4>().0.iter_mut().zip(h) {
        *chunk = word.to_le_bytes();
    }
    out
}

// floor(abs(sin(i + 1)) * 2^32)
const MD5_K: [u32; 64] = [
    0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613, 0xfd469501,
    0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193, 0xa679438e, 0x49b40821,
    0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d, 0x02441453, 0xd8a1e681, 0xe7d3fbc8,
    0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed, 0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a,
    0xfffa3942, 0x8771f681, 0x6d9d6122, 0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70,
    0x289b7ec6, 0xeaa127fa, 0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665,
    0xf4292244, 0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
    0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb, 0xeb86d391,
];

fn md5_block(h: &mut [u32; 4], block: &[u8; 64]) {
    let mut m = [0u32; 16];
    for (word, bytes) in m.iter_mut().zip(block.as_chunks::<4>().0) {
        *word = u32::from_le_bytes(*bytes);
    }
    // The constants as loads, for speed only (the digest is the same
    // either way). As constants, LLVM's reassociation moves `+ K` to the
    // end of each step's sum, after the round function, so every step's
    // critical path (f, add, rotate, add) carries one more add; written as
    // `(a + K + M) + f` it moves it back. Through `black_box` the table is
    // memory the compiler knows nothing of, so `a + K + M` is summed while
    // f waits for b: about 13% faster than md-5 at 64 KiB, against level
    // with plain constants (the `K-const` row of the portable bench in
    // ~/wafi-work/perf-io shows the difference). With the LLVM backend
    // `black_box` is an empty inline-asm barrier, which LLVM cannot see
    // through; its documented "best effort" covers other backends, where
    // the worst case is this speed-up lost, never a wrong digest. A
    // volatile read would need `unsafe`; atomics cost a copy per block.
    let k = std::hint::black_box(&MD5_K);
    let [mut a, mut b, mut c, mut d] = *h;
    macro_rules! steps {
        ($r:expr, $g:expr, $s:expr) => {
            for j in 0..4 {
                let i = $r * 16 + j * 4;
                let g = |i: usize| $g(i) % 16;
                let s = $s;
                a = md5_step($r, a, b, c, d, k[i], m[g(i)], s[0]);
                d = md5_step($r, d, a, b, c, k[i + 1], m[g(i + 1)], s[1]);
                c = md5_step($r, c, d, a, b, k[i + 2], m[g(i + 2)], s[2]);
                b = md5_step($r, b, c, d, a, k[i + 3], m[g(i + 3)], s[3]);
            }
        };
    }
    steps!(0, |i| i, [7, 12, 17, 22]);
    steps!(1, |i| 5 * i + 1, [5, 9, 14, 20]);
    steps!(2, |i| 3 * i + 5, [4, 11, 16, 23]);
    steps!(3, |i| 7 * i, [6, 10, 15, 21]);
    for (x, y) in h.iter_mut().zip([a, b, c, d]) {
        *x = x.wrapping_add(y);
    }
}

/// One step of round `r`: `b + ((a + f(b, c, d) + K + M) <<< s)`.
#[allow(clippy::too_many_arguments)]
#[inline(always)]
fn md5_step(r: usize, a: u32, b: u32, c: u32, d: u32, k: u32, m: u32, s: u32) -> u32 {
    let f = match r {
        0 => d ^ (b & (c ^ d)),
        1 => {
            // (b & d) | (c & !d): the two never overlap, so a sum, and the
            // half without b is added to a while b is still being worked
            // out. Added to the sum apart, around the message word: written
            // as one term, LLVM folds the two halves back into the masked
            // merge ((b ^ c) & d) ^ c, two operations longer on b's path
            // (16 steps a block, ~10% of MD5's time; OpenSSL's
            // md5-x86_64 adds them apart too).
            let t = a.wrapping_add(k).wrapping_add(c & !d).wrapping_add(m);
            return b.wrapping_add(t.wrapping_add(b & d).rotate_left(s));
        }
        2 => b ^ c ^ d,
        _ => c ^ (b | !d),
    };
    b.wrapping_add(
        a.wrapping_add(k)
            .wrapping_add(m)
            .wrapping_add(f)
            .rotate_left(s),
    )
}

/// The 20-byte SHA-1 digest.
pub fn sha1(data: &[u8]) -> [u8; 20] {
    sha1_with(sha1_kernel(), data)
}

fn sha1_with(kernel: Sha1Kernel, data: &[u8]) -> [u8; 20] {
    let mut h: [u32; 5] = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0];
    let (blocks, rest) = data.as_chunks::<64>();
    let (tail, n) = last_blocks(rest, data.len(), true);
    kernel(&mut h, blocks, &tail.as_chunks::<64>().0[..n]);
    let mut out = [0u8; 20];
    for (chunk, word) in out.as_chunks_mut::<4>().0.iter_mut().zip(h) {
        *chunk = word.to_be_bytes();
    }
    out
}

/// A SHA-1 compression function: the state through whole blocks, those of
/// the message and then those of its padded end (one call, so the state
/// is loaded and stored once).
type Sha1Kernel = fn(&mut [u32; 5], &[[u8; 64]], &[[u8; 64]]);

/// The CPU's SHA-1 instructions where it has them and `WAFI_SIMD` allows
/// (chosen once), else the portable rounds.
fn sha1_kernel() -> Sha1Kernel {
    static KERNEL: std::sync::OnceLock<Sha1Kernel> = std::sync::OnceLock::new();
    *KERNEL.get_or_init(|| hw::sha1().unwrap_or(sha1_portable))
}

fn sha1_portable(h: &mut [u32; 5], blocks: &[[u8; 64]], tail: &[[u8; 64]]) {
    for block in blocks.iter().chain(tail) {
        sha1_block(h, block);
    }
}

fn sha1_block(h: &mut [u32; 5], block: &[u8; 64]) {
    let mut m = [0u32; 16];
    for (word, bytes) in m.iter_mut().zip(block.as_chunks::<4>().0) {
        *word = u32::from_be_bytes(*bytes);
    }
    let [mut a, mut b, mut c, mut d, mut e] = *h;
    // Step `$t`: `$e` takes the round's sum, `$b` turns; the schedule kept
    // as its last 16 words.
    macro_rules! step {
        ($t:expr, $f:expr, $k:expr, $a:ident, $b:ident, $c:ident, $d:ident, $e:ident) => {
            let t: usize = $t;
            if t >= 16 {
                m[t % 16] = (m[(t + 13) % 16] ^ m[(t + 8) % 16] ^ m[(t + 2) % 16] ^ m[t % 16])
                    .rotate_left(1);
            }
            $e = $e
                .wrapping_add($a.rotate_left(5))
                .wrapping_add($f($b, $c, $d))
                .wrapping_add($k)
                .wrapping_add(m[t % 16]);
            $b = $b.rotate_left(30);
        };
    }
    macro_rules! five {
        ($t:expr, $f:expr, $k:expr) => {
            step!($t, $f, $k, a, b, c, d, e);
            step!($t + 1, $f, $k, e, a, b, c, d);
            step!($t + 2, $f, $k, d, e, a, b, c);
            step!($t + 3, $f, $k, c, d, e, a, b);
            step!($t + 4, $f, $k, b, c, d, e, a);
        };
    }
    let choose = |b: u32, c: u32, d: u32| d ^ (b & (c ^ d));
    let parity = |b: u32, c: u32, d: u32| b ^ c ^ d;
    let majority = |b: u32, c: u32, d: u32| (b & c) | (d & (b | c));
    five!(0, choose, 0x5A827999);
    five!(5, choose, 0x5A827999);
    five!(10, choose, 0x5A827999);
    five!(15, choose, 0x5A827999);
    five!(20, parity, 0x6ED9EBA1);
    five!(25, parity, 0x6ED9EBA1);
    five!(30, parity, 0x6ED9EBA1);
    five!(35, parity, 0x6ED9EBA1);
    five!(40, majority, 0x8F1BBCDC);
    five!(45, majority, 0x8F1BBCDC);
    five!(50, majority, 0x8F1BBCDC);
    five!(55, majority, 0x8F1BBCDC);
    five!(60, parity, 0xCA62C1D6);
    five!(65, parity, 0xCA62C1D6);
    five!(70, parity, 0xCA62C1D6);
    five!(75, parity, 0xCA62C1D6);
    for (x, y) in h.iter_mut().zip([a, b, c, d, e]) {
        *x = x.wrapping_add(y);
    }
}

/// SHA-1 on the CPU's own instructions: the SHA extensions on x86-64
/// (`sha1rnds4` and friends, on x86-64-v2 for SSSE3 and SSE4.1), the
/// Armv8 SHA1 instructions on aarch64 (the `sha2` feature, which brings
/// SHA-1 too), each where the CPU has them and `WAFI_SIMD` allows its
/// level. The rounds follow the instructions' reference sequence (four
/// rounds an instruction, the schedule interleaved). The words are built
/// from bytes (no pointer loads), so the one unsafe operation is the call
/// into the kernel, which needs the features detection found.
mod hw {
    use super::Sha1Kernel;
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    use wafi_common::simd::{self, Level};

    #[cfg(target_arch = "x86_64")]
    pub(super) fn sha1() -> Option<Sha1Kernel> {
        (simd::allows(Level::X86V2) && std::arch::is_x86_feature_detected!("sha"))
            .then_some(sha1_x86)
    }

    #[cfg(target_arch = "x86_64")]
    #[allow(unsafe_code)]
    fn sha1_x86(state: &mut [u32; 5], blocks: &[[u8; 64]], tail: &[[u8; 64]]) {
        // SAFETY: `sha1` hands this out only where detection found SHA,
        // SSSE3 and SSE4.1 (x86-64-v2), all the kernel enables.
        unsafe { sha1_x86_kernel(state, blocks, tail) }
    }

    #[cfg(target_arch = "x86_64")]
    #[target_feature(enable = "sha,sse2,ssse3,sse4.1")]
    fn sha1_x86_kernel(state: &mut [u32; 5], blocks: &[[u8; 64]], tail: &[[u8; 64]]) {
        use std::arch::x86_64::*;
        let i = |w: u32| w as i32;
        // Four big-endian words, the first in the top lane: the bytes in
        // reverse order (which compiles to one load and one shuffle).
        let load = |b: &[u8; 16]| {
            let b = b.map(|b| b as i8);
            _mm_set_epi8(
                b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7], b[8], b[9], b[10], b[11], b[12],
                b[13], b[14], b[15],
            )
        };
        let mut abcd = _mm_set_epi32(i(state[0]), i(state[1]), i(state[2]), i(state[3]));
        let mut e0 = _mm_set_epi32(i(state[4]), 0, 0, 0);
        // One block (a macro, not a closure: the state stays in registers).
        // Each schedule word is made right before the rounds that use it.
        macro_rules! compress {
            ($block:expr) => {{
                let block: &[u8; 64] = $block;
                let [m0, m1, m2, m3] = block.as_chunks::<16>().0 else {
                    unreachable!("a block is four 16-byte parts")
                };
                let mut w = [load(m0), load(m1), load(m2), load(m3), _mm_setzero_si128()];
                let mut h0 = abcd;
                let mut h1 = _mm_add_epi32(e0, w[0]);
                h1 = _mm_sha1rnds4_epu32::<0>(h0, h1);
                h0 = _mm_sha1rnds4_epu32::<0>(h1, _mm_sha1nexte_epu32(h0, w[1]));
                h1 = _mm_sha1rnds4_epu32::<0>(h0, _mm_sha1nexte_epu32(h1, w[2]));
                h0 = _mm_sha1rnds4_epu32::<0>(h1, _mm_sha1nexte_epu32(h0, w[3]));
                w[4] =
                    _mm_sha1msg2_epu32(_mm_xor_si128(_mm_sha1msg1_epu32(w[0], w[1]), w[2]), w[3]);
                h1 = _mm_sha1rnds4_epu32::<0>(h0, _mm_sha1nexte_epu32(h1, w[4]));
                w[0] =
                    _mm_sha1msg2_epu32(_mm_xor_si128(_mm_sha1msg1_epu32(w[1], w[2]), w[3]), w[4]);
                h0 = _mm_sha1rnds4_epu32::<1>(h1, _mm_sha1nexte_epu32(h0, w[0]));
                w[1] =
                    _mm_sha1msg2_epu32(_mm_xor_si128(_mm_sha1msg1_epu32(w[2], w[3]), w[4]), w[0]);
                h1 = _mm_sha1rnds4_epu32::<1>(h0, _mm_sha1nexte_epu32(h1, w[1]));
                w[2] =
                    _mm_sha1msg2_epu32(_mm_xor_si128(_mm_sha1msg1_epu32(w[3], w[4]), w[0]), w[1]);
                h0 = _mm_sha1rnds4_epu32::<1>(h1, _mm_sha1nexte_epu32(h0, w[2]));
                w[3] =
                    _mm_sha1msg2_epu32(_mm_xor_si128(_mm_sha1msg1_epu32(w[4], w[0]), w[1]), w[2]);
                h1 = _mm_sha1rnds4_epu32::<1>(h0, _mm_sha1nexte_epu32(h1, w[3]));
                w[4] =
                    _mm_sha1msg2_epu32(_mm_xor_si128(_mm_sha1msg1_epu32(w[0], w[1]), w[2]), w[3]);
                h0 = _mm_sha1rnds4_epu32::<1>(h1, _mm_sha1nexte_epu32(h0, w[4]));
                w[0] =
                    _mm_sha1msg2_epu32(_mm_xor_si128(_mm_sha1msg1_epu32(w[1], w[2]), w[3]), w[4]);
                h1 = _mm_sha1rnds4_epu32::<2>(h0, _mm_sha1nexte_epu32(h1, w[0]));
                w[1] =
                    _mm_sha1msg2_epu32(_mm_xor_si128(_mm_sha1msg1_epu32(w[2], w[3]), w[4]), w[0]);
                h0 = _mm_sha1rnds4_epu32::<2>(h1, _mm_sha1nexte_epu32(h0, w[1]));
                w[2] =
                    _mm_sha1msg2_epu32(_mm_xor_si128(_mm_sha1msg1_epu32(w[3], w[4]), w[0]), w[1]);
                h1 = _mm_sha1rnds4_epu32::<2>(h0, _mm_sha1nexte_epu32(h1, w[2]));
                w[3] =
                    _mm_sha1msg2_epu32(_mm_xor_si128(_mm_sha1msg1_epu32(w[4], w[0]), w[1]), w[2]);
                h0 = _mm_sha1rnds4_epu32::<2>(h1, _mm_sha1nexte_epu32(h0, w[3]));
                w[4] =
                    _mm_sha1msg2_epu32(_mm_xor_si128(_mm_sha1msg1_epu32(w[0], w[1]), w[2]), w[3]);
                h1 = _mm_sha1rnds4_epu32::<2>(h0, _mm_sha1nexte_epu32(h1, w[4]));
                w[0] =
                    _mm_sha1msg2_epu32(_mm_xor_si128(_mm_sha1msg1_epu32(w[1], w[2]), w[3]), w[4]);
                h0 = _mm_sha1rnds4_epu32::<3>(h1, _mm_sha1nexte_epu32(h0, w[0]));
                w[1] =
                    _mm_sha1msg2_epu32(_mm_xor_si128(_mm_sha1msg1_epu32(w[2], w[3]), w[4]), w[0]);
                h1 = _mm_sha1rnds4_epu32::<3>(h0, _mm_sha1nexte_epu32(h1, w[1]));
                w[2] =
                    _mm_sha1msg2_epu32(_mm_xor_si128(_mm_sha1msg1_epu32(w[3], w[4]), w[0]), w[1]);
                h0 = _mm_sha1rnds4_epu32::<3>(h1, _mm_sha1nexte_epu32(h0, w[2]));
                w[3] =
                    _mm_sha1msg2_epu32(_mm_xor_si128(_mm_sha1msg1_epu32(w[4], w[0]), w[1]), w[2]);
                h1 = _mm_sha1rnds4_epu32::<3>(h0, _mm_sha1nexte_epu32(h1, w[3]));
                w[4] =
                    _mm_sha1msg2_epu32(_mm_xor_si128(_mm_sha1msg1_epu32(w[0], w[1]), w[2]), w[3]);
                h0 = _mm_sha1rnds4_epu32::<3>(h1, _mm_sha1nexte_epu32(h0, w[4]));
                abcd = _mm_add_epi32(abcd, h0);
                e0 = _mm_sha1nexte_epu32(h1, e0);
            }};
        }
        for block in blocks {
            compress!(block);
        }
        for block in tail {
            compress!(block);
        }
        *state = [
            _mm_extract_epi32::<3>(abcd) as u32,
            _mm_extract_epi32::<2>(abcd) as u32,
            _mm_extract_epi32::<1>(abcd) as u32,
            _mm_extract_epi32::<0>(abcd) as u32,
            _mm_extract_epi32::<3>(e0) as u32,
        ];
    }

    #[cfg(target_arch = "aarch64")]
    pub(super) fn sha1() -> Option<Sha1Kernel> {
        (simd::allows(Level::Neon) && std::arch::is_aarch64_feature_detected!("sha2"))
            .then_some(sha1_arm)
    }

    #[cfg(target_arch = "aarch64")]
    #[allow(unsafe_code)]
    fn sha1_arm(state: &mut [u32; 5], blocks: &[[u8; 64]], tail: &[[u8; 64]]) {
        // SAFETY: `sha1` hands this out only where detection found NEON
        // and the SHA instructions (`sha2`), all the kernel enables.
        unsafe { sha1_arm_kernel(state, blocks, tail) }
    }

    #[cfg(target_arch = "aarch64")]
    #[target_feature(enable = "neon,sha2")]
    fn sha1_arm_kernel(state: &mut [u32; 5], blocks: &[[u8; 64]], tail: &[[u8; 64]]) {
        use std::arch::aarch64::*;
        const K: [u32; 4] = [0x5A827999, 0x6ED9EBA1, 0x8F1BBCDC, 0xCA62C1D6];
        // Four words, the first in lane 0.
        let words = |w: [u32; 4]| {
            let pair = |lo: u32, hi: u32| vcreate_u32(u64::from(lo) | u64::from(hi) << 32);
            vcombine_u32(pair(w[0], w[1]), pair(w[2], w[3]))
        };
        let load = |bytes: &[u8; 16]| {
            let [a, b, c, d] = bytes.as_chunks::<4>().0 else {
                unreachable!("16 bytes are four words")
            };
            words([a, b, c, d].map(|w| u32::from_be_bytes(*w)))
        };
        let mut abcd = words([state[0], state[1], state[2], state[3]]);
        let mut e0 = state[4];
        // One block (a macro, not a closure: the state stays in registers).
        macro_rules! compress {
            ($block:expr) => {{
                let block: &[u8; 64] = $block;
                let (abcd_before, e_before) = (abcd, e0);
                let [m0, m1, m2, m3] = block.as_chunks::<16>().0 else {
                    unreachable!("a block is four 16-byte parts")
                };
                let (mut m0, mut m1, mut m2, mut m3) = (load(m0), load(m1), load(m2), load(m3));
                let mut t0 = vaddq_u32(m0, vdupq_n_u32(K[0]));
                let mut t1 = vaddq_u32(m1, vdupq_n_u32(K[0]));
                let mut e1;
                e1 = vsha1h_u32(vgetq_lane_u32::<0>(abcd));
                abcd = vsha1cq_u32(abcd, e0, t0);
                t0 = vaddq_u32(m2, vdupq_n_u32(K[0]));
                m0 = vsha1su0q_u32(m0, m1, m2);
                e0 = vsha1h_u32(vgetq_lane_u32::<0>(abcd));
                abcd = vsha1cq_u32(abcd, e1, t1);
                t1 = vaddq_u32(m3, vdupq_n_u32(K[0]));
                m0 = vsha1su1q_u32(m0, m3);
                m1 = vsha1su0q_u32(m1, m2, m3);
                e1 = vsha1h_u32(vgetq_lane_u32::<0>(abcd));
                abcd = vsha1cq_u32(abcd, e0, t0);
                t0 = vaddq_u32(m0, vdupq_n_u32(K[0]));
                m1 = vsha1su1q_u32(m1, m0);
                m2 = vsha1su0q_u32(m2, m3, m0);
                e0 = vsha1h_u32(vgetq_lane_u32::<0>(abcd));
                abcd = vsha1cq_u32(abcd, e1, t1);
                t1 = vaddq_u32(m1, vdupq_n_u32(K[1]));
                m2 = vsha1su1q_u32(m2, m1);
                m3 = vsha1su0q_u32(m3, m0, m1);
                e1 = vsha1h_u32(vgetq_lane_u32::<0>(abcd));
                abcd = vsha1cq_u32(abcd, e0, t0);
                t0 = vaddq_u32(m2, vdupq_n_u32(K[1]));
                m3 = vsha1su1q_u32(m3, m2);
                m0 = vsha1su0q_u32(m0, m1, m2);
                e0 = vsha1h_u32(vgetq_lane_u32::<0>(abcd));
                abcd = vsha1pq_u32(abcd, e1, t1);
                t1 = vaddq_u32(m3, vdupq_n_u32(K[1]));
                m0 = vsha1su1q_u32(m0, m3);
                m1 = vsha1su0q_u32(m1, m2, m3);
                e1 = vsha1h_u32(vgetq_lane_u32::<0>(abcd));
                abcd = vsha1pq_u32(abcd, e0, t0);
                t0 = vaddq_u32(m0, vdupq_n_u32(K[1]));
                m1 = vsha1su1q_u32(m1, m0);
                m2 = vsha1su0q_u32(m2, m3, m0);
                e0 = vsha1h_u32(vgetq_lane_u32::<0>(abcd));
                abcd = vsha1pq_u32(abcd, e1, t1);
                t1 = vaddq_u32(m1, vdupq_n_u32(K[1]));
                m2 = vsha1su1q_u32(m2, m1);
                m3 = vsha1su0q_u32(m3, m0, m1);
                e1 = vsha1h_u32(vgetq_lane_u32::<0>(abcd));
                abcd = vsha1pq_u32(abcd, e0, t0);
                t0 = vaddq_u32(m2, vdupq_n_u32(K[2]));
                m3 = vsha1su1q_u32(m3, m2);
                m0 = vsha1su0q_u32(m0, m1, m2);
                e0 = vsha1h_u32(vgetq_lane_u32::<0>(abcd));
                abcd = vsha1pq_u32(abcd, e1, t1);
                t1 = vaddq_u32(m3, vdupq_n_u32(K[2]));
                m0 = vsha1su1q_u32(m0, m3);
                m1 = vsha1su0q_u32(m1, m2, m3);
                e1 = vsha1h_u32(vgetq_lane_u32::<0>(abcd));
                abcd = vsha1mq_u32(abcd, e0, t0);
                t0 = vaddq_u32(m0, vdupq_n_u32(K[2]));
                m1 = vsha1su1q_u32(m1, m0);
                m2 = vsha1su0q_u32(m2, m3, m0);
                e0 = vsha1h_u32(vgetq_lane_u32::<0>(abcd));
                abcd = vsha1mq_u32(abcd, e1, t1);
                t1 = vaddq_u32(m1, vdupq_n_u32(K[2]));
                m2 = vsha1su1q_u32(m2, m1);
                m3 = vsha1su0q_u32(m3, m0, m1);
                e1 = vsha1h_u32(vgetq_lane_u32::<0>(abcd));
                abcd = vsha1mq_u32(abcd, e0, t0);
                t0 = vaddq_u32(m2, vdupq_n_u32(K[2]));
                m3 = vsha1su1q_u32(m3, m2);
                m0 = vsha1su0q_u32(m0, m1, m2);
                e0 = vsha1h_u32(vgetq_lane_u32::<0>(abcd));
                abcd = vsha1mq_u32(abcd, e1, t1);
                t1 = vaddq_u32(m3, vdupq_n_u32(K[3]));
                m0 = vsha1su1q_u32(m0, m3);
                m1 = vsha1su0q_u32(m1, m2, m3);
                e1 = vsha1h_u32(vgetq_lane_u32::<0>(abcd));
                abcd = vsha1mq_u32(abcd, e0, t0);
                t0 = vaddq_u32(m0, vdupq_n_u32(K[3]));
                m1 = vsha1su1q_u32(m1, m0);
                m2 = vsha1su0q_u32(m2, m3, m0);
                e0 = vsha1h_u32(vgetq_lane_u32::<0>(abcd));
                abcd = vsha1pq_u32(abcd, e1, t1);
                t1 = vaddq_u32(m1, vdupq_n_u32(K[3]));
                m2 = vsha1su1q_u32(m2, m1);
                m3 = vsha1su0q_u32(m3, m0, m1);
                e1 = vsha1h_u32(vgetq_lane_u32::<0>(abcd));
                abcd = vsha1pq_u32(abcd, e0, t0);
                t0 = vaddq_u32(m2, vdupq_n_u32(K[3]));
                m3 = vsha1su1q_u32(m3, m2);
                e0 = vsha1h_u32(vgetq_lane_u32::<0>(abcd));
                abcd = vsha1pq_u32(abcd, e1, t1);
                t1 = vaddq_u32(m3, vdupq_n_u32(K[3]));
                e1 = vsha1h_u32(vgetq_lane_u32::<0>(abcd));
                abcd = vsha1pq_u32(abcd, e0, t0);
                e0 = vsha1h_u32(vgetq_lane_u32::<0>(abcd));
                abcd = vsha1pq_u32(abcd, e1, t1);
                e0 = e0.wrapping_add(e_before);
                abcd = vaddq_u32(abcd, abcd_before);
            }};
        }
        for block in blocks {
            compress!(block);
        }
        for block in tail {
            compress!(block);
        }
        *state = [
            vgetq_lane_u32::<0>(abcd),
            vgetq_lane_u32::<1>(abcd),
            vgetq_lane_u32::<2>(abcd),
            vgetq_lane_u32::<3>(abcd),
            e0,
        ];
    }

    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    pub(super) fn sha1() -> Option<Sha1Kernel> {
        None
    }
}

/// The last bytes (`rest`, under a block) padded to one or two whole
/// blocks: a 1 bit, zeros, and the message length in bits (little-endian
/// for MD5, big-endian for SHA-1). Also how many blocks that is.
fn last_blocks(rest: &[u8], len: usize, big_endian: bool) -> ([u8; 128], usize) {
    let mut tail = [0u8; 128];
    tail[..rest.len()].copy_from_slice(rest);
    tail[rest.len()] = 0x80;
    let n = if rest.len() < 56 { 1 } else { 2 };
    let bits = (len as u64).wrapping_mul(8);
    tail[n * 64 - 8..n * 64].copy_from_slice(&if big_endian {
        bits.to_be_bytes()
    } else {
        bits.to_le_bytes()
    });
    (tail, n)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    #[test]
    fn md5_test_suite() {
        // RFC 1321 §A.5.
        for (input, digest) in [
            ("", "d41d8cd98f00b204e9800998ecf8427e"),
            ("a", "0cc175b9c0f1b6a831c399e269772661"),
            ("abc", "900150983cd24fb0d6963f7d28e17f72"),
            ("message digest", "f96b697d7cb7938d525a2f31aaf161d0"),
            (
                "abcdefghijklmnopqrstuvwxyz",
                "c3fcd3d76192e4007dfb496cca67e13b",
            ),
            (
                "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789",
                "d174ab98d277d9f5a5611c2c9f419d9f",
            ),
            (
                "12345678901234567890123456789012345678901234567890123456789012345678901234567890",
                "57edf4a22be3c955ac49da2e2107b67a",
            ),
        ] {
            assert_eq!(hex(&md5(input.as_bytes())), digest, "{input}");
        }
    }

    #[test]
    fn sha1_test_vectors() {
        // FIPS 180 examples and lengths around the block boundary.
        for (input, digest) in [
            ("", "da39a3ee5e6b4b0d3255bfef95601890afd80709"),
            ("abc", "a9993e364706816aba3e25717850c26c9cd0d89d"),
            (
                "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
                "84983e441c3bd26ebaae4aa1f95129e5e54670f1",
            ),
            (
                "The quick brown fox jumps over the lazy dog",
                "2fd4e1c67a2d28fced849ee1bb76e7391b93eb12",
            ),
        ] {
            assert_eq!(hex(&sha1(input.as_bytes())), digest, "{input}");
        }
        let million = vec![b'a'; 1_000_000];
        assert_eq!(
            hex(&sha1(&million)),
            "34aa973cd4c4daa4f61eeb2bdbad27316534016f"
        );
        assert_eq!(hex(&md5(&million)), "7707d6ae4e027c70eea2a935c2296f21");
    }

    /// The CPU's SHA-1 instructions, where this CPU has them, compress
    /// any run of blocks as the portable rounds do.
    #[test]
    fn sha1_instructions_agree_with_the_portable_rounds() {
        let Some(kernel) = hw::sha1() else {
            return;
        };
        let data: Vec<u8> = (0..64 * 9u32).map(|i| (i * 131 + i / 7) as u8).collect();
        let blocks = data.as_chunks::<64>().0;
        for n in 0..=blocks.len() {
            let mut fast = [1, 0xffff_ffff, 0x8000_0000, 12345, 0xdead_beef];
            let mut portable = fast;
            let (body, tail) = blocks[..n].split_at(n / 2);
            kernel(&mut fast, body, tail);
            sha1_portable(&mut portable, body, tail);
            assert_eq!(fast, portable, "{n} blocks");
        }
    }

    /// Every length across the block and padding boundaries, and some of
    /// many blocks, against the RustCrypto `md-5` and `sha1` crates (their
    /// digests of each, chained, so one value checks them all); SHA-1 on
    /// the portable rounds and on the CPU's instructions where it has them.
    #[test]
    fn lengths_around_the_padding() {
        let chain = |digest: &dyn Fn(&[u8]) -> Vec<u8>, data: &[u8], lengths: &[usize]| {
            let chained: Vec<u8> = lengths.iter().flat_map(|&n| digest(&data[..n])).collect();
            hex(&digest(&chained))
        };
        let short: Vec<u8> = (0..300u32).map(|i| (i * 7 + 3) as u8).collect();
        let long: Vec<u8> = (0..70_000u32).map(|i| (i * 7 + 3) as u8).collect();
        let (all, many) = ((0..=300).collect::<Vec<_>>(), [1000, 4097, 65536, 65599]);
        let md5 = |d: &[u8]| md5(d).to_vec();
        assert_eq!(
            chain(&md5, &short, &all),
            "bbc8219ce2f09cb1b1235ce3b7ef018c"
        );
        assert_eq!(
            chain(&md5, &long, &many),
            "39cfdfa955f51e53c7caa52af0d787ac"
        );
        let kernels = [Some(sha1_portable as Sha1Kernel), hw::sha1()];
        for kernel in kernels.into_iter().flatten() {
            let sha1 = |d: &[u8]| sha1_with(kernel, d).to_vec();
            assert_eq!(
                chain(&sha1, &short, &all),
                "43debf5006166594c976375f1c06253e43d53ddf"
            );
            assert_eq!(
                chain(&sha1, &long, &many),
                "2589adcdf4b393cbe6d63c1f979a062ee926ccde"
            );
        }
    }
}
