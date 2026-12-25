//! A document's lines and their indentation, found with vector compares
//! where the CPU has them as a baseline (SSE2 on x86-64, NEON on 64-bit
//! Arm): 64 bytes at a time, each turned into bit masks of its line breaks
//! and spaces. Elsewhere, or with `WAFI_SIMD=portable`, the lines are cut
//! one by one as `str::split` does; both give the same lines.

use std::sync::OnceLock;

/// Calls `line(start, end, indent)` for each line of `text`: where it
/// starts and ends (before its `\n`, and a `\r` before that), and how many
/// spaces it starts with.
pub(super) fn each(text: &str, line: impl FnMut(usize, usize, usize)) {
    if vectors() {
        each_masked(text.as_bytes(), line);
    } else {
        each_portable(text, line);
    }
}

/// Whether the vector kernel is used: where there is one, unless
/// `WAFI_SIMD=portable` says otherwise (decided once).
fn vectors() -> bool {
    static VECTORS: OnceLock<bool> = OnceLock::new();
    *VECTORS.get_or_init(|| {
        cfg!(any(target_arch = "x86_64", target_arch = "aarch64"))
            && std::env::var("WAFI_SIMD").map_or(true, |v| v != "portable")
    })
}

fn each_portable(text: &str, mut line: impl FnMut(usize, usize, usize)) {
    let mut start = 0;
    for raw in text.split('\n') {
        let end = start + raw.strip_suffix('\r').unwrap_or(raw).len();
        let indent = raw.bytes().take_while(|&b| b == b' ').count();
        line(start, end, indent.min(end - start));
        start += raw.len() + 1;
    }
}

fn each_masked(bytes: &[u8], mut line: impl FnMut(usize, usize, usize)) {
    let len = bytes.len();
    let mut start: usize = 0;
    // The current line's leading spaces so far, and whether they are all.
    let (mut spaces, mut counted) = (0, false);
    let mut block = 0;
    while block < len {
        let (breaks, space) = match bytes.get(block..block + 64) {
            Some(chunk) => masks(chunk.try_into().expect("64 bytes")),
            None => {
                let mut padded = [0; 64];
                padded[..len - block].copy_from_slice(&bytes[block..]);
                masks(&padded)
            }
        };
        // Spaces from bit `at` on, up to the block's end.
        let run = |at: usize| (!(space >> at)).trailing_zeros() as usize;
        if !counted {
            let at = start.saturating_sub(block);
            let n = run(at);
            spaces += n;
            counted = at + n < 64;
        }
        let mut rest = breaks;
        while rest != 0 {
            let at = rest.trailing_zeros() as usize;
            rest &= rest - 1;
            let mut end = block + at;
            if end > start && bytes[end - 1] == b'\r' {
                end -= 1;
            }
            line(start, end, spaces.min(end - start));
            start = block + at + 1;
            (spaces, counted) = (0, false);
            if at + 1 < 64 {
                let n = run(at + 1);
                spaces = n;
                counted = at + 1 + n < 64;
            }
        }
        block += 64;
    }
    let end = if len > start && bytes[len - 1] == b'\r' {
        len - 1
    } else {
        len
    };
    line(start, end, spaces.min(end - start));
}

/// Bit `i` of the first mask: byte `i` is `\n`; of the second: a space.
#[cfg(target_arch = "x86_64")]
fn masks(chunk: &[u8; 64]) -> (u64, u64) {
    use std::arch::x86_64::*;
    let (mut breaks, mut spaces) = (0u64, 0u64);
    for (i, part) in chunk.as_chunks::<16>().0.iter().enumerate() {
        // SAFETY: SSE2 is part of x86-64 (every x86-64 CPU has it), and the
        // load reads the 16 bytes of `part` (unaligned loads allowed).
        let (b, s) = unsafe {
            let v = _mm_loadu_si128(part.as_ptr().cast());
            (
                _mm_movemask_epi8(_mm_cmpeq_epi8(v, _mm_set1_epi8(b'\n' as i8))) as u16,
                _mm_movemask_epi8(_mm_cmpeq_epi8(v, _mm_set1_epi8(b' ' as i8))) as u16,
            )
        };
        breaks |= u64::from(b) << (16 * i);
        spaces |= u64::from(s) << (16 * i);
    }
    (breaks, spaces)
}

#[cfg(target_arch = "aarch64")]
fn masks(chunk: &[u8; 64]) -> (u64, u64) {
    use std::arch::aarch64::*;
    // SAFETY: NEON is part of AArch64 (every 64-bit Arm CPU has it); the
    // loads read the 64 bytes of `chunk`.
    unsafe {
        let bit = vld1q_u8([1, 2, 4, 8, 16, 32, 64, 128, 1, 2, 4, 8, 16, 32, 64, 128].as_ptr());
        let parts = [0, 16, 32, 48].map(|at| vld1q_u8(chunk[at..].as_ptr()));
        // Each byte that matches keeps its bit; pairwise sums then gather
        // the 64 bits in order.
        let mask = |want: u8| {
            let [a, b, c, d] = parts.map(|v| vandq_u8(vceqq_u8(v, vdupq_n_u8(want)), bit));
            let ab = vpaddq_u8(a, b);
            let cd = vpaddq_u8(c, d);
            let abcd = vpaddq_u8(ab, cd);
            let abcd = vpaddq_u8(abcd, abcd);
            vgetq_lane_u64::<0>(vreinterpretq_u64_u8(abcd))
        };
        (mask(b'\n'), mask(b' '))
    }
}

#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
fn masks(chunk: &[u8; 64]) -> (u64, u64) {
    let mut masks = (0u64, 0u64);
    for (i, &b) in chunk.iter().enumerate() {
        masks.0 |= u64::from(b == b'\n') << i;
        masks.1 |= u64::from(b == b' ') << i;
    }
    masks
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lines(text: &str, masked: bool) -> Vec<(usize, usize, usize)> {
        let mut out = Vec::new();
        let push = |s, e, i| out.push((s, e, i));
        if masked {
            each_masked(text.as_bytes(), push);
        } else {
            each_portable(text, push);
        }
        out
    }

    #[test]
    fn both_ways_find_the_same_lines() {
        let mut texts: Vec<String> = [
            "",
            "a",
            "\n",
            "\r\n",
            "  a\n    b: 1\r\n\n   \n\r",
            "x:\n  - y\n  - z",
        ]
        .map(String::from)
        .to_vec();
        // Lines and indents across 64-byte blocks, of every length.
        let mut seed = 0x9E37_79B9u32;
        for n in 0..400 {
            let mut text = String::new();
            for _ in 0..n {
                seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                text.push(match seed >> 28 {
                    0..=5 => ' ',
                    6 | 7 => '\n',
                    8 => '\r',
                    9 => 'é',
                    _ => 'k',
                });
            }
            texts.push(text);
        }
        texts.push(format!("{}x\n{}y", " ".repeat(130), " ".repeat(64)));
        for text in &texts {
            assert_eq!(lines(text, true), lines(text, false), "{text:?}");
        }
    }
}
