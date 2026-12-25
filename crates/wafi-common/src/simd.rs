//! Which vector instructions byte-handling kernels may use: the
//! instruction-set levels the architectures define, detected once as they
//! define them (no CPU model or vendor is looked up), as in the guard
//! model's `cpu` module.
//!
//! | level | what it is |
//! | --- | --- |
//! | `x86-64-v4` | AVX-512 F, BW, CD, DQ, VL on top of v3 |
//! | `x86-64-v3` | AVX, AVX2, BMI1, BMI2, FMA, F16C, LZCNT, MOVBE on top of v2 |
//! | `x86-64-v2` | SSE3, SSSE3, SSE4.1, SSE4.2, POPCNT, CMPXCHG16B |
//! | `neon` | Armv8-A Advanced SIMD, in every 64-bit Arm CPU |
//! | `portable` | plain code, everywhere |
//!
//! `WAFI_SIMD` names a level to use instead (a lower one than the CPU has,
//! to compare or to test the plain code: `WAFI_SIMD=portable`; a higher
//! one is lowered to the CPU's). Kernels pick their path from [`level`]
//! once and keep it; extensions beyond a level (VBMI, SHA, CRC32, ...)
//! are checked with [`allows`] and the standard detection macros.

use std::sync::OnceLock;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Level {
    Portable,
    Neon,
    X86V2,
    X86V3,
    X86V4,
}

impl Level {
    pub fn name(self) -> &'static str {
        match self {
            Level::X86V4 => "x86-64-v4",
            Level::X86V3 => "x86-64-v3",
            Level::X86V2 => "x86-64-v2",
            Level::Neon => "neon",
            Level::Portable => "portable",
        }
    }

    pub fn from_name(name: &str) -> Option<Self> {
        [
            Level::X86V4,
            Level::X86V3,
            Level::X86V2,
            Level::Neon,
            Level::Portable,
        ]
        .into_iter()
        .find(|l| l.name() == name)
    }
}

/// The levels this CPU has, best first; `portable` is always last.
// (Pushes right after creation where the x86-64 detection is compiled out.)
#[cfg_attr(not(target_arch = "x86_64"), allow(clippy::vec_init_then_push))]
pub fn supported() -> &'static [Level] {
    static LEVELS: OnceLock<Vec<Level>> = OnceLock::new();
    LEVELS.get_or_init(|| {
        let mut levels = Vec::new();
        #[cfg(target_arch = "x86_64")]
        {
            use std::arch::is_x86_feature_detected as has;
            let v2 = has!("cmpxchg16b")
                && has!("popcnt")
                && has!("sse3")
                && has!("sse4.1")
                && has!("sse4.2")
                && has!("ssse3");
            let v3 = v2
                && has!("avx")
                && has!("avx2")
                && has!("bmi1")
                && has!("bmi2")
                && has!("f16c")
                && has!("fma")
                && has!("lzcnt")
                && has!("movbe")
                && has!("xsave");
            let v4 = v3
                && has!("avx512f")
                && has!("avx512bw")
                && has!("avx512cd")
                && has!("avx512dq")
                && has!("avx512vl");
            levels.extend(
                [(v4, Level::X86V4), (v3, Level::X86V3), (v2, Level::X86V2)]
                    .into_iter()
                    .filter_map(|(has, level)| has.then_some(level)),
            );
        }
        #[cfg(target_arch = "aarch64")]
        levels.push(Level::Neon);
        levels.push(Level::Portable);
        levels
    })
}

/// The level kernels use: the CPU's best, or the one `WAFI_SIMD` names
/// (lowered to one the CPU has).
pub fn level() -> Level {
    static LEVEL: OnceLock<Level> = OnceLock::new();
    *LEVEL.get_or_init(|| {
        let levels = supported();
        let wanted = std::env::var("WAFI_SIMD").ok();
        match wanted.as_deref().and_then(Level::from_name) {
            Some(wanted) => *levels
                .iter()
                .find(|l| **l <= wanted)
                .unwrap_or(&Level::Portable),
            None => levels[0],
        }
    })
}

/// Whether kernels may use `at_least` (and, for extensions beyond it, what
/// the detection macros report): the level in use is at or above it, on
/// the same architecture.
pub fn allows(at_least: Level) -> bool {
    let level = level();
    match at_least {
        Level::Portable => true,
        Level::Neon => level == Level::Neon,
        _ => level != Level::Neon && level >= at_least,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn levels_end_portable_and_names_round_trip() {
        assert_eq!(supported().last(), Some(&Level::Portable));
        assert!(supported().contains(&level()));
        for l in supported() {
            assert_eq!(Level::from_name(l.name()), Some(*l));
        }
        assert!(allows(Level::Portable));
    }
}
