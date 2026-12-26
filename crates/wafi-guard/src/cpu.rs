//! Which kernels this CPU runs: the instruction-set levels the
//! architectures define, detected as they define them, and, where a CPU has
//! more than one, the fastest of them on this very CPU, measured once.
//!
//! | level | what it is | kernels |
//! | --- | --- | --- |
//! | `x86-64-v4` | x86-64 psABI level 4: AVX-512 F, BW, CD, DQ, VL on top of v3 | 512-bit |
//! | `x86-64-v3` | level 3: AVX, AVX2, FMA, F16C, BMI1, BMI2, LZCNT, MOVBE, XSAVE on top of v2 | 256-bit |
//! | `neon` | Armv8-A Advanced SIMD, in every 64-bit Arm CPU | 128-bit |
//! | `portable` | anything else | plain code |
//!
//! A level being there does not make it the fastest: some CPUs run 512-bit
//! instructions as two 256-bit halves, others lower their clock for them.
//! So the levels a CPU has are timed on the model's own operations (weight
//! products, attention products), for a short text and a long one, and
//! the fastest for each is kept: weight products of a short text run on
//! the short text's winner (the weights' layout is the same on every
//! level), everything else on the long one's. No CPU model or vendor is
//! looked up. `WAFI_GUARD_ISA` names a level instead (a lower one than the
//! CPU has, to compare; never a higher one).
//!
//! Two ways of multiplying f16 weights are measured the same way, for a
//! short text and a long one: widening the weights a block at a time
//! rather than as they are read, and, where the CPU has bf16 instructions
//! (AMX, Arm's BF16), bf16x3 (see [`crate::packed`]; within 2⁻¹⁶ of the f32
//! products). `WAFI_GUARD_WIDEN` and `WAFI_GUARD_BF16X3` (on, off) decide
//! instead.
//!
//! Weights held in bf16 or int8 ([`Precision`], opt-in: they change
//! verdicts near the threshold) are multiplied by the instructions for
//! those types ([`Dot`]): AMX tiles, AVX-512 BF16 or VNNI, Arm's BF16 and
//! I8MM matrix multiply-accumulates. Where a CPU has more than one (AMX
//! CPUs have AVX-512 too), they are timed in the same way.
//! `WAFI_GUARD_DOT` names one instead; `WAFI_GUARD_PRECISION` overrides
//! the precision a model is loaded with (to test every path).

use std::sync::OnceLock;
use std::time::Instant;

use crate::packed::Precision;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Isa {
    X86V4,
    X86V3,
    Neon,
    Portable,
}

impl Isa {
    pub fn name(self) -> &'static str {
        match self {
            Isa::X86V4 => "x86-64-v4",
            Isa::X86V3 => "x86-64-v3",
            Isa::Neon => "neon",
            Isa::Portable => "portable",
        }
    }

    /// A level's name (the older `avx512` and `avx2` too).
    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "x86-64-v4" | "avx512" => Some(Isa::X86V4),
            "x86-64-v3" | "avx2" => Some(Isa::X86V3),
            "neon" => Some(Isa::Neon),
            "portable" => Some(Isa::Portable),
            _ => None,
        }
    }
}

/// The levels this CPU has, best first; `portable` is always last.
// (Pushes right after creation where the x86-64 detection is compiled out.)
#[cfg_attr(not(target_arch = "x86_64"), allow(clippy::vec_init_then_push))]
pub fn supported() -> &'static [Isa] {
    static LEVELS: OnceLock<Vec<Isa>> = OnceLock::new();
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
            if v4 {
                levels.push(Isa::X86V4);
            }
            if v3 {
                levels.push(Isa::X86V3);
            }
        }
        #[cfg(target_arch = "aarch64")]
        levels.push(Isa::Neon);
        levels.push(Isa::Portable);
        levels
    })
}

/// Instructions that multiply bf16 or 8-bit integer values into f32 or
/// 32-bit integer sums, for weights held in those types.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Dot {
    /// Intel AMX tiles: `tdpbf16ps` (AMX-BF16), `tdpbusd` (AMX-INT8).
    Amx,
    /// AVX-512 BF16 `vdpbf16ps`, AVX-512 VNNI `vpdpbusd`.
    Avx512,
    /// Arm BF16 `bfmmla`, I8MM `usmmla`: 2 × 2 blocks of products.
    Mmla,
    /// Arm dot products `sdot` (Armv8.2 DotProd; int8 only), in CPUs
    /// without I8MM such as Neoverse N1.
    Sdot,
}

impl Dot {
    pub fn name(self) -> &'static str {
        match self {
            Dot::Amx => "amx",
            Dot::Avx512 => "avx512",
            Dot::Mmla => "mmla",
            Dot::Sdot => "sdot",
        }
    }

    pub fn from_name(name: &str) -> Option<Self> {
        [Dot::Amx, Dot::Avx512, Dot::Mmla, Dot::Sdot]
            .into_iter()
            .find(|d| d.name() == name)
    }
}

/// The instructions this CPU has for weights in `precision` (bf16 or
/// int8; none for the others), the likely fastest first.
pub fn dots(precision: Precision) -> &'static [Dot] {
    static DOTS: OnceLock<[Vec<Dot>; 2]> = OnceLock::new();
    let [bf16, int8] = DOTS.get_or_init(|| {
        let (mut bf16, mut int8) = (Vec::new(), Vec::new());
        #[cfg(target_arch = "x86_64")]
        {
            use std::arch::is_x86_feature_detected as has;
            let amx = amx();
            let v4 = supported().contains(&Isa::X86V4);
            if amx.bf16 {
                bf16.push(Dot::Amx);
            }
            if v4 && has!("avx512bf16") {
                bf16.push(Dot::Avx512);
            }
            if amx.int8 {
                int8.push(Dot::Amx);
            }
            if v4 && has!("avx512vnni") {
                int8.push(Dot::Avx512);
            }
        }
        #[cfg(target_arch = "aarch64")]
        {
            use std::arch::is_aarch64_feature_detected as has;
            if has!("bf16") {
                bf16.push(Dot::Mmla);
            }
            // Only one of the two: their layouts differ (4 or 8 inputs of a
            // column together), and the weights are packed for the first.
            // `usmmla` does twice the work of `sdot` per instruction.
            if has!("i8mm") {
                int8.push(Dot::Mmla);
            } else if has!("dotprod") {
                int8.push(Dot::Sdot);
            }
        }
        [bf16, int8]
    });
    match precision {
        Precision::Bf16 => bf16,
        Precision::Int8 => int8,
        Precision::F32 | Precision::F16 => &[],
    }
}

/// What AMX this CPU has and Linux lets this process use.
#[cfg(target_arch = "x86_64")]
#[derive(Clone, Copy, Default)]
struct Amx {
    bf16: bool,
    int8: bool,
}

/// AMX, as CPUID reports it, if the operating system manages the tile
/// state (XCR0 bits 17 and 18) and Linux grants this process its use
/// (`arch_prctl(ARCH_REQ_XCOMP_PERM, XFEATURE_XTILEDATA)`, which every
/// process must ask for before its first tile instruction). The standard
/// library has neither AMX detection nor intrinsics yet (both unstable).
#[cfg(target_arch = "x86_64")]
fn amx() -> Amx {
    static AMX: OnceLock<Amx> = OnceLock::new();
    *AMX.get_or_init(|| {
        use std::arch::x86_64::{__cpuid, __cpuid_count, _xgetbv};
        // Leaf 7 only where leaf 0 reports it.
        let leaf7 = (__cpuid(0).eax >= 7).then(|| __cpuid_count(7, 0));
        let Some(leaf7) = leaf7 else {
            return Amx::default();
        };
        let bit = |n: u32| leaf7.edx & (1 << n) != 0;
        let (bf16, tile, int8) = (bit(22), bit(24), bit(25));
        // CPUID leaf 1 ECX bit 27 (OSXSAVE): XGETBV is usable.
        let osxsave = __cpuid(1).ecx & (1 << 27) != 0;
        if !tile || !osxsave || !std::arch::is_x86_feature_detected!("xsave") {
            return Amx::default();
        }
        // SAFETY: the OS enabled XSAVE (OSXSAVE), so XGETBV(0) is usable.
        let xcr0 = unsafe { _xgetbv(0) };
        if xcr0 & (0b11 << 17) != 0b11 << 17 || !request_tile_data() {
            return Amx::default();
        }
        Amx { bf16, int8 }
    })
}

/// Ask Linux for the tile data state (`arch_prctl(ARCH_REQ_XCOMP_PERM,
/// XFEATURE_XTILEDATA)`); granted to the whole process.
#[cfg(all(target_arch = "x86_64", target_os = "linux"))]
fn request_tile_data() -> bool {
    const SYS_ARCH_PRCTL: usize = 158;
    const ARCH_REQ_XCOMP_PERM: usize = 0x1023;
    const XFEATURE_XTILEDATA: usize = 18;
    let ret: isize;
    // SAFETY: the arch_prctl system call with a request that only changes
    // which state components this process may use; `syscall` clobbers rcx
    // and r11 and touches no memory of ours.
    unsafe {
        std::arch::asm!(
            "syscall",
            inlateout("rax") SYS_ARCH_PRCTL as isize => ret,
            in("rdi") ARCH_REQ_XCOMP_PERM,
            in("rsi") XFEATURE_XTILEDATA,
            lateout("rcx") _,
            lateout("r11") _,
            options(nostack),
        );
    }
    ret == 0
}

/// Elsewhere tile data is not requested, so AMX is not used.
#[cfg(all(target_arch = "x86_64", not(target_os = "linux")))]
fn request_tile_data() -> bool {
    false
}

/// The precision a model is loaded with: `requested`, unless
/// `WAFI_GUARD_PRECISION` names another (f32, f16, bf16, int8), to run
/// every path's tests on one CPU.
pub fn precision(requested: Precision) -> Precision {
    std::env::var("WAFI_GUARD_PRECISION")
        .ok()
        .and_then(|p| p.parse().ok())
        .unwrap_or(requested)
}

/// The instructions for products of `rows` rows with weights in
/// `precision`, if the CPU has any: the fastest of them for a short or a
/// long text, measured once per precision, or the one `WAFI_GUARD_DOT`
/// names.
pub fn dot_for(precision: Precision, rows: usize) -> Option<Dot> {
    let choice = dot_plan(precision)?;
    Some(if rows <= SHORT_ROWS {
        choice.short
    } else {
        choice.long
    })
}

/// How the instructions for a precision were chosen.
#[derive(Clone, Debug)]
pub struct DotChoice {
    pub long: Dot,
    /// For products of at most [`SHORT_ROWS`] rows.
    pub short: Dot,
    /// "only", "WAFI_GUARD_DOT" or "measured".
    pub by: &'static str,
    /// For "measured": each one's time for a short and a long text's
    /// sample work, in ms.
    pub timings: Vec<(Dot, f64, f64)>,
}

impl std::fmt::Display for DotChoice {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.long.name())?;
        if self.short != self.long {
            write!(f, ", {} for short texts", self.short.name())?;
        }
        write!(f, " ({}", self.by)?;
        for (dot, short, long) in &self.timings {
            write!(f, "; {} {short:.2}/{long:.2} ms", dot.name())?;
        }
        write!(f, ")")
    }
}

static DOT_CHOICES: [OnceLock<Option<DotChoice>>; 2] = [OnceLock::new(), OnceLock::new()];

/// The slot of a reduced precision in [`DOT_CHOICES`].
fn dot_slot(precision: Precision) -> Option<usize> {
    match precision {
        Precision::Bf16 => Some(0),
        Precision::Int8 => Some(1),
        Precision::F32 | Precision::F16 => None,
    }
}

/// The choice of instructions for weights in `precision` (none for f32 and
/// f16, or where the CPU has none), measured now if not yet.
pub fn dot_choice(precision: Precision) -> Option<&'static DotChoice> {
    DOT_CHOICES[dot_slot(precision)?]
        .get_or_init(|| choose_dot(precision))
        .as_ref()
}

/// The instructions in use for `precision`: the measured choice, or until
/// it is measured (see [`prepare`]) the CPU's first (they take the same
/// layout).
fn dot_plan(precision: Precision) -> Option<&'static DotChoice> {
    static DEFAULTS: [OnceLock<Option<DotChoice>>; 2] = [OnceLock::new(), OnceLock::new()];
    let slot = dot_slot(precision)?;
    if let Some(choice) = DOT_CHOICES[slot].get() {
        return choice.as_ref();
    }
    DEFAULTS[slot]
        .get_or_init(|| {
            dots(precision).first().map(|&dot| DotChoice {
                long: dot,
                short: dot,
                by: "default, not yet measured",
                timings: Vec::new(),
            })
        })
        .as_ref()
}

/// Measure how products with weights in `precision` run (f16 widening and
/// bf16x3; bf16 or int8 instructions), as a model loads: in a background
/// thread, while texts are scored with a default plan, so loading takes no
/// longer than without these measurements; or, with
/// `WAFI_GUARD_CALIBRATE=wait` (tests, benchmarks), before returning.
pub fn prepare(precision: Precision) {
    let measure = move || {
        match precision {
            Precision::F16 => {
                f16_choice();
            }
            Precision::Bf16 | Precision::Int8 => {
                dot_choice(precision);
            }
            Precision::F32 => return,
        }
        tracing::info!("prompt-injection model: measured: {}", plan(precision));
    };
    static STARTED: [std::sync::Once; 4] = [const { std::sync::Once::new() }; 4];
    if std::env::var("WAFI_GUARD_CALIBRATE").as_deref() == Ok("wait") {
        return STARTED[precision as usize].call_once(measure);
    }
    STARTED[precision as usize].call_once(|| {
        let spawned = std::thread::Builder::new()
            .name("wafi-guard-calibrate".into())
            .spawn(measure);
        // Without a thread, the default plan stays (and is still right).
        drop(spawned);
    });
}

fn choose_dot(precision: Precision) -> Option<DotChoice> {
    let dots = dots(precision);
    let only = |dot: Dot, by| DotChoice {
        long: dot,
        short: dot,
        by,
        timings: Vec::new(),
    };
    if let Some(wanted) = std::env::var("WAFI_GUARD_DOT")
        .ok()
        .as_deref()
        .and_then(Dot::from_name)
        && dots.contains(&wanted)
    {
        return Some(only(wanted, "WAFI_GUARD_DOT"));
    }
    match dots {
        [] => return None,
        [dot] => return Some(only(*dot, "only")),
        _ => {}
    }
    let mut timings: Vec<(Dot, f64, f64)> = dots
        .iter()
        .map(|dot| (*dot, f64::INFINITY, f64::INFINITY))
        .collect();
    for _ in 0..3 {
        for t in &mut timings {
            t.1 = t.1.min(sample_weights(Weights::Dot(precision, t.0), 16));
            t.2 = t.2.min(sample_weights(Weights::Dot(precision, t.0), 96));
        }
    }
    let best = |time: fn(&(Dot, f64, f64)) -> f64| {
        timings
            .iter()
            .min_by(|a, b| time(a).total_cmp(&time(b)))
            .map_or(dots[0], |t| t.0)
    };
    Some(DotChoice {
        long: best(|t| t.2),
        short: best(|t| t.1),
        by: "measured",
        timings,
    })
}

/// The level-1 data cache, in bytes, as the operating system reports it
/// (Linux: sysfs); 32 KiB, the most common size, where it does not.
pub fn l1_data_bytes() -> usize {
    static SIZE: OnceLock<usize> = OnceLock::new();
    *SIZE.get_or_init(|| {
        cache_bytes("1", "Data")
            .filter(|s| (8 << 10..=1 << 20).contains(s))
            .unwrap_or(32 << 10)
    })
}

/// The level-2 cache of a core, in bytes, as for [`l1_data_bytes`]; 256
/// KiB, the smallest of current x86-64 and Arm server cores, where the
/// system does not say.
pub fn l2_bytes() -> usize {
    static SIZE: OnceLock<usize> = OnceLock::new();
    *SIZE.get_or_init(|| {
        cache_bytes("2", "Unified")
            .filter(|s| (64 << 10..=64 << 20).contains(s))
            .unwrap_or(256 << 10)
    })
}

/// The size of cpu0's cache of a level and type (sysfs).
fn cache_bytes(level: &str, kind: &str) -> Option<usize> {
    (0..8).find_map(|index| {
        let dir = format!("/sys/devices/system/cpu/cpu0/cache/index{index}");
        let field = |name: &str| std::fs::read_to_string(format!("{dir}/{name}")).ok();
        if field("level")?.trim() != level || field("type")?.trim() != kind {
            return None;
        }
        let size = field("size")?;
        let size = size.trim();
        match (size.strip_suffix('K'), size.strip_suffix('M')) {
            (Some(kib), _) => kib.parse::<usize>().ok().map(|k| k << 10),
            (_, Some(mib)) => mib.parse::<usize>().ok().map(|m| m << 20),
            _ => size.parse().ok(),
        }
    })
}

/// Rows (tokens) up to which a product is a short text's.
pub const SHORT_ROWS: usize = 48;

/// How the levels in use were chosen.
#[derive(Clone, Debug)]
pub struct Choice {
    /// The level of everything but a short text's weight products.
    pub isa: Isa,
    /// The level of weight products of at most [`SHORT_ROWS`] rows.
    pub short: Isa,
    /// "only", "WAFI_GUARD_ISA" or "measured".
    pub by: &'static str,
    /// For "measured": each level's time for the sample work of a short
    /// text and of a long one, in ms.
    pub timings: Vec<(Isa, f64, f64)>,
}

/// How products with f16 weights run, chosen the first time they are
/// needed (when a model with f16 weights loads).
#[derive(Clone, Debug)]
pub struct F16Choice {
    /// Whether they widen the weights a block at a time (rather than as
    /// they are read), for a short text's rows and a long one's: measured,
    /// as the cost of the conversions varies between CPUs.
    pub widen: (bool, bool),
    /// The weight products' times widening and not, for a short text and a
    /// long one, in ms (infinite where not measured).
    pub widen_timings: [(f64, f64); 2],
    /// Whether f16 weight products run as bf16x3 (three bf16 products;
    /// [`bf16x3_available`]), for a short text's rows and a long one's.
    pub bf16x3: (bool, bool),
    /// How that was chosen: "unavailable", "WAFI_GUARD_BF16X3", or the
    /// weight products' times (bf16x3, the level's) for a short text and a
    /// long one, in ms.
    pub bf16x3_by: Bf16x3By,
}

/// How [`F16Choice::bf16x3`] was chosen.
#[derive(Clone, Debug)]
pub enum Bf16x3By {
    Unavailable,
    Named,
    /// (bf16x3, level) for a short text, then for a long one.
    Measured([(f64, f64); 2]),
}

impl std::fmt::Display for Choice {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.isa.name())?;
        if self.short != self.isa {
            write!(f, ", {} for short texts", self.short.name())?;
        }
        write!(f, " ({}", self.by)?;
        for (isa, short, long) in &self.timings {
            write!(f, "; {} {short:.2}/{long:.2} ms", isa.name())?;
        }
        write!(
            f,
            "; attention tiles {})",
            crate::attention::tile_name(self.isa)
        )
    }
}

impl std::fmt::Display for F16Choice {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let texts = |(short, long)| match (short, long) {
            (false, false) => "no",
            (true, true) => "all",
            (true, false) => "short",
            (false, true) => "long",
        };
        write!(f, "widened by blocks for {} texts", texts(self.widen))?;
        let [(s1, s0), (l1, l0)] = self.widen_timings;
        if s1.is_finite() {
            write!(f, " ({s1:.2}/{l1:.2} ms, not {s0:.2}/{l0:.2})")?;
        }
        if self.bf16x3 == (false, false) && !matches!(self.bf16x3_by, Bf16x3By::Measured(_)) {
            return Ok(());
        }
        write!(f, "; bf16x3 for {} texts", texts(self.bf16x3))?;
        match &self.bf16x3_by {
            Bf16x3By::Measured([(s3, sl), (l3, ll)]) => {
                write!(f, " ({s3:.2}/{l3:.2} ms, f32 kernels {sl:.2}/{ll:.2})")
            }
            _ => write!(f, " (WAFI_GUARD_BF16X3)"),
        }
    }
}

/// Whether this CPU can multiply f16 weights as three bf16 products
/// ([`crate::packed`]): with AMX-BF16 and AVX-512 BF16 (for the
/// conversions), or Arm's BF16.
pub fn bf16x3_available() -> bool {
    let dots = dots(Precision::Bf16);
    (dots.contains(&Dot::Amx) && dots.contains(&Dot::Avx512)) || dots.contains(&Dot::Mmla)
}

/// How products with weights in `precision` run now, in a line: the
/// measured choice, or the default plan while it is being measured.
pub fn plan(precision: Precision) -> String {
    match precision {
        Precision::F32 => "f32 products".into(),
        Precision::F16 => match f16_chosen() {
            Some(choice) => format!("f16 weights {choice}"),
            None => format!(
                "f16 weights {} (default while measuring)",
                if f16_plan().widen.1 {
                    "widened by blocks"
                } else {
                    "widened as read"
                }
            ),
        },
        Precision::Bf16 | Precision::Int8 => {
            let slot = dot_slot(precision).expect("a reduced precision");
            match (DOT_CHOICES[slot].get(), dot_plan(precision)) {
                (Some(Some(choice)), _) => format!("{} products: {choice}", precision.name()),
                (_, Some(plan)) => format!("{} products: {plan}", precision.name()),
                _ => format!("{} products: none", precision.name()),
            }
        }
    }
}

/// Whether products of `rows` rows with f16 weights widen them a block at
/// a time.
pub fn widen_for(rows: usize) -> bool {
    let choice = f16_plan();
    if rows <= SHORT_ROWS {
        choice.widen.0
    } else {
        choice.widen.1
    }
}

/// Whether products of `rows` rows with f16 weights run as three bf16
/// products.
pub fn bf16x3_for(rows: usize) -> bool {
    let choice = f16_plan();
    if rows <= SHORT_ROWS {
        choice.bf16x3.0
    } else {
        choice.bf16x3.1
    }
}

/// The level the kernels use.
pub fn isa() -> Isa {
    choice().isa
}

/// The level for weight products of `rows` rows.
pub fn isa_for(rows: usize) -> Isa {
    let choice = choice();
    if rows <= SHORT_ROWS {
        choice.short
    } else {
        choice.isa
    }
}

pub fn choice() -> &'static Choice {
    static CHOICE: OnceLock<Choice> = OnceLock::new();
    CHOICE.get_or_init(choose)
}

static F16_CHOICE: OnceLock<F16Choice> = OnceLock::new();

/// How products with f16 weights run (chosen now if not yet).
pub fn f16_choice() -> &'static F16Choice {
    F16_CHOICE.get_or_init(choose_f16)
}

/// How products with f16 weights run, if that has been chosen.
pub fn f16_chosen() -> Option<&'static F16Choice> {
    F16_CHOICE.get()
}

/// How products with f16 weights run now: as measured, or until then (see
/// [`prepare`]) as the old kernels did, except that Arm CPUs and the
/// portable kernels widen the weights by blocks (25–35 % faster on
/// Neoverse N1, N2 and V3 in every measurement, and bit-identical).
fn f16_plan() -> &'static F16Choice {
    static DEFAULT: OnceLock<F16Choice> = OnceLock::new();
    F16_CHOICE.get().unwrap_or_else(|| {
        DEFAULT.get_or_init(|| {
            // (And the portable kernels, whose conversions are plain code.)
            let widen = cfg!(target_arch = "aarch64") || choice().isa == Isa::Portable;
            F16Choice {
                widen: (widen, widen),
                widen_timings: [(f64::INFINITY, f64::INFINITY); 2],
                bf16x3: (false, false),
                bf16x3_by: Bf16x3By::Named,
            }
        })
    })
}

fn choose() -> Choice {
    let (isa, short, by, timings) = choose_level();
    Choice {
        isa,
        short,
        by,
        timings,
    }
}

fn choose_f16() -> F16Choice {
    let &Choice { isa, short, by, .. } = choice();
    // Widening f16 weights by blocks, for a short text and a long one on
    // their levels, where it is faster.
    // (WAFI_GUARD_WIDEN, on or off, decides instead.)
    let mut widen_timings = [(f64::INFINITY, f64::INFINITY); 2];
    let widen = match std::env::var("WAFI_GUARD_WIDEN").as_deref() {
        Ok("on") => (true, true),
        Ok("off") => (false, false),
        _ => {
            for _ in 0..2 {
                for (t, (m, level)) in widen_timings.iter_mut().zip([(16, short), (96, isa)]) {
                    t.0 = t.0.min(sample_weights(Weights::Widen(level, true), m));
                    t.1 = t.1.min(sample_weights(Weights::Widen(level, false), m));
                }
            }
            // For a short text, only by a clear margin: there the sample
            // (weights evicted from cache) favours widening more than the
            // model's products do on some CPUs (measured: 11% faster in the
            // sample, 10% slower in the model on Emerald Rapids; 25% faster
            // in both on Neoverse N1 and N2).
            let [(s1, s0), (l1, l0)] = widen_timings;
            (s1 < 0.85 * s0, l1 < l0)
        }
    };
    // bf16x3 where it is faster than the level's own f16 products, for a
    // short text and a long one; or as WAFI_GUARD_BF16X3 says (on, off).
    // Not with a level named in WAFI_GUARD_ISA: that tests the level.
    let named = std::env::var("WAFI_GUARD_BF16X3").ok();
    let (bf16x3, bf16x3_by) = match named.as_deref() {
        _ if !bf16x3_available() => ((false, false), Bf16x3By::Unavailable),
        Some("on") => ((true, true), Bf16x3By::Named),
        Some("off") => ((false, false), Bf16x3By::Named),
        _ if by == "WAFI_GUARD_ISA" => ((false, false), Bf16x3By::Named),
        _ => {
            let mut t = [(f64::INFINITY, f64::INFINITY); 2];
            for _ in 0..2 {
                for (t, (m, level, widen)) in
                    t.iter_mut().zip([(16, short, widen.0), (96, isa, widen.1)])
                {
                    t.0 = t.0.min(sample_weights(Weights::Bf16x3, m));
                    t.1 = t.1.min(sample_weights(Weights::Widen(level, widen), m));
                }
            }
            ((t[0].0 < t[0].1, t[1].0 < t[1].1), Bf16x3By::Measured(t))
        }
    };
    F16Choice {
        widen,
        widen_timings,
        bf16x3,
        bf16x3_by,
    }
}

/// The levels for long and short texts' work, how they were chosen, and
/// the timings.
fn choose_level() -> (Isa, Isa, &'static str, Vec<(Isa, f64, f64)>) {
    let levels = supported();
    if let Some(wanted) = std::env::var("WAFI_GUARD_ISA")
        .ok()
        .as_deref()
        .and_then(Isa::from_name)
    {
        // The named level if the CPU has it, else the best it has below.
        let rank = |isa: Isa| levels.iter().position(|l| *l == isa);
        let isa = match rank(wanted) {
            Some(_) => wanted,
            None => *levels
                .iter()
                .find(|l| {
                    let order = [Isa::X86V4, Isa::X86V3, Isa::Neon, Isa::Portable];
                    let at = |i: &Isa| order.iter().position(|o| o == i);
                    at(l) > at(&wanted)
                })
                .unwrap_or(&Isa::Portable),
        };
        return (isa, isa, "WAFI_GUARD_ISA", Vec::new());
    }
    let vector: Vec<Isa> = levels
        .iter()
        .copied()
        .filter(|l| *l != Isa::Portable)
        .collect();
    if vector.len() < 2 {
        let isa = vector.first().copied().unwrap_or(Isa::Portable);
        return (isa, isa, "only", Vec::new());
    }
    // Rounds over the levels in turn (so a slow moment of the machine falls
    // on all of them), each level's best kept, for a short text and a long.
    let mut timings: Vec<(Isa, f64, f64)> = vector
        .iter()
        .map(|isa| (*isa, f64::INFINITY, f64::INFINITY))
        .collect();
    for _ in 0..3 {
        for t in &mut timings {
            t.1 = t.1.min(sample(t.0, 16));
            t.2 = t.2.min(sample(t.0, 96));
        }
    }
    let best = |time: fn(&(Isa, f64, f64)) -> f64| {
        timings
            .iter()
            .min_by(|a, b| time(a).total_cmp(&time(b)))
            .map_or(vector[0], |t| t.0)
    };
    (best(|t| t.2), best(|t| t.1), "measured", timings)
}

/// Whose weight products a sample times.
#[derive(Clone, Copy)]
enum Weights {
    /// A level's, half with f32 weights and half with f16 (the gateway's;
    /// on some CPUs one level is the faster for one and not the other).
    Level(Isa),
    /// A level's with f16 weights, widened by blocks or not.
    Widen(Isa, bool),
    /// Reduced-precision instructions', with weights in that precision.
    Dot(Precision, Dot),
    /// f16 weights as bf16x3.
    Bf16x3,
}

/// One encoder layer's worth of the model's work for a text of `m`
/// tokens, in ms (best of a few runs): weight products (f16 weights, as
/// the gateway runs them) and the attention products of its heads.
fn sample(isa: Isa, m: usize) -> f64 {
    sample_weights(Weights::Level(isa), m) + sample_attention(isa, m)
}

/// An encoder layer's weight products for `m` tokens, in ms (best of 2
/// runs; callers take rounds of these, interleaved with what they compare).
fn sample_weights(weights: Weights, m: usize) -> f64 {
    const H: usize = 768;
    let w: Vec<f32> = (0..H * H)
        .map(|i| ((i % 97) as f32 - 48.0) * 1e-3)
        .collect();
    use crate::packed::Packed;
    // A product's weights, by turns.
    let packed: Vec<Packed> = match weights {
        Weights::Level(isa) => [Precision::F32, Precision::F16]
            .map(|p| Packed::for_isa(&w, H, H, p, isa).widening(false))
            .into(),
        Weights::Widen(isa, on) => {
            vec![Packed::for_isa(&w, H, H, Precision::F16, isa).widening(on)]
        }
        Weights::Dot(precision, dot) => vec![Packed::for_dot(&w, H, H, precision, dot)],
        Weights::Bf16x3 => vec![Packed::for_bf16x3(&w, H, H)],
    };
    let x: Vec<f32> = (0..m * H)
        .map(|i| ((i % 89) as f32 - 44.0) * 1e-2)
        .collect();
    let mut out = vec![0.0f32; m * H];
    let mut best = f64::INFINITY;
    for _ in 0..2 {
        let mut t = Instant::now();
        let mut elapsed = std::time::Duration::ZERO;
        // A layer has 12·H² weights (attention 4·H², feed-forward 8·H²).
        // A short text's products read them from memory (the model's do not
        // fit in cache, and few rows use each), so they are evicted first,
        // outside the time.
        for i in 0..12 {
            let packed = &packed[i % packed.len()];
            if m <= SHORT_ROWS {
                elapsed += t.elapsed();
                packed.evict();
                t = Instant::now();
            }
            packed.matmul_add(&mut out, &x, H, m, 1);
        }
        elapsed += t.elapsed();
        best = best.min(elapsed.as_secs_f64() * 1000.0);
    }
    std::hint::black_box(&out);
    best
}

/// An encoder layer's attention products for `m` tokens on `isa`: 12
/// heads, each with q·kᵀ, two positional products and p·v; in ms (best of
/// a few runs).
fn sample_attention(isa: Isa, m: usize) -> f64 {
    const D: usize = 64;
    let q: Vec<f32> = (0..m * D)
        .map(|i| ((i % 83) as f32 - 41.0) * 1e-2)
        .collect();
    let mut scores = vec![0.0f32; m * m];
    let mut context = vec![0.0f32; m * D];
    let mut best = f64::INFINITY;
    for _ in 0..5 {
        let t = Instant::now();
        for _ in 0..12 {
            for _ in 0..3 {
                crate::attention::product_t(isa, &mut scores, &q, D, &q, D, m, m, D, 0.125, false);
            }
            crate::attention::product(isa, &mut context, D, &scores, m, &q, D, m, D, m, 1.0, false);
        }
        best = best.min(t.elapsed().as_secs_f64() * 1000.0);
    }
    std::hint::black_box(&context);
    best
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn levels_are_named_and_ordered() {
        let levels = supported();
        assert_eq!(levels.last(), Some(&Isa::Portable));
        for isa in [Isa::X86V4, Isa::X86V3, Isa::Neon, Isa::Portable] {
            assert_eq!(Isa::from_name(isa.name()), Some(isa));
        }
        assert_eq!(Isa::from_name("avx512"), Some(Isa::X86V4));
        // Measuring picks one of the levels the CPU has.
        assert!(levels.contains(&choice().isa));
        assert!(sample(Isa::Portable, 16) > 0.0);
        let choice = choice();
        assert!(levels.contains(&choice.short));
        assert_eq!(isa_for(SHORT_ROWS + 1), choice.isa);
        assert_eq!(isa_for(1), choice.short);
        let f16 = f16_choice();
        assert!(bf16x3_available() || f16.bf16x3 == (false, false));
        assert_eq!(bf16x3_for(1), f16.bf16x3.0);
        assert_eq!(widen_for(SHORT_ROWS + 1), f16.widen.1);
        assert!(!choice.to_string().is_empty() && !f16.to_string().is_empty());
    }

    #[test]
    fn reduced_precision_instructions() {
        for (precision, has) in [
            (Precision::F32, false),
            (Precision::F16, false),
            (Precision::Bf16, true),
            (Precision::Int8, true),
        ] {
            let dots = dots(precision);
            assert!(has || dots.is_empty());
            for dot in [Dot::Amx, Dot::Avx512, Dot::Mmla, Dot::Sdot] {
                assert_eq!(Dot::from_name(dot.name()), Some(dot));
            }
            match dot_choice(precision) {
                Some(choice) => {
                    assert!(dots.contains(&choice.long) && dots.contains(&choice.short));
                    assert_eq!(dot_for(precision, 1), Some(choice.short));
                    assert!(!choice.to_string().is_empty());
                }
                None => assert!(dots.is_empty()),
            }
        }
        assert_eq!("bf16".parse::<Precision>().unwrap(), Precision::Bf16);
    }
}
