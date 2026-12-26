//! Metrics in the Prometheus text exposition format (version 0.0.4):
//! integer counters and gauges, histograms, labelled vectors of them, and
//! registries that render them. The output is byte for byte what the
//! `prometheus` crate (0.14) produced, which this replaces: families sorted
//! by name, each a `# HELP` and a `# TYPE` line then its samples sorted by
//! label values, labels in name order, values as Rust prints an `f64`
//! (`1`, `0.25`, `-3`), histograms as cumulative `_bucket{le=..}` samples
//! ending with `+Inf`, then `_sum` and `_count`. A vector with no children
//! renders nothing. Unlike the crate, label values are compared whole: it
//! hashed them joined without a separator, so `("ab", "c")` and
//! `("a", "bc")` were one child. A histogram vector with an `le` label is
//! refused when created rather than at its first child.
//!
//! Counters, gauges and histograms are atomics: updating one takes no lock.
//! Histograms count in stripes, one per group of threads, summed when read,
//! so that threads observing at once do not contend. A vector finds its
//! child by a fast (unkeyed) hash of its label values, then compares them
//! whole with a copy kept beside the child. Each thread recalls the
//! children it looked up lately (`RECENT`, 512 places by vector and hash),
//! so a lookup it made before takes no lock and writes nothing shared but
//! the child's reference count; other lookups read the vector's map under
//! its read lock (its write lock adds a child), and `reset` makes recalled
//! children stale by a generation number. Labels come from bounded sets,
//! so colliding hashes cost only time. Keep a child to update it in a loop.
//! Each child renders its labels once, when created.
//!
//! Limits: no float counters or gauges, summaries, constant labels,
//! timestamps or protobuf format (none is used). A histogram's `_sum` may
//! trail its counts by an observation being recorded during a scrape.

use std::cell::RefCell;
use std::collections::hash_map::Entry;
use std::collections::{BTreeMap, HashMap};
use std::fmt::Write as _;
use std::hash::{BuildHasherDefault, Hasher};
use std::sync::atomic::{
    AtomicI64, AtomicU64, AtomicUsize, Ordering::Acquire, Ordering::Relaxed, Ordering::Release,
};
use std::sync::{Arc, OnceLock, RwLock, RwLockReadGuard, RwLockWriteGuard};

/// Histogram buckets when none are given: response times in seconds.
pub const DEFAULT_BUCKETS: &[f64] = &[
    0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0,
];

/// An invalid metric, or a name registered twice.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Error(String);

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Error {}

type Result<T> = std::result::Result<T, Error>;

/// Name and help of a counter or gauge.
#[derive(Debug, Clone)]
pub struct Opts {
    name: String,
    help: String,
}

impl Opts {
    pub fn new(name: impl Into<String>, help: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            help: help.into(),
        }
    }
}

/// Name, help and bucket upper bounds of a histogram.
#[derive(Debug, Clone)]
pub struct HistogramOpts {
    name: String,
    help: String,
    buckets: Vec<f64>,
}

impl HistogramOpts {
    /// With the default buckets.
    pub fn new(name: impl Into<String>, help: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            help: help.into(),
            buckets: DEFAULT_BUCKETS.to_vec(),
        }
    }

    /// Increasing upper bounds; `+Inf` is implied (empty: the defaults).
    pub fn buckets(mut self, buckets: Vec<f64>) -> Self {
        self.buckets = buckets;
        self
    }
}

/// What a family is (name, help, labels), checked when it is created.
#[derive(Debug)]
pub struct Desc {
    name: String,
    help: String,
    kind: &'static str,
    labels: Vec<String>,
    /// Indices of `labels` in name order, the order they are rendered in.
    sorted: Vec<usize>,
    /// Histogram upper bounds, without `+Inf`.
    buckets: Vec<f64>,
    /// The bounds as rendered in `le` labels.
    bounds: Vec<String>,
}

fn ident(name: &str, colon: bool) -> bool {
    let head = |c: char| c.is_ascii_alphabetic() || c == '_' || (colon && c == ':');
    let mut chars = name.chars();
    chars.next().is_some_and(head) && chars.all(|c| head(c) || c.is_ascii_digit())
}

impl Desc {
    fn new(
        name: String,
        help: String,
        kind: &'static str,
        labels: &[&str],
        buckets: Vec<f64>,
    ) -> Result<Arc<Self>> {
        if help.is_empty() {
            return Err(Error(format!("{name}: empty help string")));
        }
        if !ident(&name, true) {
            return Err(Error(format!("'{name}' is not a valid metric name")));
        }
        for (i, label) in labels.iter().enumerate() {
            if !ident(label, false) {
                return Err(Error(format!("'{label}' is not a valid label name")));
            }
            if labels[..i].contains(label) {
                return Err(Error(format!("duplicate label name {label}")));
            }
            if kind == "histogram" && *label == "le" {
                return Err(Error(
                    "`le` is not allowed as label name in histograms".into(),
                ));
            }
        }
        let mut sorted: Vec<usize> = (0..labels.len()).collect();
        sorted.sort_by_key(|&i| labels[i]);
        Ok(Arc::new(Self {
            name,
            help,
            kind,
            labels: labels.iter().map(|l| l.to_string()).collect(),
            sorted,
            bounds: buckets.iter().map(f64::to_string).collect(),
            buckets,
        }))
    }

    fn header(&self, name: &str, out: &mut String) {
        out.push_str("# HELP ");
        out.push_str(name);
        out.push(' ');
        escape(&self.help, false, out);
        out.push_str("\n# TYPE ");
        out.push_str(name);
        out.push(' ');
        out.push_str(self.kind);
        out.push('\n');
    }
}

/// `\` and newline escaped, and `"` if `quote`.
fn escape(text: &str, quote: bool, out: &mut String) {
    for c in text.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '"' if quote => out.push_str("\\\""),
            c => out.push(c),
        }
    }
}

/// One line: `name[suffix]{labels[,le="extra"]} value`.
fn sample(
    out: &mut String,
    name: &str,
    suffix: &str,
    labels: &str,
    le: Option<&str>,
    value: Value,
) {
    out.push_str(name);
    out.push_str(suffix);
    match (labels.is_empty(), le) {
        (true, None) => {}
        (true, Some(le)) => {
            out.push_str("{le=\"");
            out.push_str(le);
            out.push_str("\"}");
        }
        (false, None) => {
            out.push('{');
            out.push_str(labels);
            out.push('}');
        }
        (false, Some(le)) => {
            out.push('{');
            out.push_str(labels);
            out.push_str(",le=\"");
            out.push_str(le);
            out.push_str("\"}");
        }
    }
    out.push(' ');
    value.write(out);
    out.push('\n');
}

/// A sample's value, printed as Rust prints it as an `f64`.
#[derive(Clone, Copy)]
enum Value {
    Int(i128),
    Float(f64),
}

impl Value {
    fn write(self, out: &mut String) {
        // An integer of at most 2^53 is exact as an `f64`, which prints
        // its digits (no shorter decimal rounds to it); larger ones print
        // rounded (`18446744073709552000`), as the `f64` does.
        const EXACT: i128 = 1 << 53;
        match self {
            Self::Int(v) if (-EXACT..=EXACT).contains(&v) => {
                let mut digits = [0u8; 20];
                let mut i = digits.len();
                let mut n = v.unsigned_abs() as u64;
                loop {
                    i -= 1;
                    digits[i] = b'0' + (n % 10) as u8;
                    n /= 10;
                    if n == 0 {
                        break;
                    }
                }
                if v < 0 {
                    out.push('-');
                }
                for &d in &digits[i..] {
                    out.push(d as char);
                }
            }
            Self::Int(v) => {
                let _ = write!(out, "{}", v as f64);
            }
            Self::Float(v) => {
                let _ = write!(out, "{v}");
            }
        }
    }
}

/// `name="value",...` in label name order, values escaped.
fn render_labels(desc: &Desc, values: &[String]) -> Box<str> {
    let mut out = String::new();
    for &i in &desc.sorted {
        if !out.is_empty() {
            out.push(',');
        }
        out.push_str(&desc.labels[i]);
        out.push_str("=\"");
        escape(&values[i], true, &mut out);
        out.push('"');
    }
    out.into()
}

/// A metric with its label values (in the order the labels were declared;
/// none for a metric outside a vector).
#[derive(Debug)]
struct Metric<V> {
    desc: Arc<Desc>,
    values: Box<[String]>,
    /// The values rendered (`render_labels`).
    labels: Box<str>,
    value: V,
}

impl<V> Metric<V> {
    fn new(desc: &Arc<Desc>, values: Box<[String]>, value: V) -> Arc<Self> {
        Arc::new(Self {
            desc: desc.clone(),
            labels: render_labels(desc, &values),
            values,
            value,
        })
    }
}

/// A counter of events.
#[derive(Debug, Clone)]
pub struct IntCounter(Arc<Metric<AtomicU64>>);

impl IntCounter {
    pub fn new(name: impl Into<String>, help: impl Into<String>) -> Result<Self> {
        let desc = Desc::new(name.into(), help.into(), "counter", &[], Vec::new())?;
        Ok(Self::child(&desc, Box::default()))
    }

    #[inline]
    pub fn inc(&self) {
        self.inc_by(1);
    }

    #[inline]
    pub fn inc_by(&self, n: u64) {
        self.0.value.fetch_add(n, Relaxed);
    }

    #[inline]
    pub fn get(&self) -> u64 {
        self.0.value.load(Relaxed)
    }
}

/// A value going up and down.
#[derive(Debug, Clone)]
pub struct IntGauge(Arc<Metric<AtomicI64>>);

impl IntGauge {
    pub fn new(name: impl Into<String>, help: impl Into<String>) -> Result<Self> {
        let desc = Desc::new(name.into(), help.into(), "gauge", &[], Vec::new())?;
        Ok(Self::child(&desc, Box::default()))
    }

    #[inline]
    pub fn set(&self, v: i64) {
        self.0.value.store(v, Relaxed);
    }

    #[inline]
    pub fn inc(&self) {
        self.add(1);
    }

    #[inline]
    pub fn dec(&self) {
        self.sub(1);
    }

    #[inline]
    pub fn add(&self, v: i64) {
        self.0.value.fetch_add(v, Relaxed);
    }

    #[inline]
    pub fn sub(&self, v: i64) {
        self.0.value.fetch_sub(v, Relaxed);
    }

    #[inline]
    pub fn get(&self) -> i64 {
        self.0.value.load(Relaxed)
    }
}

/// A histogram's counters, in stripes (one per group of threads), so that
/// threads observing at once do not contend; a stripe is whole cache
/// lines.
#[derive(Debug)]
struct Buckets {
    /// Per stripe: the count per upper bound (not cumulative), then of the
    /// observations above them all, then the bits of the `f64` sum.
    lines: Box<[Line]>,
    /// Words per stripe.
    stride: usize,
    /// Stripes (a power of two).
    stripes: usize,
    /// Counts per stripe.
    counts: usize,
}

/// One cache line (two, for the adjacent-line prefetcher) of counters.
#[derive(Debug, Default)]
#[repr(align(128))]
struct Line([AtomicU64; 16]);

impl Buckets {
    fn new(bounds: usize) -> Self {
        let counts = bounds + 1;
        let lines = (counts + 1).div_ceil(16);
        Self {
            lines: (0..stripe_count() * lines)
                .map(|_| Line::default())
                .collect(),
            stride: lines * 16,
            stripes: stripe_count(),
            counts,
        }
    }

    fn word(&self, i: usize) -> &AtomicU64 {
        &self.lines[i / 16].0[i % 16]
    }

    fn stripes(&self) -> impl Iterator<Item = usize> {
        (0..self.lines.len() * 16).step_by(self.stride)
    }

    /// The counts, summed over the stripes.
    fn counts(&self) -> Vec<u64> {
        let mut counts = vec![0; self.counts];
        for base in self.stripes() {
            for (i, c) in counts.iter_mut().enumerate() {
                *c += self.word(base + i).load(Relaxed);
            }
        }
        counts
    }

    fn sum(&self) -> f64 {
        let sum = |base| f64::from_bits(self.word(base + self.counts).load(Relaxed));
        self.stripes().map(sum).sum()
    }
}

/// Observations counted in buckets by upper bound.
#[derive(Debug, Clone)]
pub struct Histogram(Arc<Metric<Buckets>>);

impl Histogram {
    pub fn with_opts(opts: HistogramOpts) -> Result<Self> {
        let desc = histogram_desc(opts, &[])?;
        Ok(Self::child(&desc, Box::default()))
    }

    #[inline]
    pub fn observe(&self, v: f64) {
        let b = &self.0.value;
        let bounds = &self.0.desc.buckets;
        // The first bound at or above `v` (`+Inf`'s for NaN): the bounds
        // below it counted without branches.
        #[allow(clippy::neg_cmp_op_on_partial_ord)]
        let i = bounds.iter().filter(|b| !(v <= **b)).count();
        let base = stripe_of_thread(b.stripes) * b.stride;
        b.word(base + i).fetch_add(1, Relaxed);
        let sum = b.word(base + b.counts);
        let mut bits = sum.load(Relaxed);
        let add = |bits| (f64::from_bits(bits) + v).to_bits();
        while let Err(now) = sum.compare_exchange_weak(bits, add(bits), Relaxed, Relaxed) {
            bits = now;
        }
    }

    pub fn get_sample_count(&self) -> u64 {
        self.0.value.counts().iter().sum()
    }

    pub fn get_sample_sum(&self) -> f64 {
        self.0.value.sum()
    }

    /// Observations at or below each upper bound (`+Inf` excluded).
    pub fn cumulative_counts(&self) -> Vec<u64> {
        let mut counts = self.0.value.counts();
        counts.pop();
        counts
            .iter()
            .scan(0, |total, c| {
                *total += c;
                Some(*total)
            })
            .collect()
    }
}

fn histogram_desc(opts: HistogramOpts, labels: &[&str]) -> Result<Arc<Desc>> {
    let mut buckets = opts.buckets;
    if buckets.is_empty() {
        buckets = DEFAULT_BUCKETS.to_vec();
    }
    if let Some(w) = buckets.windows(2).find(|w| w[0] >= w[1]) {
        return Err(Error(format!(
            "histogram buckets must be in increasing order: {} >= {}",
            w[0], w[1]
        )));
    }
    if buckets.last() == Some(&f64::INFINITY) {
        buckets.pop();
    }
    Desc::new(opts.name, opts.help, "histogram", labels, buckets)
}

/// A metric of a vector (or alone).
pub trait Child: Clone + Send + Sync + 'static {
    #[doc(hidden)]
    fn child(desc: &Arc<Desc>, values: Box<[String]>) -> Self;
    #[doc(hidden)]
    fn values(&self) -> &[String];
    #[doc(hidden)]
    fn write(&self, name: &str, out: &mut String);
    #[doc(hidden)]
    fn erase(self) -> Erased;
    #[doc(hidden)]
    fn unerase(erased: &Erased) -> Option<&Self>;
}

/// A child of any kind.
#[doc(hidden)]
#[derive(Debug)]
pub enum Erased {
    Counter(IntCounter),
    Gauge(IntGauge),
    Histogram(Histogram),
}

macro_rules! erase {
    ($($ty:ty: $variant:ident),*) => {$(
        impl $ty {
            fn erased(self) -> Erased {
                Erased::$variant(self)
            }

            fn unerased(erased: &Erased) -> Option<&Self> {
                match erased {
                    Erased::$variant(child) => Some(child),
                    _ => None,
                }
            }
        }
    )*};
}

erase!(IntCounter: Counter, IntGauge: Gauge, Histogram: Histogram);

impl Child for IntCounter {
    fn erase(self) -> Erased {
        self.erased()
    }

    fn unerase(erased: &Erased) -> Option<&Self> {
        Self::unerased(erased)
    }

    fn child(desc: &Arc<Desc>, values: Box<[String]>) -> Self {
        Self(Metric::new(desc, values, AtomicU64::new(0)))
    }

    fn values(&self) -> &[String] {
        &self.0.values
    }

    fn write(&self, name: &str, out: &mut String) {
        let value = Value::Int(self.get().into());
        sample(out, name, "", &self.0.labels, None, value);
    }
}

impl Child for IntGauge {
    fn erase(self) -> Erased {
        self.erased()
    }

    fn unerase(erased: &Erased) -> Option<&Self> {
        Self::unerased(erased)
    }

    fn child(desc: &Arc<Desc>, values: Box<[String]>) -> Self {
        Self(Metric::new(desc, values, AtomicI64::new(0)))
    }

    fn values(&self) -> &[String] {
        &self.0.values
    }

    fn write(&self, name: &str, out: &mut String) {
        let value = Value::Int(self.get().into());
        sample(out, name, "", &self.0.labels, None, value);
    }
}

impl Child for Histogram {
    fn erase(self) -> Erased {
        self.erased()
    }

    fn unerase(erased: &Erased) -> Option<&Self> {
        Self::unerased(erased)
    }

    fn child(desc: &Arc<Desc>, values: Box<[String]>) -> Self {
        Self(Metric::new(desc, values, Buckets::new(desc.buckets.len())))
    }

    fn values(&self) -> &[String] {
        &self.0.values
    }

    fn write(&self, name: &str, out: &mut String) {
        let m = &self.0;
        let counts = m.value.counts();
        let labels = &m.labels;
        let mut total = 0;
        for (le, count) in m.desc.bounds.iter().zip(&counts) {
            total += count;
            let value = Value::Int(total.into());
            sample(out, name, "_bucket", labels, Some(le), value);
        }
        let count = Value::Int(counts.iter().sum::<u64>().into());
        sample(out, name, "_bucket", labels, Some("+Inf"), count);
        let sum = Value::Float(self.get_sample_sum());
        sample(out, name, "_sum", labels, None, sum);
        sample(out, name, "_count", labels, None, count);
    }
}

/// Metrics of one name told apart by label values.
#[derive(Debug, Clone)]
pub struct MetricVec<T> {
    desc: Arc<Desc>,
    shared: Arc<Shared<T>>,
}

#[derive(Debug)]
struct Shared<T> {
    /// Unique among vectors (`RECENT` tells them apart by it).
    id: u64,
    /// Of `reset`s: children recalled from before the last are stale.
    generation: AtomicU64,
    children: RwLock<Children<T>>,
}

/// A child a thread looked up lately.
struct Recent {
    vector: u64,
    generation: u64,
    key: Recalled,
    child: Erased,
}

/// A recalled child's key: in place when short (most are), so comparing
/// it follows no pointer.
enum Recalled {
    Inline(u8, [u8; 47]),
    Shared(Arc<[u8]>),
}

impl Recalled {
    fn new(key: Arc<[u8]>) -> Self {
        let mut inline = [0; 47];
        match inline.get_mut(..key.len()) {
            Some(at) => {
                at.copy_from_slice(&key);
                Recalled::Inline(key.len() as u8, inline)
            }
            None => Recalled::Shared(key),
        }
    }

    fn bytes(&self) -> &[u8] {
        match self {
            Recalled::Inline(len, bytes) => &bytes[..*len as usize],
            Recalled::Shared(key) => key,
        }
    }
}

/// How many children a thread recalls (a power of two): in pairs, each
/// pair the place its vector and label values hash to, holding the latest
/// two there (so two that share a place do not evict each other).
const RECALLED: usize = 512;

thread_local! {
    /// The children this thread looked up lately (allocated at its first
    /// lookup).
    static RECENT: RefCell<Vec<Option<Recent>>> = const { RefCell::new(Vec::new()) };
}

#[derive(Debug)]
struct Children<T> {
    /// The first child of each hash, with its key (`key`).
    by_hash: HashMap<u64, (Arc<[u8]>, T), BuildHasherDefault<Hashed>>,
    /// The children whose hash an earlier one has.
    collided: Vec<(Arc<[u8]>, T)>,
}

/// Label values as one string, each after its length (4 bytes): compared to the
/// values looked up without following pointers into the child.
fn key(values: &[impl AsRef<str>]) -> Arc<[u8]> {
    let mut key = Vec::new();
    for v in values {
        let v = v.as_ref().as_bytes();
        let len = u32::try_from(v.len()).expect("a label value under 4 GiB");
        key.extend_from_slice(&len.to_le_bytes());
        key.extend_from_slice(v);
    }
    key.into()
}

/// Whether `key` is that of `values`.
fn is_key(key: &[u8], values: &[impl AsRef<str>]) -> bool {
    let mut rest = key;
    for v in values {
        let v = v.as_ref().as_bytes();
        let Some((len, tail)) = rest.split_first_chunk::<4>() else {
            return false;
        };
        if u32::from_le_bytes(*len) as usize != v.len() {
            return false;
        }
        let Some((value, tail)) = tail.split_at_checked(v.len()) else {
            return false;
        };
        if !same_bytes(value, v) {
            return false;
        }
        rest = tail;
    }
    rest.is_empty()
}

impl<T: Child> Children<T> {
    fn find(&self, hash: u64, values: &[impl AsRef<str>]) -> Option<&(Arc<[u8]>, T)> {
        let found = self.by_hash.get(&hash)?;
        if is_key(&found.0, values) {
            return Some(found);
        }
        self.collided.iter().find(|(key, _)| is_key(key, values))
    }

    fn add(&mut self, hash: u64, key: Arc<[u8]>, child: T) {
        match self.by_hash.entry(hash) {
            Entry::Occupied(_) => self.collided.push((key, child)),
            Entry::Vacant(slot) => {
                slot.insert((key, child));
            }
        }
    }

    fn all(&self) -> impl Iterator<Item = &T> {
        let collided = self.collided.iter();
        self.by_hash.values().chain(collided).map(|(_, c)| c)
    }
}

/// The hasher of keys that are hashes already.
#[derive(Default)]
struct Hashed(u64);

impl Hasher for Hashed {
    fn finish(&self) -> u64 {
        self.0
    }

    fn write(&mut self, _: &[u8]) {
        unreachable!("only u64 keys")
    }

    fn write_u64(&mut self, n: u64) {
        self.0 = n;
    }
}

/// How many stripes a histogram keeps: enough for threads on every core
/// to count in their own.
fn stripe_count() -> usize {
    static STRIPES: OnceLock<usize> = OnceLock::new();
    *STRIPES.get_or_init(|| {
        let cores = std::thread::available_parallelism().map_or(1, |n| n.get());
        cores.min(16).next_power_of_two()
    })
}

/// The calling thread's stripe among `n` (a power of two): threads take
/// numbers in turn.
fn stripe_of_thread(n: usize) -> usize {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    thread_local! {
        static NUMBER: usize = NEXT.fetch_add(1, Relaxed);
    }
    NUMBER.with(|n| *n) & (n - 1)
}

/// `a == b`, inline for short values (rather than a call to `bcmp`).
fn same_bytes(a: &[u8], b: &[u8]) -> bool {
    let n = a.len();
    if n != b.len() {
        return false;
    }
    let wide = |s: &[u8]| u128::from_le_bytes(s.try_into().expect("16 bytes"));
    let word = |s: &[u8]| u64::from_le_bytes(s.try_into().expect("8 bytes"));
    let half = |s: &[u8]| u32::from_le_bytes(s.try_into().expect("4 bytes"));
    // Two overlapping reads cover the value; so do three bytes of 1 to 3.
    match n {
        16..=32 => wide(&a[..16]) == wide(&b[..16]) && wide(&a[n - 16..]) == wide(&b[n - 16..]),
        8..16 => word(&a[..8]) == word(&b[..8]) && word(&a[n - 8..]) == word(&b[n - 8..]),
        4..8 => half(&a[..4]) == half(&b[..4]) && half(&a[n - 4..]) == half(&b[n - 4..]),
        1..4 => a[0] == b[0] && a[n / 2] == b[n / 2] && a[n - 1] == b[n - 1],
        0 => true,
        _ => a == b,
    }
}

/// Where a thread recalls the child of these label values of vector `id`
/// (`RECENT`): a lighter hash than `hash`, which only the vector's map
/// needs. Each value's first and last 8 bytes (overlapping, or fewer) and
/// length are folded without multiplying, then mixed once; values that
/// differ only in the middle of 17 bytes or more share a place (each
/// recalled in turn).
fn place(values: &[impl AsRef<str>], id: u64) -> u64 {
    let word = |b: &[u8]| u64::from_le_bytes(b.try_into().expect("8 bytes"));
    let half = |b: &[u8]| u64::from(u32::from_le_bytes(b.try_into().expect("4 bytes")));
    let mut h = id;
    for v in values {
        let b = v.as_ref().as_bytes();
        let n = b.len();
        let (x, y) = match n {
            8.. => (word(&b[..8]), word(&b[n - 8..])),
            4.. => (half(&b[..4]), half(&b[n - 4..])),
            1.. => (
                u64::from(b[0]) << 16 | u64::from(b[n / 2]) << 8 | u64::from(b[n - 1]),
                0,
            ),
            0 => (0, 0),
        };
        h = h.rotate_left(23) ^ x ^ y.rotate_left(32) ^ n as u64;
    }
    let m = u128::from(h ^ 0xa076_1d64_78bd_642f) * 0xe703_7ed1_a0b4_28db;
    (m as u64) ^ (m >> 64) as u64
}

/// A hash of label values, fast rather than keyed.
fn hash(values: &[impl AsRef<str>]) -> u64 {
    // Folded multiplications (as wyhash's): one per value of up to 16
    // bytes (its first and last 8, overlapping, or fewer), one per 16
    // bytes more; each with the value's length.
    let mum = |a: u64, b: u64| {
        let m = u128::from(a) * u128::from(b);
        (m as u64) ^ (m >> 64) as u64
    };
    const P0: u64 = 0xa076_1d64_78bd_642f;
    const P1: u64 = 0xe703_7ed1_a0b4_28db;
    let word = |b: &[u8]| u64::from_le_bytes(b.try_into().expect("8 bytes"));
    let half = |b: &[u8]| u64::from(u32::from_le_bytes(b.try_into().expect("4 bytes")));
    let mut h = 0;
    for v in values {
        let b = v.as_ref().as_bytes();
        let n = b.len();
        let (x, y) = match n {
            17.. => {
                for pair in b[..n - 1].as_chunks::<16>().0 {
                    h = mum(word(&pair[..8]) ^ h ^ P0, word(&pair[8..]) ^ P1);
                }
                (word(&b[n - 16..n - 8]), word(&b[n - 8..]))
            }
            8.. => (word(&b[..8]), word(&b[n - 8..])),
            4.. => (half(&b[..4]), half(&b[n - 4..])),
            1.. => {
                let x = u64::from(b[0]) << 16 | u64::from(b[n / 2]) << 8 | u64::from(b[n - 1]);
                (x, 0)
            }
            0 => (0, 0),
        };
        h = mum(x ^ h ^ P0, y ^ P1 ^ n as u64);
    }
    h
}

pub type IntCounterVec = MetricVec<IntCounter>;
pub type IntGaugeVec = MetricVec<IntGauge>;
pub type HistogramVec = MetricVec<Histogram>;

impl MetricVec<IntCounter> {
    pub fn new(opts: Opts, labels: &[&str]) -> Result<Self> {
        Ok(Self::with_desc(Desc::new(
            opts.name,
            opts.help,
            "counter",
            labels,
            Vec::new(),
        )?))
    }
}

impl MetricVec<IntGauge> {
    pub fn new(opts: Opts, labels: &[&str]) -> Result<Self> {
        Ok(Self::with_desc(Desc::new(
            opts.name,
            opts.help,
            "gauge",
            labels,
            Vec::new(),
        )?))
    }
}

impl MetricVec<Histogram> {
    pub fn new(opts: HistogramOpts, labels: &[&str]) -> Result<Self> {
        Ok(Self::with_desc(histogram_desc(opts, labels)?))
    }
}

impl<T: Child> MetricVec<T> {
    fn with_desc(desc: Arc<Desc>) -> Self {
        static IDS: AtomicU64 = AtomicU64::new(0);
        let children = Children {
            by_hash: HashMap::default(),
            collided: Vec::new(),
        };
        Self {
            desc,
            shared: Arc::new(Shared {
                id: IDS.fetch_add(1, Relaxed),
                generation: AtomicU64::new(0),
                children: RwLock::new(children),
            }),
        }
    }

    /// The child with these label values (one per label, in the declared
    /// order), created at zero the first time.
    ///
    /// # Panics
    ///
    /// When the number of values is not the number of labels.
    pub fn with_label_values<V: AsRef<str>>(&self, values: &[V]) -> T {
        assert_eq!(
            values.len(),
            self.desc.labels.len(),
            "{}: label values do not match the labels {:?}",
            self.desc.name,
            self.desc.labels
        );
        let shared = &*self.shared;
        let slot = place(values, shared.id);
        let generation = shared.generation.load(Acquire);
        let recalled = RECENT.try_with(|recent| {
            let recent = recent.try_borrow().ok()?;
            let at = slot as usize % (RECALLED / 2) * 2;
            let pair = recent.get(at..at + 2)?;
            let r = pair.iter().flatten().find(|r| {
                r.vector == shared.id && r.generation == generation && is_key(r.key.bytes(), values)
            })?;
            T::unerase(&r.child).cloned()
        });
        if let Ok(Some(child)) = recalled {
            return child;
        }
        self.look_up(slot, generation, values)
    }

    /// The child from the vector's map (added the first time), recalled
    /// on this thread from now on.
    #[cold]
    fn look_up(&self, slot: u64, generation: u64, values: &[impl AsRef<str>]) -> T {
        let hash = hash(values);
        let found = self.read().find(hash, values).cloned();
        let (key, child) = found.unwrap_or_else(|| {
            let mut children = self.write();
            if let Some(found) = children.find(hash, values) {
                return found.clone();
            }
            let key = key(values);
            let values = values.iter().map(|v| v.as_ref().to_string()).collect();
            let child = T::child(&self.desc, values);
            children.add(hash, key.clone(), child.clone());
            (key, child)
        });
        let _ = RECENT.try_with(|recent| {
            let Ok(mut recent) = recent.try_borrow_mut() else {
                return;
            };
            if recent.is_empty() {
                *recent = (0..RECALLED).map(|_| None).collect();
            }
            // The newer of the pair first; the older goes.
            let at = slot as usize % (RECALLED / 2) * 2;
            recent.swap(at, at + 1);
            recent[at] = Some(Recent {
                vector: self.shared.id,
                generation,
                key: Recalled::new(key),
                child: child.clone().erase(),
            });
        });
        child
    }

    /// Drops every child (handles kept elsewhere are no longer rendered).
    pub fn reset(&self) {
        let mut children = self.write();
        children.by_hash.clear();
        children.collided.clear();
        self.shared.generation.fetch_add(1, Release);
    }

    fn write(&self) -> RwLockWriteGuard<'_, Children<T>> {
        // Children are inserted whole, so a poisoned lock is used as is.
        self.shared
            .children
            .write()
            .unwrap_or_else(|e| e.into_inner())
    }

    fn read(&self) -> RwLockReadGuard<'_, Children<T>> {
        self.shared
            .children
            .read()
            .unwrap_or_else(|e| e.into_inner())
    }
}

/// What a registry renders.
pub trait Collector: Send + Sync {
    /// The family's name, without the registry's prefix.
    fn name(&self) -> &str;
    /// The family under `name`, or nothing when it has no samples.
    fn render(&self, name: &str, out: &mut String);
}

macro_rules! single {
    ($($ty:ty),*) => {$(
        impl Collector for $ty {
            fn name(&self) -> &str {
                &self.0.desc.name
            }

            fn render(&self, name: &str, out: &mut String) {
                self.0.desc.header(name, out);
                self.write(name, out);
            }
        }
    )*};
}

single!(IntCounter, IntGauge, Histogram);

impl<T: Child> Collector for MetricVec<T> {
    fn name(&self) -> &str {
        &self.desc.name
    }

    fn render(&self, name: &str, out: &mut String) {
        let children = self.read();
        let mut all: Vec<&T> = children.all().collect();
        if all.is_empty() {
            return;
        }
        let sorted = &self.desc.sorted;
        all.sort_by(|a, b| {
            let (a, b) = (a.values(), b.values());
            sorted
                .iter()
                .map(|&i| &a[i])
                .cmp(sorted.iter().map(|&i| &b[i]))
        });
        self.desc.header(name, out);
        for child in all {
            child.write(name, out);
        }
    }
}

/// Families rendered together, in name order, under an optional prefix.
#[derive(Clone, Default)]
pub struct Registry {
    /// `prefix_`, or empty.
    prefix: String,
    collectors: Arc<RwLock<BTreeMap<String, Box<dyn Collector>>>>,
}

impl Registry {
    pub fn new() -> Self {
        Self::default()
    }

    /// Every name rendered as `prefix_name`.
    pub fn with_prefix(prefix: &str) -> Self {
        Self {
            prefix: format!("{prefix}_"),
            ..Self::default()
        }
    }

    /// Refused when the name is already registered.
    pub fn register(&self, collector: Box<dyn Collector>) -> Result<()> {
        let mut collectors = self.collectors.write().unwrap_or_else(|e| e.into_inner());
        let name = collector.name().to_string();
        if collectors.contains_key(&name) {
            return Err(Error(format!("{name} is already registered")));
        }
        collectors.insert(name, collector);
        Ok(())
    }

    /// The text exposition of every family.
    pub fn render(&self) -> String {
        let mut out = String::new();
        let collectors = self.collectors.read().unwrap_or_else(|e| e.into_inner());
        for (name, collector) in collectors.iter() {
            collector.render(&format!("{}{name}", self.prefix), &mut out);
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every kind of family, with labels needing escaping, observations on
    /// and between bucket bounds, and gauges below zero. The expected text
    /// is what the `prometheus` crate rendered for the same metrics.
    #[test]
    fn renders_like_the_prometheus_crate() {
        let registry = Registry::with_prefix("wafi_test");
        let requests = IntCounterVec::new(
            Opts::new(
                "requests_total",
                "Requests by \"site\"\\status\nsecond line",
            ),
            &["site", "status", "method"],
        )
        .unwrap();
        let empty = IntCounterVec::new(Opts::new("empty_total", "Never used"), &["x"]).unwrap();
        let dropped = IntCounter::new("dropped_total", "Dropped").unwrap();
        let temperature = IntGauge::new("temperature", "Below zero").unwrap();
        let sessions =
            IntGaugeVec::new(Opts::new("sessions", "Open sessions"), &["listener"]).unwrap();
        let latency = HistogramVec::new(
            HistogramOpts::new("latency_seconds", "Latency").buckets(vec![0.1, 0.5, 1.0, 2.5]),
            &["model"],
        )
        .unwrap();
        let batch = Histogram::with_opts(HistogramOpts::new("batch", "Batch sizes")).unwrap();
        for c in [
            Box::new(requests.clone()) as Box<dyn Collector>,
            Box::new(empty.clone()),
            Box::new(dropped.clone()),
            Box::new(temperature.clone()),
            Box::new(sessions.clone()),
            Box::new(latency.clone()),
            Box::new(batch.clone()),
        ] {
            registry.register(c).unwrap();
        }
        requests.with_label_values(&["b", "200", "GET"]).inc();
        requests.with_label_values(&["a", "500", "POST"]).inc_by(3);
        requests
            .with_label_values(&["a\"q\\b\nc", "200", "GET"])
            .inc_by(u64::MAX);
        requests
            .with_label_values(&["a", "200", "PUT"])
            .inc_by(1 << 53);
        dropped.inc_by(12_345_678_901);
        temperature.set(-42);
        sessions.with_label_values(&["udp"]).dec();
        sessions.with_label_values(&["tcp"]).add(7);
        let gpt = latency.with_label_values(&["gpt"]);
        for v in [0.05, 0.1, 0.3, 1.0, 2.5, 3.75, 1e9] {
            gpt.observe(v);
        }
        latency.with_label_values(&["llama"]);
        batch.observe(0.0123);
        batch.observe(-1.5);

        let expected = r#"# HELP wafi_test_batch Batch sizes
# TYPE wafi_test_batch histogram
wafi_test_batch_bucket{le="0.005"} 1
wafi_test_batch_bucket{le="0.01"} 1
wafi_test_batch_bucket{le="0.025"} 2
wafi_test_batch_bucket{le="0.05"} 2
wafi_test_batch_bucket{le="0.1"} 2
wafi_test_batch_bucket{le="0.25"} 2
wafi_test_batch_bucket{le="0.5"} 2
wafi_test_batch_bucket{le="1"} 2
wafi_test_batch_bucket{le="2.5"} 2
wafi_test_batch_bucket{le="5"} 2
wafi_test_batch_bucket{le="10"} 2
wafi_test_batch_bucket{le="+Inf"} 2
wafi_test_batch_sum -1.4877
wafi_test_batch_count 2
# HELP wafi_test_dropped_total Dropped
# TYPE wafi_test_dropped_total counter
wafi_test_dropped_total 12345678901
# HELP wafi_test_latency_seconds Latency
# TYPE wafi_test_latency_seconds histogram
wafi_test_latency_seconds_bucket{model="gpt",le="0.1"} 2
wafi_test_latency_seconds_bucket{model="gpt",le="0.5"} 3
wafi_test_latency_seconds_bucket{model="gpt",le="1"} 4
wafi_test_latency_seconds_bucket{model="gpt",le="2.5"} 5
wafi_test_latency_seconds_bucket{model="gpt",le="+Inf"} 7
wafi_test_latency_seconds_sum{model="gpt"} 1000000007.7
wafi_test_latency_seconds_count{model="gpt"} 7
wafi_test_latency_seconds_bucket{model="llama",le="0.1"} 0
wafi_test_latency_seconds_bucket{model="llama",le="0.5"} 0
wafi_test_latency_seconds_bucket{model="llama",le="1"} 0
wafi_test_latency_seconds_bucket{model="llama",le="2.5"} 0
wafi_test_latency_seconds_bucket{model="llama",le="+Inf"} 0
wafi_test_latency_seconds_sum{model="llama"} 0
wafi_test_latency_seconds_count{model="llama"} 0
# HELP wafi_test_requests_total Requests by "site"\\status\nsecond line
# TYPE wafi_test_requests_total counter
wafi_test_requests_total{method="GET",site="a\"q\\b\nc",status="200"} 18446744073709552000
wafi_test_requests_total{method="GET",site="b",status="200"} 1
wafi_test_requests_total{method="POST",site="a",status="500"} 3
wafi_test_requests_total{method="PUT",site="a",status="200"} 9007199254740992
# HELP wafi_test_sessions Open sessions
# TYPE wafi_test_sessions gauge
wafi_test_sessions{listener="tcp"} 7
wafi_test_sessions{listener="udp"} -1
# HELP wafi_test_temperature Below zero
# TYPE wafi_test_temperature gauge
wafi_test_temperature -42
"#;
        assert_eq!(registry.render(), expected);
    }

    #[test]
    fn refuses_invalid_metrics_and_duplicate_names() {
        let registry = Registry::new();
        let a = IntCounter::new("a_total", "A").unwrap();
        registry.register(Box::new(a.clone())).unwrap();
        assert!(registry.register(Box::new(a)).is_err());
        let other = IntGauge::new("a_total", "Another help").unwrap();
        assert!(registry.register(Box::new(other)).is_err());
        assert!(IntCounter::new("a_total", "").is_err());
        assert!(IntCounter::new("1a", "A").is_err());
        assert!(IntCounter::new("a-b", "A").is_err());
        assert!(IntGauge::new("ns:a_b", "A").is_ok());
        assert!(IntCounterVec::new(Opts::new("a", "A"), &["x", "x"]).is_err());
        assert!(IntCounterVec::new(Opts::new("a", "A"), &["a:b"]).is_err());
        assert!(HistogramVec::new(HistogramOpts::new("h", "H"), &["le"]).is_err());
        let unordered = HistogramOpts::new("h", "H").buckets(vec![1.0, 1.0]);
        assert!(Histogram::with_opts(unordered).is_err());
    }

    #[test]
    fn histogram_bounds_and_counts() {
        let opts = HistogramOpts::new("h", "H").buckets(vec![1.0, 2.0, f64::INFINITY]);
        let h = Histogram::with_opts(opts).unwrap();
        for v in [0.5, 1.0, 1.5, 2.0, 9.0, f64::NAN] {
            h.observe(v);
        }
        // The explicit +Inf bound is the implied one; NaN is only counted.
        assert_eq!(h.cumulative_counts(), [2, 4]);
        assert_eq!(h.get_sample_count(), 6);
        let defaults = Histogram::with_opts(HistogramOpts::new("d", "D").buckets(vec![]));
        assert_eq!(
            defaults.unwrap().cumulative_counts().len(),
            DEFAULT_BUCKETS.len()
        );
    }

    #[test]
    fn vectors_share_children_and_reset() {
        let v = IntGaugeVec::new(Opts::new("g", "G"), &["a", "b"]).unwrap();
        v.with_label_values(&["x", "y"]).inc();
        v.with_label_values(&[String::from("x"), String::from("y")])
            .inc();
        assert_eq!(v.with_label_values(&["x", "y"]).get(), 2);
        assert_eq!(v.with_label_values(&["y", "x"]).get(), 0);
        // Not one child, as in the crate, though "ab" + "" == "a" + "b".
        v.with_label_values(&["ab", ""]).inc();
        assert_eq!(v.with_label_values(&["a", "b"]).get(), 0);
        let held = v.with_label_values(&["x", "y"]);
        v.reset();
        held.inc();
        assert_eq!(v.with_label_values(&["x", "y"]).get(), 0);
        let mut out = String::new();
        v.reset();
        v.render("g", &mut out);
        assert_eq!(out, "");
    }

    /// Children recalled by a thread stay those of their vector and label
    /// values, through evictions, other vectors and a reset elsewhere.
    #[test]
    fn recalled_children_stay_right() {
        let vectors: Vec<IntCounterVec> = (0..3)
            .map(|i| IntCounterVec::new(Opts::new(format!("c{i}"), "C"), &["a", "b"]).unwrap())
            .collect();
        for round in 0..3u64 {
            for (v, vector) in vectors.iter().enumerate() {
                for n in 0..700 {
                    let labels = [format!("{n}"), format!("{}", n % 7)];
                    vector.with_label_values(&labels).inc_by(v as u64 + 1);
                }
            }
            for (v, vector) in vectors.iter().enumerate() {
                for n in (0..700).step_by(13) {
                    let child = vector.with_label_values(&[format!("{n}"), format!("{}", n % 7)]);
                    assert_eq!(child.get(), (round + 1) * (v as u64 + 1));
                }
            }
        }
        // Keys too long to recall in place.
        let long = IntCounterVec::new(Opts::new("long", "L"), &["a"]).unwrap();
        for n in 0..3 {
            for v in ["x".repeat(60), "y".repeat(60)] {
                long.with_label_values(&[&v]).inc();
                assert_eq!(long.with_label_values(&[&v]).get(), n + 1);
            }
        }
        let held = vectors[0].with_label_values(&["1", "1"]);
        let other = vectors[0].clone();
        std::thread::spawn(move || other.reset()).join().unwrap();
        held.inc();
        assert_eq!(vectors[0].with_label_values(&["1", "1"]).get(), 0);
    }

    #[test]
    #[should_panic(expected = "label values do not match")]
    fn wrong_label_count_panics() {
        let v = IntCounterVec::new(Opts::new("c", "C"), &["a"]).unwrap();
        v.with_label_values(&["x", "y"]);
    }
}
