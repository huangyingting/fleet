//! `wafi_common::metrics` against `prometheus` 0.14.0 (as the gateway and
//! controller used it: a registry with a prefix, rendered by its
//! `TextEncoder`): random families (counters, gauges, histograms, with
//! and without labels; names, help texts and label values needing
//! escapes), random updates, sometimes from several threads; the text
//! exposition must be byte for byte the same. Names and labels the format
//! refuses must be refused by both.
//!
//! Deliberate differences (README.md): `prometheus` hashes a child's
//! label values run together, so children whose values differ but run
//! together the same (`["", "a"]` and `["a", ""]`) are one child to it
//! (a bug ours does not have: its keys carry each value's length); plans
//! with such values are left out of the comparison. A histogram
//! with an `le` label ours refuses when it is made, `prometheus` when a
//! child is (a panic in `with_label_values`).

use prometheus::Encoder as _;
use wafi_common::metrics as ours;
use wafi_compare::{self as compare, Rng, each, same};

#[derive(Clone, Debug)]
enum Kind {
    Counter,
    Gauge,
    Histogram(Vec<f64>),
}

#[derive(Clone, Debug)]
struct Family {
    name: String,
    help: String,
    kind: Kind,
    labels: Vec<String>,
}

#[derive(Clone, Debug)]
enum Op {
    /// Family, label values, amount.
    Add(usize, Vec<String>, i64),
    Set(usize, Vec<String>, i64),
    Observe(usize, Vec<String>, f64),
    Reset(usize),
}

fn name(rng: &mut Rng) -> String {
    match rng.u8(..10) {
        0 => ["1abc", "a-b", "", "a b", "é", "le"][rng.usize(..6)].to_string(),
        1 => format!("ns:{}", rng.u8(..)),
        _ => {
            let n = rng.usize(1..10);
            String::from_utf8(compare::from_alphabet(rng, b"abcxyz_09", n)).unwrap()
        }
    }
}

fn label_value(rng: &mut Rng) -> String {
    match rng.u8(..6) {
        0 => ["", "\"", "\\", "\n", "a\"b\\c\nd", "é😀", "200", "GET"][rng.usize(..8)].to_string(),
        _ => {
            let n = rng.usize(0..6);
            compare::text(rng, n)
        }
    }
}

fn plan(rng: &mut Rng, _: usize) -> (Vec<Family>, Vec<Op>) {
    let families: Vec<Family> = (0..rng.usize(1..5))
        .map(|_| {
            let kind = match rng.u8(..3) {
                0 => Kind::Counter,
                1 => Kind::Gauge,
                _ => {
                    let mut b: Vec<f64> = (0..rng.usize(1..6))
                        .map(|_| [0.005, 0.1, 0.25, 1.0, 2.5, 10.0, 1e3, 0.3][rng.usize(..8)])
                        .collect();
                    b.sort_by(f64::total_cmp);
                    b.dedup();
                    Kind::Histogram(b)
                }
            };
            // (`le` on a histogram: refused by both, at different times;
            // see `le_is_refused`.)
            let labels = (0..rng.usize(0..3))
                .map(|_| name(rng))
                .filter(|l| !(l == "le" && matches!(kind, Kind::Histogram(_))))
                .collect();
            let help = match rng.u8(..8) {
                0 => String::new(),
                1 => "Help with \"quotes\", a \\ and a\nnew line".to_string(),
                _ => "Some help".to_string(),
            };
            Family {
                name: name(rng),
                help,
                kind,
                labels,
            }
        })
        .collect();
    let ops = (0..rng.usize(0..30))
        .map(|_| {
            let f = rng.usize(..families.len());
            let values: Vec<String> = (0..families[f].labels.len())
                .map(|_| label_value(rng))
                .collect();
            match (&families[f].kind, rng.u8(..10)) {
                (_, 0) => Op::Reset(f),
                (Kind::Counter, _) => Op::Add(f, values, rng.i64(0..1000)),
                (Kind::Gauge, 1..=4) => Op::Set(f, values, rng.i64(..) >> rng.u32(0..63)),
                (Kind::Gauge, _) => Op::Add(f, values, rng.i64(-1000..1000)),
                (Kind::Histogram(_), _) => Op::Observe(
                    f,
                    values,
                    match rng.u8(..6) {
                        0 => [0.1, 0.25, 1.0, 0.0, -1.0, 1e3][rng.usize(..6)],
                        1 => rng.f64() * 1e-9,
                        _ => rng.f64() * 20.0,
                    },
                ),
            }
        })
        .collect();
    (families, ops)
}

/// The families made and registered in ours, `None` where refused.
fn run_ours(families: &[Family], ops: &[Op]) -> (Vec<bool>, String) {
    enum M {
        C(ours::IntCounterVec),
        G(ours::IntGaugeVec),
        H(ours::HistogramVec),
        C0(ours::IntCounter),
        G0(ours::IntGauge),
        H0(ours::Histogram),
    }
    let registry = ours::Registry::with_prefix("wafi");
    let made: Vec<Option<M>> = families
        .iter()
        .map(|f| {
            let labels: Vec<&str> = f.labels.iter().map(String::as_str).collect();
            let m = match (&f.kind, labels.is_empty()) {
                (Kind::Counter, true) => ours::IntCounter::new(&f.name, &f.help).ok().map(M::C0),
                (Kind::Gauge, true) => ours::IntGauge::new(&f.name, &f.help).ok().map(M::G0),
                (Kind::Histogram(b), true) => ours::Histogram::with_opts(
                    ours::HistogramOpts::new(&f.name, &f.help).buckets(b.clone()),
                )
                .ok()
                .map(M::H0),
                (Kind::Counter, false) => {
                    ours::IntCounterVec::new(ours::Opts::new(&f.name, &f.help), &labels)
                        .ok()
                        .map(M::C)
                }
                (Kind::Gauge, false) => {
                    ours::IntGaugeVec::new(ours::Opts::new(&f.name, &f.help), &labels)
                        .ok()
                        .map(M::G)
                }
                (Kind::Histogram(b), false) => ours::HistogramVec::new(
                    ours::HistogramOpts::new(&f.name, &f.help).buckets(b.clone()),
                    &labels,
                )
                .ok()
                .map(M::H),
            }?;
            let collector: Box<dyn ours::Collector> = match &m {
                M::C(v) => Box::new(v.clone()),
                M::G(v) => Box::new(v.clone()),
                M::H(v) => Box::new(v.clone()),
                M::C0(v) => Box::new(v.clone()),
                M::G0(v) => Box::new(v.clone()),
                M::H0(v) => Box::new(v.clone()),
            };
            registry.register(collector).ok().map(|()| m)
        })
        .collect();
    for op in ops {
        match op {
            Op::Add(f, v, n) => match &made[*f] {
                Some(M::C(m)) => m.with_label_values(v).inc_by(*n as u64),
                Some(M::C0(m)) => m.inc_by(*n as u64),
                Some(M::G(m)) => m.with_label_values(v).add(*n),
                Some(M::G0(m)) => m.add(*n),
                _ => {}
            },
            Op::Set(f, v, n) => match &made[*f] {
                Some(M::G(m)) => m.with_label_values(v).set(*n),
                Some(M::G0(m)) => m.set(*n),
                _ => {}
            },
            Op::Observe(f, v, x) => match &made[*f] {
                Some(M::H(m)) => m.with_label_values(v).observe(*x),
                Some(M::H0(m)) => m.observe(*x),
                _ => {}
            },
            Op::Reset(f) => match &made[*f] {
                Some(M::C(m)) => m.reset(),
                Some(M::G(m)) => m.reset(),
                Some(M::H(m)) => m.reset(),
                _ => {}
            },
        }
    }
    (
        made.iter().map(Option::is_some).collect(),
        registry.render(),
    )
}

fn run_theirs(families: &[Family], ops: &[Op]) -> (Vec<bool>, String) {
    use prometheus::core::Collector;
    enum M {
        C(prometheus::IntCounterVec),
        G(prometheus::IntGaugeVec),
        H(prometheus::HistogramVec),
        C0(prometheus::IntCounter),
        G0(prometheus::IntGauge),
        H0(prometheus::Histogram),
    }
    let registry = prometheus::Registry::new_custom(Some("wafi".into()), None).unwrap();
    let made: Vec<Option<M>> = families
        .iter()
        .map(|f| {
            let labels: Vec<&str> = f.labels.iter().map(String::as_str).collect();
            let m = match (&f.kind, labels.is_empty()) {
                (Kind::Counter, true) => prometheus::IntCounter::new(&f.name, &f.help)
                    .ok()
                    .map(M::C0),
                (Kind::Gauge, true) => prometheus::IntGauge::new(&f.name, &f.help).ok().map(M::G0),
                (Kind::Histogram(b), true) => prometheus::Histogram::with_opts(
                    prometheus::HistogramOpts::new(&f.name, &f.help).buckets(b.clone()),
                )
                .ok()
                .map(M::H0),
                (Kind::Counter, false) => {
                    prometheus::IntCounterVec::new(prometheus::Opts::new(&f.name, &f.help), &labels)
                        .ok()
                        .map(M::C)
                }
                (Kind::Gauge, false) => {
                    prometheus::IntGaugeVec::new(prometheus::Opts::new(&f.name, &f.help), &labels)
                        .ok()
                        .map(M::G)
                }
                (Kind::Histogram(b), false) => prometheus::HistogramVec::new(
                    prometheus::HistogramOpts::new(&f.name, &f.help).buckets(b.clone()),
                    &labels,
                )
                .ok()
                .map(M::H),
            }?;
            let collector: Box<dyn Collector> = match &m {
                M::C(v) => Box::new(v.clone()),
                M::G(v) => Box::new(v.clone()),
                M::H(v) => Box::new(v.clone()),
                M::C0(v) => Box::new(v.clone()),
                M::G0(v) => Box::new(v.clone()),
                M::H0(v) => Box::new(v.clone()),
            };
            registry.register(collector).ok().map(|()| m)
        })
        .collect();
    for op in ops {
        fn values(v: &[String]) -> Vec<&str> {
            v.iter().map(String::as_str).collect()
        }
        match op {
            Op::Add(f, v, n) => match &made[*f] {
                Some(M::C(m)) => m.with_label_values(&values(v)).inc_by(*n as u64),
                Some(M::C0(m)) => m.inc_by(*n as u64),
                Some(M::G(m)) => m.with_label_values(&values(v)).add(*n),
                Some(M::G0(m)) => m.add(*n),
                _ => {}
            },
            Op::Set(f, v, n) => match &made[*f] {
                Some(M::G(m)) => m.with_label_values(&values(v)).set(*n),
                Some(M::G0(m)) => m.set(*n),
                _ => {}
            },
            Op::Observe(f, v, x) => match &made[*f] {
                Some(M::H(m)) => m.with_label_values(&values(v)).observe(*x),
                Some(M::H0(m)) => m.observe(*x),
                _ => {}
            },
            Op::Reset(f) => match &made[*f] {
                Some(M::C(m)) => m.reset(),
                Some(M::G(m)) => m.reset(),
                Some(M::H(m)) => m.reset(),
                _ => {}
            },
        }
    }
    let mut out = Vec::new();
    prometheus::TextEncoder::new()
        .encode(&registry.gather(), &mut out)
        .unwrap();
    (
        made.iter().map(Option::is_some).collect(),
        String::from_utf8(out).unwrap(),
    )
}

/// Whether two different children of a family have label values that run
/// together the same (above).
fn run_together(ops: &[Op]) -> bool {
    let mut seen: std::collections::HashMap<(usize, String), Vec<String>> = Default::default();
    for op in ops {
        let (Op::Add(f, v, _) | Op::Set(f, v, _) | Op::Observe(f, v, _)) = op else {
            continue;
        };
        if let Some(other) = seen.insert((*f, v.concat()), v.clone())
            && other != *v
        {
            return true;
        }
    }
    false
}

#[test]
fn expositions_agree() {
    let mut left_out = 0;
    each("metrics", 20_000, plan, |(families, ops)| {
        if run_together(ops) {
            left_out += 1;
            return Ok(());
        }
        let (made_ours, text_ours) = run_ours(families, ops);
        let (made_theirs, text_theirs) = run_theirs(families, ops);
        same("families made", made_ours, made_theirs)?;
        match text_ours
            .lines()
            .zip(text_theirs.lines())
            .find(|(a, b)| a != b)
        {
            Some((a, b)) => Err(format!("first difference: ours {a:?}, theirs {b:?}")),
            None => same("text length", text_ours.len(), text_theirs.len()),
        }
    });
    eprintln!("metrics: {left_out} plans with values prometheus runs together");
}

/// Updates from several threads add up the same.
#[test]
fn concurrent_updates_agree() {
    let families = vec![
        Family {
            name: "requests_total".into(),
            help: "Requests".into(),
            kind: Kind::Counter,
            labels: vec!["site".into()],
        },
        Family {
            name: "latency".into(),
            help: "Latency".into(),
            kind: Kind::Histogram(vec![0.1, 1.0]),
            labels: vec!["m".into()],
        },
    ];
    let mut rng = compare::rng("metrics threads");
    let ops: Vec<Op> = (0..20_000)
        .map(|i| {
            let site = format!("s{}", rng.u8(..4));
            if i % 2 == 0 {
                Op::Add(0, vec![site], 1)
            } else {
                Op::Observe(1, vec![site], [0.25, 0.5, 4.0][rng.usize(..3)])
            }
        })
        .collect();
    // Ours from 8 threads, theirs from one: the same totals (values whose
    // sums are exact in any order).
    let registry = ours::Registry::with_prefix("wafi");
    let counter =
        ours::IntCounterVec::new(ours::Opts::new("requests_total", "Requests"), &["site"]).unwrap();
    let hist = ours::HistogramVec::new(
        ours::HistogramOpts::new("latency", "Latency").buckets(vec![0.1, 1.0]),
        &["m"],
    )
    .unwrap();
    registry.register(Box::new(counter.clone())).unwrap();
    registry.register(Box::new(hist.clone())).unwrap();
    std::thread::scope(|s| {
        for chunk in ops.chunks(ops.len() / 8) {
            let (counter, hist) = (&counter, &hist);
            s.spawn(move || {
                for op in chunk {
                    match op {
                        Op::Add(_, v, n) => counter.with_label_values(v).inc_by(*n as u64),
                        Op::Observe(_, v, x) => hist.with_label_values(v).observe(*x),
                        _ => {}
                    }
                }
            });
        }
    });
    let (_, theirs) = run_theirs(&families, &ops);
    assert_eq!(registry.render(), theirs);
}

/// `le` on a histogram: ours refuses the family, `prometheus` its
/// children.
#[test]
fn le_is_refused() {
    let opts = || ours::HistogramOpts::new("h", "H");
    assert!(ours::HistogramVec::new(opts(), &["le"]).is_err());
    let theirs =
        prometheus::HistogramVec::new(prometheus::HistogramOpts::new("h", "H"), &["le"]).unwrap();
    assert!(theirs.get_metric_with_label_values(&["1"]).is_err());
}
