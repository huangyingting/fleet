//! wafi-common's LRU map and metrics against moka 0.12.16 and prometheus
//! 0.14.0, on one thread and eight: the cases ~/wafi-work/perf-common
//! measured. A multi-threaded iteration is 8 threads doing `OPS` each
//! (throughput: operations per second, all threads together).

#[macro_use]
mod harness;

use harness::{Criterion, Throughput, black_box};

const THREADS: usize = 8;
const OPS: u64 = 20_000;

/// `f(thread, op)` on `THREADS` threads, `OPS` times each.
fn par(f: impl Fn(usize, u64) + Sync) {
    std::thread::scope(|s| {
        for t in 0..THREADS {
            let f = &f;
            s.spawn(move || {
                for i in 0..OPS {
                    f(t, i);
                }
            });
        }
    });
}

fn mix(t: usize, i: u64) -> u64 {
    (i ^ (t as u64) << 40).wrapping_mul(0x9e37_79b9_7f4a_7c15) >> 20
}

fn lru(c: &mut Criterion) {
    const KEYS: u64 = 10_000;
    let ours: wafi_common::lru::Lru<u64, u64> = wafi_common::lru::Lru::new(KEYS * 2);
    let moka: moka::sync::Cache<u64, u64> = moka::sync::Cache::builder()
        .max_capacity(KEYS * 2)
        .weigher(|_, _| 1)
        .build();
    for k in 0..KEYS {
        ours.insert(k, k, 1, None);
        moka.insert(k, k);
    }
    moka.run_pending_tasks();
    let mut g = c.benchmark_group("lru/get hit, 1 thread");
    let mut i = 0u64;
    g.bench_function("ours", |b| {
        b.iter(|| {
            i += 1;
            ours.get(&(mix(0, i) % KEYS))
        })
    });
    g.bench_function("moka", |b| {
        b.iter(|| {
            i += 1;
            moka.get(&(mix(0, i) % KEYS))
        })
    });
    g.finish();
    let mut g = c.benchmark_group("lru/get miss, 1 thread");
    g.bench_function("ours", |b| {
        b.iter(|| {
            i += 1;
            ours.get(&(KEYS + mix(0, i)))
        })
    });
    g.bench_function("moka", |b| {
        b.iter(|| {
            i += 1;
            moka.get(&(KEYS + mix(0, i)))
        })
    });
    g.finish();
    let mut g = c.benchmark_group("lru/get hit, 8 threads");
    g.throughput(Throughput::Elements(THREADS as u64 * OPS));
    g.bench_function("ours", |b| {
        b.iter(|| {
            par(|t, i| {
                black_box(ours.get(&(mix(t, i) % KEYS)));
            })
        })
    });
    g.bench_function("moka", |b| {
        b.iter(|| {
            par(|t, i| {
                black_box(moka.get(&(mix(t, i) % KEYS)));
            })
        })
    });
    g.finish();
    // 90% get, 10% insert, over three times the keys the capacity holds.
    let small_ours: wafi_common::lru::Lru<u64, u64> = wafi_common::lru::Lru::new(KEYS / 3);
    let small_moka: moka::sync::Cache<u64, u64> = moka::sync::Cache::builder()
        .max_capacity(KEYS / 3)
        .weigher(|_, _| 1)
        .build();
    let op_ours = |t: usize, i: u64| {
        let k = mix(t, i) % KEYS;
        if i % 10 == 0 {
            small_ours.insert(k, k, 1, None)
        } else {
            black_box(small_ours.get(&k));
        }
    };
    let op_moka = |t: usize, i: u64| {
        let k = mix(t, i) % KEYS;
        if i % 10 == 0 {
            small_moka.insert(k, k)
        } else {
            black_box(small_moka.get(&k));
        }
    };
    let mut g = c.benchmark_group("lru/90% get 10% insert evicting, 1 thread");
    g.bench_function("ours", |b| {
        b.iter(|| {
            i += 1;
            op_ours(0, i)
        })
    });
    g.bench_function("moka", |b| {
        b.iter(|| {
            i += 1;
            op_moka(0, i)
        })
    });
    g.finish();
    let mut g = c.benchmark_group("lru/90% get 10% insert evicting, 8 threads");
    g.throughput(Throughput::Elements(THREADS as u64 * OPS));
    g.bench_function("ours", |b| b.iter(|| par(op_ours)));
    g.bench_function("moka", |b| b.iter(|| par(op_moka)));
    g.finish();
}

fn metrics(c: &mut Criterion) {
    use wafi_common::metrics as m;
    let ours2 = m::IntCounterVec::new(
        m::Opts::new("requests_total", "Requests"),
        &["site", "status"],
    )
    .unwrap();
    let theirs2 = prometheus::IntCounterVec::new(
        prometheus::Opts::new("requests_total", "Requests"),
        &["site", "status"],
    )
    .unwrap();
    let ours3 =
        m::IntCounterVec::new(m::Opts::new("r3", "R"), &["site", "status", "method"]).unwrap();
    let theirs3 = prometheus::IntCounterVec::new(
        prometheus::Opts::new("r3", "R"),
        &["site", "status", "method"],
    )
    .unwrap();
    let sites = [
        "api.example.com",
        "www.example.com",
        "static.example.com",
        "admin.example.com",
    ];
    let statuses = ["200", "404", "500"];
    let mut g =
        c.benchmark_group("metrics/counter_vec 2 labels with_label_values().inc(), 1 thread");
    let mut i = 0usize;
    g.bench_function("ours", |b| {
        b.iter(|| {
            i += 1;
            ours2
                .with_label_values(&[sites[i % 4], statuses[i % 3]])
                .inc()
        })
    });
    g.bench_function("prometheus", |b| {
        b.iter(|| {
            i += 1;
            theirs2
                .with_label_values(&[sites[i % 4], statuses[i % 3]])
                .inc()
        })
    });
    g.finish();
    let mut g =
        c.benchmark_group("metrics/counter_vec 3 labels with_label_values().inc(), 1 thread");
    g.bench_function("ours", |b| {
        b.iter(|| {
            i += 1;
            ours3
                .with_label_values(&[sites[i % 4], statuses[i % 3], "GET"])
                .inc()
        })
    });
    g.bench_function("prometheus", |b| {
        b.iter(|| {
            i += 1;
            theirs3
                .with_label_values(&[sites[i % 4], statuses[i % 3], "GET"])
                .inc()
        })
    });
    g.finish();
    let mut g =
        c.benchmark_group("metrics/counter_vec 2 labels with_label_values().inc(), 8 threads");
    g.throughput(Throughput::Elements(THREADS as u64 * OPS));
    g.bench_function("ours", |b| {
        b.iter(|| {
            par(|t, i| {
                ours2
                    .with_label_values(&[sites[(t + i as usize) % 4], statuses[i as usize % 3]])
                    .inc()
            })
        })
    });
    g.bench_function("prometheus", |b| {
        b.iter(|| {
            par(|t, i| {
                theirs2
                    .with_label_values(&[sites[(t + i as usize) % 4], statuses[i as usize % 3]])
                    .inc()
            })
        })
    });
    g.finish();
    let (oc, tc) = (
        ours2.with_label_values(&["a", "b"]),
        theirs2.with_label_values(&["a", "b"]),
    );
    let mut g = c.benchmark_group("metrics/held child inc(), 8 threads");
    g.throughput(Throughput::Elements(THREADS as u64 * OPS));
    g.bench_function("ours", |b| b.iter(|| par(|_, _| oc.inc())));
    g.bench_function("prometheus", |b| b.iter(|| par(|_, _| tc.inc())));
    g.finish();
    let og = m::IntGauge::new("g", "G").unwrap();
    let tg = prometheus::IntGauge::new("g", "G").unwrap();
    let mut g = c.benchmark_group("metrics/gauge inc+dec, 8 threads");
    g.throughput(Throughput::Elements(THREADS as u64 * OPS));
    g.bench_function("ours", |b| {
        b.iter(|| {
            par(|_, _| {
                og.inc();
                og.dec();
            })
        })
    });
    g.bench_function("prometheus", |b| {
        b.iter(|| {
            par(|_, _| {
                tg.inc();
                tg.dec();
            })
        })
    });
    g.finish();
    let oh = m::Histogram::with_opts(m::HistogramOpts::new("h", "H")).unwrap();
    let th = prometheus::Histogram::with_opts(prometheus::HistogramOpts::new("h", "H")).unwrap();
    let mut g = c.benchmark_group("metrics/histogram.observe(), 1 thread");
    let mut x = 0.0f64;
    g.bench_function("ours", |b| {
        b.iter(|| {
            x = (x + 0.0137) % 12.0;
            oh.observe(x)
        })
    });
    g.bench_function("prometheus", |b| {
        b.iter(|| {
            x = (x + 0.0137) % 12.0;
            th.observe(x)
        })
    });
    g.finish();
    let mut g = c.benchmark_group("metrics/histogram.observe(), 8 threads");
    g.throughput(Throughput::Elements(THREADS as u64 * OPS));
    g.bench_function("ours", |b| {
        b.iter(|| par(|_, i| oh.observe((i % 1200) as f64 / 100.0)))
    });
    g.bench_function("prometheus", |b| {
        b.iter(|| par(|_, i| th.observe((i % 1200) as f64 / 100.0)))
    });
    g.finish();
    let ohv = m::HistogramVec::new(m::HistogramOpts::new("hv", "H"), &["model"]).unwrap();
    let thv = prometheus::HistogramVec::new(prometheus::HistogramOpts::new("hv", "H"), &["model"])
        .unwrap();
    let mut g = c.benchmark_group("metrics/histogram_vec with_label_values().observe(), 8 threads");
    g.throughput(Throughput::Elements(THREADS as u64 * OPS));
    g.bench_function("ours", |b| {
        b.iter(|| {
            par(|t, i| {
                ohv.with_label_values(&[sites[t % 4]])
                    .observe((i % 1200) as f64 / 100.0)
            })
        })
    });
    g.bench_function("prometheus", |b| {
        b.iter(|| {
            par(|t, i| {
                thv.with_label_values(&[sites[t % 4]])
                    .observe((i % 1200) as f64 / 100.0)
            })
        })
    });
    g.finish();
    // A registry like the gateway's: a few hundred children.
    let ours_registry = m::Registry::with_prefix("wafi");
    let theirs_registry = prometheus::Registry::new_custom(Some("wafi".into()), None).unwrap();
    ours_registry.register(Box::new(ours3.clone())).unwrap();
    theirs_registry.register(Box::new(theirs3.clone())).unwrap();
    ours_registry.register(Box::new(ohv.clone())).unwrap();
    theirs_registry.register(Box::new(thv.clone())).unwrap();
    for s in 0..50 {
        for st in statuses {
            let site = format!("site{s}.example.com");
            ours3.with_label_values(&[site.as_str(), st, "GET"]).inc();
            theirs3.with_label_values(&[site.as_str(), st, "GET"]).inc();
        }
    }
    let mut g = c.benchmark_group("metrics/registry render");
    g.bench_function("ours", |b| b.iter(|| ours_registry.render().len()));
    g.bench_function("prometheus", |b| {
        b.iter(|| {
            use prometheus::Encoder as _;
            let mut out = Vec::new();
            prometheus::TextEncoder::new()
                .encode(&theirs_registry.gather(), &mut out)
                .unwrap();
            out.len()
        })
    });
    g.finish();
}

/// The WAF's collections (ARGS, REQUEST_HEADERS, TX) as indexmap held
/// them, with foldhash, against `wafi_common::ordered`: a request's 24
/// arguments added (4 names repeated), each looked up as rules name them,
/// and walked twice; TX's 40 variables set, then read and updated 400
/// times, with one removed.
fn ordered(c: &mut Criterion) {
    type Theirs<V> = indexmap::IndexMap<String, V, foldhash::fast::RandomState>;
    let names: Vec<String> = (0..24)
        .map(|i| match i % 6 {
            0 => format!("arg{}", i % 4),
            _ => format!("parameter_{i}"),
        })
        .collect();
    let mut g = c.benchmark_group("ordered map/request arguments");
    g.throughput(Throughput::Elements(names.len() as u64));
    g.bench_function("ours", |b| {
        b.iter(|| {
            let mut map = wafi_common::ordered::OrderedMap::<Vec<u32>>::default();
            for (i, n) in names.iter().enumerate() {
                map.get_or_insert_with(n.clone(), Vec::new).0.push(i as u32);
            }
            let mut found = 0;
            for n in &names {
                found += map.get(black_box(n)).map_or(0, Vec::len);
            }
            found + map.iter().count() + map.values().count()
        })
    });
    g.bench_function("indexmap+foldhash", |b| {
        b.iter(|| {
            let mut map = Theirs::<Vec<u32>>::default();
            for (i, n) in names.iter().enumerate() {
                map.entry(n.clone()).or_default().push(i as u32);
            }
            let mut found = 0;
            for n in &names {
                found += map.get(black_box(n.as_str())).map_or(0, Vec::len);
            }
            found + map.iter().count() + map.values().count()
        })
    });
    g.finish();

    let tx: Vec<String> = (0..40).map(|i| format!("tx_variable_{i}")).collect();
    let mut g = c.benchmark_group("ordered map/TX variables");
    g.throughput(Throughput::Elements(440));
    g.bench_function("ours", |b| {
        b.iter(|| {
            let mut map = wafi_common::ordered::OrderedMap::<i64>::default();
            for n in &tx {
                map.insert(n.clone(), 0);
            }
            for i in 0..400 {
                if let Some(v) = map.get_mut(black_box(&tx[i * 7 % 40])) {
                    *v += 1;
                }
            }
            map.shift_remove(&tx[3]);
            map.len()
        })
    });
    g.bench_function("indexmap+foldhash", |b| {
        b.iter(|| {
            let mut map = Theirs::<i64>::default();
            for n in &tx {
                map.insert(n.clone(), 0);
            }
            for i in 0..400 {
                if let Some(v) = map.get_mut(black_box(tx[i * 7 % 40].as_str())) {
                    *v += 1;
                }
            }
            map.shift_remove(tx[3].as_str());
            map.len()
        })
    });
    g.finish();
}

bench_group!(benches, lru, metrics, ordered);
bench_main!(benches);
