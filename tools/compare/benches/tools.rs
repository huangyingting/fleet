//! wafi-common's tools against the crates they replaced: httpdate 1.0.4,
//! glob 0.3.4, fastrand 2.5.0, subtle 2.6.1; the cases
//! ~/wafi-work/perf-common measured.

#[macro_use]
mod harness;

use std::time::{Duration, UNIX_EPOCH};

use harness::{Criterion, black_box};
use subtle::ConstantTimeEq as _;

fn httpdate(c: &mut Criterion) {
    for (name, text) in [
        ("IMF-fixdate", "Sun, 06 Nov 1994 08:49:37 GMT"),
        ("RFC 850", "Sunday, 06-Nov-94 08:49:37 GMT"),
        ("asctime", "Sun Nov  6 08:49:37 1994"),
    ] {
        let mut g = c.benchmark_group(format!("httpdate::parse/{name}"));
        g.bench_function("ours", |b| {
            b.iter(|| wafi_common::httpdate::parse(black_box(text)))
        });
        g.bench_function("httpdate", |b| {
            b.iter(|| ::httpdate::parse_http_date(black_box(text)).ok())
        });
        g.finish();
    }
    let t = UNIX_EPOCH + Duration::from_secs(784_111_777);
    let mut g = c.benchmark_group("httpdate::format");
    g.bench_function("ours", |b| {
        b.iter(|| wafi_common::httpdate::format(black_box(t)))
    });
    g.bench_function("httpdate", |b| {
        b.iter(|| ::httpdate::fmt_http_date(black_box(t)))
    });
    g.finish();
}

/// The names of the CRS rule files and others (220 names).
fn names() -> Vec<String> {
    let mut names: Vec<String> = (900..1000)
        .map(|n| format!("REQUEST-{n}-APPLICATION-ATTACK-{}.conf", n % 7))
        .collect();
    names.extend((0..100).map(|n| format!("RESPONSE-{n:03}-DATA-LEAKAGES.data")));
    names.extend((0..20).map(|n| format!("file{n}.txt")));
    names
}

fn glob(c: &mut Criterion) {
    let names = names();
    for pattern in ["*.conf", "REQUEST-9[0-4]?-*-*.conf"] {
        let compiled = ::glob::Pattern::new(pattern).unwrap();
        let mut g = c.benchmark_group(format!("glob::matches/{pattern} over 220 names"));
        g.bench_function("ours", |b| {
            b.iter(|| {
                names
                    .iter()
                    .filter(|n| wafi_common::glob::matches(pattern, n).unwrap())
                    .count()
            })
        });
        // As the parser used it: a pattern compiled once, then matched.
        g.bench_function("glob", |b| {
            b.iter(|| names.iter().filter(|n| compiled.matches(n)).count())
        });
        g.finish();
    }
    // A rules directory: 100 files, and 100 more below.
    let root = std::env::temp_dir().join(format!("wafi-bench-glob-{}", std::process::id()));
    for i in 0..100 {
        for dir in ["rules", "rules/sub"] {
            let p = root.join(dir);
            std::fs::create_dir_all(&p).unwrap();
            std::fs::write(p.join(format!("r{i:03}.conf")), "").unwrap();
        }
    }
    for pattern in ["rules/*.conf", "rules/**/*.conf"] {
        let full = format!("{}/{pattern}", root.display());
        let mut g = c.benchmark_group(format!("glob::glob/{pattern}"));
        g.bench_function("ours", |b| {
            b.iter(|| wafi_common::glob::glob(black_box(&full)).unwrap().len())
        });
        g.bench_function("glob", |b| {
            b.iter(|| ::glob::glob(black_box(&full)).unwrap().count())
        });
        g.finish();
    }
    let _ = std::fs::remove_dir_all(&root);
}

fn rand(c: &mut Criterion) {
    let mut g = c.benchmark_group("rand::u64(..)");
    g.bench_function("ours", |b| b.iter(|| wafi_common::rand::u64(..)));
    g.bench_function("fastrand", |b| b.iter(|| fastrand::u64(..)));
    g.finish();
    let mut g = c.benchmark_group("rand::usize(..n)");
    g.bench_function("ours", |b| {
        b.iter(|| wafi_common::rand::usize(..black_box(1000)))
    });
    g.bench_function("fastrand", |b| {
        b.iter(|| fastrand::usize(..black_box(1000)))
    });
    g.finish();
    let mut g = c.benchmark_group("rand::u32(..n)");
    g.bench_function("ours", |b| {
        b.iter(|| wafi_common::rand::u32(..black_box(1000)))
    });
    g.bench_function("fastrand", |b| b.iter(|| fastrand::u32(..black_box(1000))));
    g.finish();
    let mut g = c.benchmark_group("rand::f64()");
    g.bench_function("ours", |b| b.iter(wafi_common::rand::f64));
    g.bench_function("fastrand", |b| b.iter(fastrand::f64));
    g.finish();
}

fn ct_eq(c: &mut Criterion) {
    for n in [32usize, 1024] {
        let a: Vec<u8> = (0..n).map(|i| i as u8).collect();
        let x = a.clone();
        let mut g = c.benchmark_group(format!("ct_eq/{n}"));
        g.bench_function("ours", |b| {
            b.iter(|| wafi_common::util::ct_eq(black_box(&a), black_box(&x)))
        });
        g.bench_function("subtle", |b| {
            b.iter(|| bool::from(black_box(&a[..]).ct_eq(black_box(&x[..]))))
        });
        g.finish();
    }
}

/// Forms with serde, ours against serde_urlencoded 0.7.1: an admin query
/// read into a struct, an OAuth token request written from pairs.
fn form(c: &mut Criterion) {
    #[derive(serde::Deserialize)]
    #[allow(dead_code)]
    struct Q {
        site: Option<String>,
        prefix: Option<String>,
        #[serde(default)]
        top: usize,
        #[serde(default)]
        bans: bool,
    }
    let query = "site=shop.example.com&prefix=%2Fapi%2Fv1%2Forders&top=50&bans=true";
    let mut g = c.benchmark_group("form/read a query into a struct");
    g.throughput(harness::Throughput::Bytes(query.len() as u64));
    g.bench_function("ours", |b| {
        b.iter(|| {
            wafi_common::form::from_str::<Q>(black_box(query))
                .unwrap()
                .top
        })
    });
    g.bench_function("serde_urlencoded", |b| {
        b.iter(|| {
            serde_urlencoded::from_str::<Q>(black_box(query))
                .unwrap()
                .top
        })
    });
    g.finish();
    let pairs = [
        ("grant_type", "authorization_code"),
        ("code", "SplxlOBeZQQYbYS6WxSbIA"),
        (
            "redirect_uri",
            "https://gateway.example.com/.auth/callback?x=1",
        ),
        ("client_id", "s6BhdRkqt3"),
        (
            "code_verifier",
            "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk",
        ),
    ];
    let mut g = c.benchmark_group("form/write a token request");
    g.bench_function("ours", |b| {
        b.iter(|| {
            wafi_common::form::to_string(black_box(&pairs))
                .unwrap()
                .len()
        })
    });
    g.bench_function("serde_urlencoded", |b| {
        b.iter(|| {
            serde_urlencoded::to_string(black_box(&pairs))
                .unwrap()
                .len()
        })
    });
    g.finish();
}

bench_group!(benches, httpdate, glob, rand, ct_eq, form);
bench_main!(benches);
