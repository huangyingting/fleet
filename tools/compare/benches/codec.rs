//! wafi-common's codecs against the crates they replaced: hex 0.4.3,
//! base64 0.22.1, percent-encoding 2.3.2, form_urlencoded 1.2.3; the
//! sizes and inputs ~/wafi-work/perf-common measured (16 B to 64 KiB,
//! the 16-byte traceparent, typical queries and forms). Each group has
//! `ours` and the crate's name; `WAFI_SIMD=portable` (and `--features
//! soft`) compares portable code with portable code.

#[macro_use]
mod harness;

use base64::Engine as _;
use harness::{Criterion, Throughput, black_box};

/// Bytes that are not all alike (as perf-common's).
fn data(n: usize) -> Vec<u8> {
    (0..n)
        .map(|i| (i as u32).wrapping_mul(2_654_435_761).rotate_left(7) as u8)
        .collect()
}

const SIZES: [usize; 6] = [16, 32, 48, 64, 1024, 65536];

fn hex(c: &mut Criterion) {
    for n in SIZES {
        let d = data(n);
        let h = ::hex::encode(&d);
        let mut g = c.benchmark_group(format!("hex::encode/{n}"));
        g.throughput(Throughput::Bytes(n as u64));
        g.bench_function("ours", |b| {
            b.iter(|| wafi_common::hex::encode(black_box(&d)))
        });
        g.bench_function("hex", |b| b.iter(|| ::hex::encode(black_box(&d))));
        g.finish();
        let mut g = c.benchmark_group(format!("hex::decode/{n}"));
        g.throughput(Throughput::Bytes(n as u64));
        g.bench_function("ours", |b| {
            b.iter(|| wafi_common::hex::decode(black_box(&h)).unwrap())
        });
        g.bench_function("hex", |b| b.iter(|| ::hex::decode(black_box(&h)).unwrap()));
        g.finish();
    }
    // A traceparent's trace id.
    let t = &::hex::encode(data(16))[..32];
    let mut g = c.benchmark_group("hex::decode_to_slice/traceparent");
    g.bench_function("ours", |b| {
        b.iter(|| {
            let mut o = [0u8; 16];
            wafi_common::hex::decode_to_slice(black_box(t), &mut o).unwrap();
            o
        })
    });
    g.bench_function("hex", |b| {
        b.iter(|| {
            let mut o = [0u8; 16];
            ::hex::decode_to_slice(black_box(t), &mut o).unwrap();
            o
        })
    });
    g.finish();
}

fn base64(c: &mut Criterion) {
    let standard = base64::engine::general_purpose::STANDARD;
    let url = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    for n in SIZES {
        let d = data(n);
        let (s, u) = (standard.encode(&d), url.encode(&d));
        let mut g = c.benchmark_group(format!("base64::encode/{n}"));
        g.throughput(Throughput::Bytes(n as u64));
        g.bench_function("ours", |b| {
            b.iter(|| wafi_common::base64::encode(black_box(&d)))
        });
        g.bench_function("base64", |b| b.iter(|| standard.encode(black_box(&d))));
        g.finish();
        let mut g = c.benchmark_group(format!("base64::encode_url/{n}"));
        g.throughput(Throughput::Bytes(n as u64));
        g.bench_function("ours", |b| {
            b.iter(|| wafi_common::base64::encode_url(black_box(&d)))
        });
        g.bench_function("base64", |b| b.iter(|| url.encode(black_box(&d))));
        g.finish();
        let mut g = c.benchmark_group(format!("base64::decode/{n}"));
        g.throughput(Throughput::Bytes(n as u64));
        g.bench_function("ours", |b| {
            b.iter(|| wafi_common::base64::decode(black_box(&s)).unwrap())
        });
        g.bench_function("base64", |b| {
            b.iter(|| standard.decode(black_box(&s)).unwrap())
        });
        g.finish();
        let mut g = c.benchmark_group(format!("base64::decode_url/{n}"));
        g.throughput(Throughput::Bytes(n as u64));
        g.bench_function("ours", |b| {
            b.iter(|| wafi_common::base64::decode_url(black_box(&u)).unwrap())
        });
        g.bench_function("base64", |b| b.iter(|| url.decode(black_box(&u)).unwrap()));
        g.finish();
    }
}

fn percent(c: &mut Criterion) {
    let queries: [(&str, Vec<u8>); 3] = [
        (
            "query mixed",
            b"q=hello%20world&lang=en-US&page=2&filter=%7B%22a%22%3A1%7D&utm_source=news%2Fletter"
                .to_vec(),
        ),
        ("plain 1 KB", b"abcdefghij".repeat(100)),
        ("escaped 1 KB", b"%3C%73%63%72%69%70%74%3E".repeat(42)),
    ];
    for (name, q) in &queries {
        let mut g = c.benchmark_group(format!("percent::decode/{name}"));
        g.throughput(Throughput::Bytes(q.len() as u64));
        g.bench_function("ours", |b| {
            b.iter(|| wafi_common::percent::decode(black_box(q)).len())
        });
        g.bench_function("percent-encoding", |b| {
            b.iter(|| {
                let c: std::borrow::Cow<[u8]> =
                    percent_encoding::percent_decode(black_box(q)).into();
                c.len()
            })
        });
        g.finish();
    }
    let form = b"grant_type=client_credentials&client_id=abc%2Bdef&scope=https%3A%2F%2Fexample.com%2F.default&name=John+Smith&x=";
    let mut g = c.benchmark_group("percent::parse_form");
    g.bench_function("ours", |b| {
        b.iter(|| wafi_common::percent::parse_form(black_box(form)))
    });
    g.bench_function("form_urlencoded", |b| {
        b.iter(|| {
            form_urlencoded::parse(black_box(form))
                .map(|(a, b)| (a.into_owned(), b.into_owned()))
                .collect::<Vec<_>>()
        })
    });
    g.finish();
    let pairs = [
        ("grant_type", "client_credentials"),
        ("client_id", "abc+def"),
        ("scope", "https://example.com/.default"),
        (
            "assertion",
            "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiIxMjM0In0.c2lnbmF0dXJl",
        ),
    ];
    let mut g = c.benchmark_group("percent::form");
    g.bench_function("ours", |b| {
        b.iter(|| wafi_common::percent::form(black_box(pairs)))
    });
    g.bench_function("form_urlencoded", |b| {
        b.iter(|| {
            let mut s = form_urlencoded::Serializer::new(String::new());
            for (k, v) in black_box(&pairs) {
                s.append_pair(k, v);
            }
            s.finish()
        })
    });
    g.finish();
}

bench_group!(benches, hex, base64, percent);
bench_main!(benches);
