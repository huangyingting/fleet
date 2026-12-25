//! Limits of wafi-common's parsers and decoders, on hostile input: nesting
//! bounded (no stack overflow, on a thread with tokio's 2 MiB stack),
//! work linear in the input (no quadratic or exponential case), sizes
//! bounded. Time bounds are generous (a loaded CI runner) but far below
//! what the quadratic and exponential cases take.

use std::time::{Duration, Instant};

use wafi_common::{ecma_regex, glob, httpdate, idna, percent, unicode, yaml};

/// `f` on a thread with a 2 MiB stack (tokio's workers'), within `limit`.
fn bounded<T: Send + 'static>(limit: Duration, f: impl FnOnce() -> T + Send + 'static) -> T {
    // Unoptimized builds (cargo test) run far slower; a quadratic case
    // still takes far longer than this.
    let limit = if cfg!(debug_assertions) {
        limit * 20
    } else {
        limit
    };
    let started = Instant::now();
    let out = std::thread::Builder::new()
        .stack_size(2 << 20)
        .spawn(f)
        .unwrap()
        .join()
        .expect("panicked or overflowed its stack");
    let took = started.elapsed();
    assert!(took < limit, "took {took:?} (limit {limit:?})");
    out
}

/// Deeply nested groups (and classes, lookarounds, modifiers): refused
/// or read, never a stack overflow. JSON Schema's `format: regex` runs
/// this on request strings (reported 2026-12-25 and fixed: a nesting
/// limit).
#[test]
fn ecma_regex_nesting_is_bounded() {
    for open in ["(", "(?:", "(?=", "(?<!", "(?i:", "[", "(?<n>"] {
        for n in [100, 1_000, 10_000, 100_000] {
            let close = match open {
                "[" => "]",
                _ => ")",
            };
            let p = open.repeat(n) + &close.repeat(n);
            bounded(Duration::from_secs(5), move || {
                ecma_regex::check(&p).is_ok()
            });
        }
    }
    // Long but flat: fine, and linear.
    let flat = "(a)|".repeat(50_000) + "b";
    assert!(bounded(Duration::from_secs(5), move || {
        ecma_regex::is_valid(&flat)
    }));
}

/// Long labels, A-labels above all (Punycode decoding was quadratic in
/// the label, and ran before any length check: reported 2026-12-25).
#[test]
fn idna_labels_of_any_length_take_linear_time() {
    for n in [10_000usize, 50_000, 200_000] {
        // Digits that decode to a code point each (what encoding "é"
        // repeated gives), and plain ones.
        let puny = format!("{}{}", "ca", "a".repeat(n));
        let host = format!("xn--{puny}.example");
        let decode = puny.clone();
        bounded(Duration::from_secs(2), move || {
            idna::punycode::decode(&decode)
        });
        bounded(Duration::from_secs(2), move || {
            assert!(!idna::idn_hostname(&host));
            assert!(idna::to_ascii(&host, Default::default()).is_err());
            assert!(idna::to_unicode(&host, Default::default()).is_err());
            assert!(!idna::hostname(&host, true));
        });
        let long = "a".repeat(n);
        bounded(Duration::from_secs(2), move || {
            assert!(idna::to_ascii(&long, Default::default()).is_err());
            assert!(!idna::idn_hostname(&long));
        });
    }
}

/// YAML: nesting past 128 refused (flow and block), aliases counted as
/// what they repeat (a "billion laughs" refused quickly), and a document
/// within the limits read in time linear in it.
#[test]
fn yaml_limits() {
    for n in [129usize, 1_000, 100_000] {
        let flow = "[".repeat(n) + &"]".repeat(n);
        assert!(bounded(Duration::from_secs(2), move || yaml::to_json(
            &flow
        )
        .is_err()));
        let block: String = (0..n.min(5_000))
            .map(|i| format!("{}k:\n", " ".repeat(i)))
            .collect();
        assert!(bounded(Duration::from_secs(2), move || yaml::to_json(
            &block
        )
        .is_err()));
    }
    let ok = "[".repeat(100) + &"]".repeat(100);
    assert!(yaml::to_json(&ok).is_ok());
    // Ten levels of ten aliases each: 10^10 values.
    let mut laughs = String::from("a0: &a0 [lol, lol, lol, lol, lol, lol, lol, lol, lol, lol]\n");
    for i in 1..10 {
        let p = i - 1;
        laughs += &format!(
            "a{i}: &a{i} [*a{p}, *a{p}, *a{p}, *a{p}, *a{p}, *a{p}, *a{p}, *a{p}, *a{p}, *a{p}]\n"
        );
    }
    assert!(bounded(Duration::from_secs(2), move || yaml::to_json(
        &laughs
    )
    .is_err()));
    // A mapping of 200,000 keys (and one with 200,000 repeats of a key,
    // refused as a duplicate at once).
    let wide: String = (0..200_000).map(|i| format!("k{i}: {i}\n")).collect();
    assert!(bounded(Duration::from_secs(5), move || yaml::to_json(
        &wide
    )
    .is_ok()));
    let repeated = "k: 1\n".repeat(200_000);
    assert!(bounded(Duration::from_secs(5), move || yaml::to_json(
        &repeated
    )
    .is_err()));
}

/// Globs: patterns that make naive matchers exponential.
#[test]
fn glob_matching_takes_bounded_time() {
    let pattern = "a*".repeat(50) + "b";
    let name = "a".repeat(10_000);
    assert!(!bounded(Duration::from_secs(2), move || glob::matches(
        &pattern, &name
    )
    .unwrap()));
    let pattern = "*?".repeat(200) + "[!a]";
    let name = "a".repeat(5_000);
    assert!(!bounded(Duration::from_secs(2), move || glob::matches(
        &pattern, &name
    )
    .unwrap()));
}

/// Decoders on megabytes: linear.
#[test]
fn decoders_are_linear() {
    let mut big = Vec::new();
    for i in 0..1_000_000u32 {
        big.extend_from_slice(match i % 5 {
            0 => b"%",
            1 => b"%4",
            2 => b"%41",
            3 => b"+",
            _ => b"&=",
        });
    }
    bounded(Duration::from_secs(5), move || {
        let _ = percent::decode(&big);
        let pairs = percent::parse_form(&big);
        assert!(pairs.len() < big.len());
        let _ = wafi_common::base64::decode(&big);
        let _ = wafi_common::hex::decode(&big);
    });
    // NFC of a long run of combining marks (canonical ordering is a sort
    // of the run).
    let marks: String = std::iter::once('a')
        .chain((0..200_000).map(|i| ['\u{0301}', '\u{0316}', '\u{0327}', '\u{05b4}'][i % 4]))
        .collect();
    bounded(Duration::from_secs(5), move || unicode::nfc(&marks).len());
    let date = "Sun, 06 Nov 1994 08:49:37 GMT".repeat(100_000);
    bounded(Duration::from_secs(2), move || {
        assert!(httpdate::parse(&date).is_none())
    });
}
