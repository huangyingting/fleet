//! `wafi_common::{httpdate, glob, rand, util::ct_eq}` against `httpdate`
//! 1.0.4, `glob` 0.3.4, `fastrand` 2.5.0 and `subtle` 2.6.1.
//!
//! Deliberate differences (README.md lists them all):
//! - `httpdate`: see src/diff/httpdate.rs (shared with the fuzz target).
//! - `glob::matches` finds a malformed class (`[` unclosed) only when
//!   matching reaches it, and says no match before that; `glob` refuses
//!   the pattern. `glob::glob` reads a final `**` as every file below
//!   (as ModSecurity's `Include` wants them), not entering linked
//!   directories; `glob` reads it as every directory.
//! - `rand` is another generator (wyrand, as `fastrand` is, but its own
//!   stream): compared by its distribution, not its values.

use std::time::{Duration, UNIX_EPOCH};

use wafi_common::{glob, httpdate, rand, util::ct_eq};
use wafi_compare::{self as compare, Rng, each, same};

const DAYS: [&str; 7] = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"];
const LONG: [&str; 7] = [
    "Monday",
    "Tuesday",
    "Wednesday",
    "Thursday",
    "Friday",
    "Saturday",
    "Sunday",
];
const MONTHS: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];

/// A date in one of the three forms: mostly right, sometimes with a wrong
/// weekday, an impossible day or time, a year out of range, or an edit.
fn date(rng: &mut Rng, _: usize) -> String {
    let secs = match rng.u8(..4) {
        0 => rng.u64(0..253_402_300_800), // to 9999
        1 => rng.u64(0..4_102_444_800),   // to 2100
        _ => rng.u64(0..2_000_000_000),
    };
    let t = UNIX_EPOCH + Duration::from_secs(secs);
    let fixdate = httpdate::format(t);
    let [w, d, mon, y, clock]: [&str; 5] = fixdate
        .trim_end_matches(" GMT")
        .split([' ', ','])
        .filter(|p| !p.is_empty())
        .collect::<Vec<_>>()
        .try_into()
        .unwrap();
    let wi = DAYS.iter().position(|x| *x == w).unwrap();
    let (mut w, mut d, mut mon, mut y, mut clock) = (
        w.to_string(),
        d.to_string(),
        mon.to_string(),
        y.to_string(),
        clock.to_string(),
    );
    match rng.u8(..12) {
        0 => w = DAYS[rng.usize(..7)].into(),
        1 => d = format!("{:02}", rng.u8(0..40)),
        2 => mon = MONTHS[rng.usize(..12)].into(),
        3 => y = format!("{:04}", rng.u16(0..10000)),
        4 => {
            clock = format!(
                "{:02}:{:02}:{:02}",
                rng.u8(0..26),
                rng.u8(0..62),
                rng.u8(0..62)
            )
        }
        _ => {}
    }
    let long = LONG[DAYS.iter().position(|x| *x == w).unwrap_or(wi)];
    let text = match rng.u8(..3) {
        0 => format!("{w}, {d} {mon} {y} {clock} GMT"),
        1 => format!("{long}, {d}-{mon}-{} {clock} GMT", &y[2..]),
        _ => {
            let day: u8 = d.parse().unwrap_or(1);
            format!("{w} {mon} {day:>2} {clock} {y}")
        }
    };
    if rng.u8(..4) == 0 {
        let edited = compare::mutate(rng, text.as_bytes(), b" ,-:0123456789GMTabc");
        String::from_utf8_lossy(&edited).into_owned()
    } else {
        text
    }
}

#[test]
fn httpdate_agrees() {
    each("httpdate", 200_000, date, |text| {
        wafi_compare::diff::httpdate::compare(text)
    });
    // Formatting every second boundary of interest.
    for secs in [
        0,
        1,
        86_399,
        86_400,
        951_782_400,
        4_107_542_400,
        253_402_300_799,
    ] {
        let t = UNIX_EPOCH + Duration::from_secs(secs);
        assert_eq!(httpdate::format(t), ::httpdate::fmt_http_date(t), "{secs}");
    }
}

/// A glob pattern for one path component and a name to match it with.
fn pattern_and_name(rng: &mut Rng, _: usize) -> (String, String) {
    let name_alphabet = b"abcxyz.-_019*?[]!";
    let len = rng.usize(0..12);
    let name = compare::from_alphabet(rng, name_alphabet, len);
    let mut pattern = Vec::new();
    for _ in 0..rng.usize(0..8) {
        match rng.u8(..10) {
            0 => pattern.push(b'*'),
            1 => pattern.push(b'?'),
            2 => {
                pattern.push(b'[');
                if rng.bool() {
                    pattern.push(b'!');
                }
                for _ in 0..rng.usize(0..4) {
                    pattern.push(name_alphabet[rng.usize(..name_alphabet.len())]);
                    if rng.u8(..3) == 0 {
                        pattern.push(b'-');
                    }
                }
                if rng.u8(..8) != 0 {
                    pattern.push(b']');
                }
            }
            3 if !name.is_empty() => {
                let i = rng.usize(..name.len());
                pattern.push(name[i]);
            }
            _ => pattern.push(name_alphabet[rng.usize(..name_alphabet.len() - 5)]),
        }
    }
    (
        String::from_utf8(pattern).unwrap(),
        String::from_utf8(name).unwrap(),
    )
}

/// Patterns whose meaning the crates define differently, left out of the
/// comparison (README.md): `glob` refuses `**` inside a component and
/// patterns with `[` it cannot close at once, and reads `[!]` and `[]]`
/// by rules of its own.
fn comparable(pattern: &str) -> bool {
    !pattern.contains("**") && !pattern.contains("[]") && !pattern.contains("[!]")
}

#[test]
fn glob_matching_agrees() {
    each("glob", 200_000, pattern_and_name, |(pattern, name)| {
        if !comparable(pattern) {
            return Ok(());
        }
        let theirs = ::glob::Pattern::new(pattern).map(|p| p.matches(name));
        let ours = glob::matches(pattern, name);
        match (ours, theirs) {
            (Ok(a), Ok(b)) => same("matches", a, b),
            (Err(_), Err(_)) => Ok(()),
            // A class it did not reach (see above).
            (Ok(false), Err(_)) => Ok(()),
            (a, b) => Err(format!("ours {a:?}, theirs {b:?}")),
        }
    });
    // Escaped text matches itself only.
    each(
        "glob escape",
        20_000,
        |rng, _| {
            let len = rng.usize(0..10);
            String::from_utf8(compare::from_alphabet(rng, b"ab*?[]!-", len)).unwrap()
        },
        |text| {
            let escaped = glob::escape(text);
            same("escape", escaped.clone(), ::glob::Pattern::escape(text))?;
            same("matches itself", glob::matches(&escaped, text), Ok(true))
        },
    );
}

/// `glob::glob` over a directory tree, against `glob::glob`.
#[test]
fn glob_walking_agrees() {
    let root = std::env::temp_dir().join(format!("wafi-compare-glob-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    for path in [
        "rules/a.conf",
        "rules/b.conf",
        "rules/b.conf.bak",
        "rules/.hidden.conf",
        "rules/sub/c.conf",
        "rules/sub/deeper/d.conf",
        "rules/sub/deeper/e.data",
        "rules/x[1].conf",
        "other/f.conf",
        "other/g.txt",
        "empty/.keep",
    ] {
        let p = root.join(path);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(&p, path).unwrap();
    }
    std::os::unix::fs::symlink(root.join("other"), root.join("rules/link")).unwrap();
    let base = root.to_str().unwrap();
    for pattern in [
        "rules/*.conf",
        "rules/*",
        "rules/?.conf",
        "rules/[ab].conf",
        "rules/[!a].conf",
        "rules/**/*.conf",
        "**/*.conf",
        "*/*.conf",
        "*/sub/*/*",
        "rules/x[[]1].conf",
        "rules/nothing*",
        "missing/*.conf",
        "rules/a.conf",
        "rules/sub",
        "*",
        "rules/link/*",
    ] {
        let full = format!("{base}/{pattern}");
        let theirs: Vec<_> = ::glob::glob(&full)
            .unwrap()
            .filter_map(Result::ok)
            .collect();
        let ours = glob::glob(&full).unwrap();
        assert_eq!(ours, theirs, "{pattern}");
    }
    // A final `**`: every file below, links followed (see above).
    let below = glob::glob(&format!("{base}/rules/**")).unwrap();
    let files: Vec<_> = ::glob::glob(&format!("{base}/rules/**/*"))
        .unwrap()
        .filter_map(Result::ok)
        .filter(|p| p.is_file() && !p.starts_with(format!("{base}/rules/link")))
        .collect();
    assert_eq!(below, files);
    std::fs::remove_dir_all(&root).unwrap();
}

/// Uniform in every range (a chi-squared test at 0.1%, as `fastrand`
/// passes it too), never outside, the whole range of each type reached.
#[test]
fn rand_is_uniform_like_fastrand() {
    // Critical chi-squared values at p = 0.001 for k - 1 degrees of freedom.
    let critical = |k: usize| match k {
        2 => 10.83,
        7 => 24.32,
        10 => 27.88,
        100 => 148.2,
        _ => unreachable!(),
    };
    let chi2 = |counts: &[u64], n: u64| {
        let want = n as f64 / counts.len() as f64;
        counts
            .iter()
            .map(|&c| (c as f64 - want).powi(2) / want)
            .sum::<f64>()
    };
    let n = 1_000_000u64;
    for k in [2usize, 7, 10, 100] {
        let (mut ours, mut theirs) = (vec![0u64; k], vec![0u64; k]);
        for _ in 0..n {
            ours[rand::usize(0..k)] += 1;
            theirs[fastrand::usize(0..k)] += 1;
        }
        assert!(chi2(&theirs, n) < critical(k), "fastrand itself: {k}");
        assert!(
            chi2(&ours, n) < critical(k),
            "rand::usize(0..{k}): {ours:?}"
        );
    }
    // Bounds, including the edges of each type.
    for _ in 0..100_000 {
        assert!((5..9).contains(&rand::u32(5..9)));
        assert!((250..=255).contains(&rand::u8(250..)));
        assert!(rand::u64(u64::MAX - 1..) >= u64::MAX - 1);
        assert_eq!(rand::u8(7..=7), 7);
        let f = rand::f64();
        assert!((0.0..1.0).contains(&f));
    }
    // Every bit of a whole-type draw varies.
    let (mut ones, mut zeros) = (0u64, 0u64);
    for _ in 0..1000 {
        let v = rand::u64(..);
        ones |= v;
        zeros |= !v;
    }
    assert_eq!((ones, zeros), (u64::MAX, u64::MAX));
    // Threads draw different streams.
    let a: Vec<u64> = std::thread::spawn(|| (0..4).map(|_| rand::u64(..)).collect())
        .join()
        .unwrap();
    let b: Vec<u64> = (0..4).map(|_| rand::u64(..)).collect();
    assert_ne!(a, b);
}

#[test]
fn ct_eq_agrees() {
    use subtle::ConstantTimeEq;
    each(
        "ct_eq",
        200_000,
        |rng, _| {
            let len = rng.usize(0..100);
            let a = compare::bytes(rng, len);
            let b = match rng.u8(..4) {
                0 => compare::bytes(rng, len),
                1 => compare::mutate(rng, &a, &[]),
                _ => {
                    let mut b = a.clone();
                    if !b.is_empty() && rng.bool() {
                        let i = rng.usize(..b.len());
                        b[i] ^= 1 << rng.u8(..8);
                    }
                    b
                }
            };
            (a, b)
        },
        |(a, b)| same("ct_eq", ct_eq(a, b), bool::from(a.ct_eq(b))),
    );
}
