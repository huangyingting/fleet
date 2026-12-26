//! The WAF's multi-literal matcher (wafi-common's `multi_literal`, behind
//! its prefilter, `@pm` and `@rx`): strings parted by NUL, then the text
//! after a NUL pair; the first byte picks case folding and the automaton (a
//! DFA, an NFA with a dense root, or one with a few dense states). What
//! it finds, all of it and the first, is what a naive search finds.
#![no_main]

use libfuzzer_sys::fuzz_target;
use wafi_common::multi_literal::MultiLiteral;

fn fold(bytes: &[u8], case_insensitive: bool) -> Vec<u8> {
    if case_insensitive {
        bytes.to_ascii_lowercase()
    } else {
        bytes.to_vec()
    }
}

fuzz_target!(|data: &[u8]| {
    let Some((&flags, data)) = data.split_first() else {
        return;
    };
    let case_insensitive = flags & 1 != 0;
    let budget = [usize::MAX, 0, 512, 4096][usize::from(flags >> 1 & 3)];
    let at = data.windows(2).position(|w| w == [0, 0]);
    let (strings, haystack) = match at {
        Some(at) => (&data[..at], &data[at + 2..]),
        None => (data, &[][..]),
    };
    let patterns: Vec<&[u8]> = strings.split(|&b| b == 0).take(256).collect();
    let m = MultiLiteral::with_budget(&patterns, case_insensitive, budget);

    let hay = fold(haystack, case_insensitive);
    let found_at = |p: &[u8]| {
        let p = fold(p, case_insensitive);
        (p.len()..=hay.len()).find(|&end| hay[end - p.len()..end] == p[..])
    };
    let want: Vec<u32> = (0..patterns.len() as u32)
        .filter(|&i| found_at(patterns[i as usize]).is_some())
        .collect();
    assert_eq!(m.find_all(haystack), want);
    assert_eq!(m.is_match(haystack), !want.is_empty());
    // The first: earliest end, then longest, then first given.
    let first = want.iter().copied().min_by_key(|&i| {
        let p = patterns[i as usize];
        (found_at(p), std::cmp::Reverse(p.len()), i)
    });
    assert_eq!(m.find(haystack), first);
});
