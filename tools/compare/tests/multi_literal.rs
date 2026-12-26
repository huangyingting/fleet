//! `wafi_common::multi_literal` against aho-corasick 1.1.5 (which it
//! replaces in the WAF's prefilter, `@pm` and `@rx`): which strings of a set
//! occur in a text, overlapping, and which one a search for the first match
//! finds, ASCII case-insensitive or not, as a DFA and as an NFA (the
//! automaton over budget: a dense root only, or some dense states). Random
//! sets over a small alphabet (so strings overlap, nest and repeat), single
//! bytes and long strings included; and the CRS's own groups on the values
//! the WAF searched (benches/data).

use aho_corasick::{AhoCorasick, MatchKind};
use wafi_common::multi_literal::MultiLiteral;
use wafi_compare::{Rng, each, same};

/// The strings aho-corasick finds, by id, sorted, once each.
fn reference(patterns: &[Vec<u8>], haystack: &[u8], case_insensitive: bool) -> Vec<u32> {
    let ac = AhoCorasick::builder()
        .ascii_case_insensitive(case_insensitive)
        .match_kind(MatchKind::Standard)
        .build(patterns)
        .unwrap();
    let mut ids: Vec<u32> = ac
        .find_overlapping_iter(haystack)
        .map(|m| m.pattern().as_u32())
        .collect();
    // aho-corasick reports an empty string once per position; ours once.
    if patterns.iter().any(|p| p.is_empty()) {
        ids.extend(
            patterns
                .iter()
                .enumerate()
                .filter(|(_, p)| p.is_empty())
                .map(|(i, _)| i as u32),
        );
    }
    ids.sort_unstable();
    ids.dedup();
    ids
}

fn word(rng: &mut Rng, len: usize) -> Vec<u8> {
    const ALPHABET: &[u8] = b"abAB- \x00\xff";
    (0..len)
        .map(|_| ALPHABET[rng.usize(..ALPHABET.len())])
        .collect()
}

#[test]
fn random_sets_agree() {
    each(
        "multi-literal sets",
        20_000,
        |rng: &mut Rng, _| {
            let patterns: Vec<Vec<u8>> = (0..rng.usize(1..40))
                .map(|_| {
                    let len = match rng.u8(..10) {
                        0 => rng.usize(10..30),
                        1 => 0,
                        _ => rng.usize(1..5),
                    };
                    word(rng, len)
                })
                .collect();
            let haystacks: Vec<Vec<u8>> = (0..8)
                .map(|_| {
                    let len = rng.usize(0..64);
                    word(rng, len)
                })
                .collect();
            (patterns, haystacks, rng.bool())
        },
        |(patterns, haystacks, case_insensitive): &(Vec<Vec<u8>>, Vec<Vec<u8>>, bool)| {
            for budget in [usize::MAX, 0, 1024] {
                let ours = MultiLiteral::with_budget(patterns, *case_insensitive, budget);
                let theirs = AhoCorasick::builder()
                    .ascii_case_insensitive(*case_insensitive)
                    .match_kind(MatchKind::Standard)
                    .build(patterns)
                    .unwrap();
                for hay in haystacks {
                    same(
                        "found",
                        ours.find_all(hay),
                        reference(patterns, hay, *case_insensitive),
                    )?;
                    same(
                        "first",
                        ours.find(hay),
                        theirs.find(hay).map(|m| m.pattern().as_u32()),
                    )?;
                    same("any", ours.is_match(hay), theirs.is_match(hay))?;
                }
            }
            Ok(())
        },
    );
}

#[test]
fn the_crs_groups_agree_on_the_wafs_values() {
    let groups = crs_groups();
    let haystacks = crs_haystacks();
    for (group, patterns) in groups.iter().enumerate() {
        if patterns.is_empty() {
            continue;
        }
        let ours = MultiLiteral::new(patterns, true);
        let theirs = AhoCorasick::builder()
            .ascii_case_insensitive(true)
            .match_kind(MatchKind::Standard)
            .build(patterns)
            .unwrap();
        for (g, hay, _) in &haystacks {
            if *g != group {
                continue;
            }
            let mut want: Vec<u32> = theirs
                .find_overlapping_iter(hay)
                .map(|m| m.pattern().as_u32())
                .collect();
            want.sort_unstable();
            want.dedup();
            assert_eq!(ours.find_all(hay), want, "group {group}");
        }
    }
}

/// The CRS's literal groups (benches/data/crs-literals.tsv: group, string
/// in hex, rule slots).
fn crs_groups() -> Vec<Vec<Vec<u8>>> {
    let text = include_str!("../benches/data/crs-literals.tsv");
    let mut groups: Vec<Vec<Vec<u8>>> = Vec::new();
    for line in text.lines() {
        let mut fields = line.split('\t');
        let group: usize = fields.next().unwrap().parse().unwrap();
        let string = wafi_common::hex::decode(fields.next().unwrap().as_bytes()).unwrap();
        if groups.len() <= group {
            groups.resize(group + 1, Vec::new());
        }
        groups[group].push(string);
    }
    groups
}

/// The values the WAF searched, by group, with how often.
fn crs_haystacks() -> Vec<(usize, Vec<u8>, usize)> {
    include_str!("../benches/data/crs-haystacks.tsv")
        .lines()
        .map(|line| {
            let mut fields = line.split('\t');
            let group = fields.next().unwrap().parse().unwrap();
            let hay = wafi_common::hex::decode(fields.next().unwrap().as_bytes()).unwrap();
            let count = fields.next().unwrap().parse().unwrap();
            (group, hay, count)
        })
        .collect()
}
