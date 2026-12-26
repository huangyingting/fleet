//! Which rules' regexes a value can match at all, found for all of them at
//! once.
//!
//! Most CRS regexes need one of a few strings in any value they match
//! (`union.*?select.*?from` needs `union`; an alternation of PHP functions
//! needs one of their names): what the operator's
//! [`required_literals`](crate::operators::Operator::required_literals) are.
//! Most values hold none of them, yet each such rule runs its regex on each
//! of them to find that out.
//!
//! Instead, for every transformation chain, the strings of all the rules with
//! that chain go into one automaton. One pass of it over a value transformed
//! by the chain marks the rules whose strings occur ([`ValueCache`] keeps the
//! marks with the value), and a rule whose mark is missing does not match,
//! without searching. A rule takes part through the slot it was given among
//! the rules with its chain in its phase, its group
//! ([`RulePlan::literal_slot`](super::plan::RulePlan)).
//!
//! [`ValueCache`]: super::values::ValueCache

use std::collections::HashMap;

use wafi_common::multi_literal::MultiLiteral;

use super::plan::RulePlan;
use super::ruleset::CompiledRule;

/// Values longer than this are taken to hold every string: a long value can
/// end strings at a great many positions, each marking rules, and a regex
/// prefilter handles a long value well on its own.
const MAX_HAYSTACK: usize = 16 << 10;

/// The largest DFA a group gets, in bytes; a larger one is an NFA. The CRS's
/// groups (CRS 4.32) take about 19.5 MB with this, all DFAs.
const MAX_DFA: usize = 8 << 20;

/// The strings of the rules with one transformation chain.
pub(crate) struct ChainLiterals {
    group: u32,
    searcher: MultiLiteral,
    /// For each of the searcher's outputs, the slots of the rules its
    /// strings serve: a bit per slot, [`words`](Self::words) words per
    /// output.
    serves: Vec<u64>,
    words: usize,
}

impl ChainLiterals {
    /// Identifier of this chain's literal group.
    #[inline]
    pub(crate) fn group(&self) -> u32 {
        self.group
    }

    /// How many words the marks of a value take.
    #[inline]
    pub(crate) fn words(&self) -> usize {
        self.words
    }

    /// Set in `marks` ([`words`](Self::words) words) the slot of every rule
    /// one of whose strings `haystack` holds.
    pub(crate) fn mark(&self, haystack: &[u8], marks: &mut [u64]) {
        if haystack.len() > MAX_HAYSTACK {
            marks.fill(!0);
            return;
        }
        let words = self.words;
        // A string repeated (`aaa` holding `a`) reports its output in a row.
        let mut last = u32::MAX;
        self.searcher.scan(haystack, |output| {
            if output == last {
                return;
            }
            last = output;
            let at = output as usize * words;
            for (mark, serves) in marks.iter_mut().zip(&self.serves[at..at + words]) {
                *mark |= serves;
            }
        });
    }
}

/// The strings of the rules with one chain in one phase, as they are
/// gathered: each string with the slots it serves, where each string is, and
/// how many slots there are.
#[derive(Default)]
struct Gathered<'a> {
    strings: Vec<(&'a [u8], Vec<u32>)>,
    index: HashMap<&'a [u8], usize>,
    slots: u32,
}

/// Give every rule that can take part a group, its phase's rules with its
/// chain, and a slot in it (in its plan); and build each group's automaton,
/// indexed by group.
pub(super) fn prepare<'a>(
    phases: impl Iterator<Item = (&'a [CompiledRule], &'a mut [RulePlan])>,
) -> Vec<Option<ChainLiterals>> {
    let mut groups: Vec<Gathered<'a>> = Vec::new();
    for (rules, plans) in phases {
        // This phase's group of each chain.
        let mut of_chain: HashMap<u32, usize> = HashMap::new();
        for (rule, plan) in rules.iter().zip(plans.iter_mut()) {
            let chain = rule.transformations.id();
            // A multiMatch rule tests every stage of its chain: with a slot
            // at each, the stages of every value would be transformed and
            // searched up front, which costs more than the rule saves.
            if chain == 0 || rule.multi_match || rule.operand_has_macro || rule.operand_unresolvable
            {
                continue;
            }
            // An empty string is in every value: such a rule marks nothing.
            let Some(literals) = rule
                .operator
                .required_literals()
                .filter(|literals| literals.iter().all(|literal| !literal.is_empty()))
            else {
                continue;
            };
            let group = *of_chain.entry(chain).or_insert_with(|| {
                groups.push(Gathered::default());
                groups.len() - 1
            });
            let gathered = &mut groups[group];
            let slot = gathered.slots;
            gathered.slots += 1;
            plan.literal_slot = Some((group as u32, slot));
            for literal in literals {
                let at = *gathered.index.entry(literal).or_insert_with(|| {
                    gathered.strings.push((literal, Vec::new()));
                    gathered.strings.len() - 1
                });
                gathered.strings[at].1.push(slot);
            }
        }
    }
    groups
        .into_iter()
        .enumerate()
        .map(|(group, Gathered { strings, slots, .. })| {
            let words = (slots as usize).div_ceil(64);
            // A DFA: a pass over a value costs a table lookup a byte. One
            // larger than MAX_DFA is an NFA, slower and much smaller.
            let searcher = MultiLiteral::with_budget(strings.iter().map(|(s, _)| s), true, MAX_DFA);
            let mut serves = vec![0u64; searcher.output_count() * words];
            for output in 0..searcher.output_count() {
                if let Some(parent) = searcher.output_parent(output as u32) {
                    let (src, dst) = (parent as usize * words, output * words);
                    serves.copy_within(src..src + words, dst);
                }
                for &id in searcher.output_own(output as u32) {
                    for &slot in &strings[id as usize].1 {
                        serves[output * words + slot as usize / 64] |= 1 << (slot % 64);
                    }
                }
            }
            Some(ChainLiterals {
                group: group as u32,
                searcher,
                serves,
                words,
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use crate::engine::ruleset::CompiledRuleset;
    use crate::engine::transaction::Transaction;
    use std::sync::Arc;

    /// The rules that matched a GET of `uri` (phase 2, query arguments).
    fn matched(rules: &str, uri: &str) -> Vec<String> {
        let ruleset = Arc::new(CompiledRuleset::from_string(rules).unwrap());
        let mut tx = Transaction::new(ruleset, 403);
        tx.process_uri(uri, "GET", "HTTP/1.1").unwrap();
        tx.process_request_headers().unwrap();
        tx.process_request_body().unwrap();
        tx.matched_rules().to_vec()
    }

    /// Rules sharing a chain, whose regexes need strings (`union`, `select`,
    /// `<script`), with a phrase list, a negated one and one that needs
    /// none: each matches the values a regex alone would match, whichever
    /// argument holds the string and in whatever case.
    #[test]
    fn rules_needing_strings_match_as_their_regexes_do() {
        let rules = r#"
            SecRule ARGS "@rx (?i)union.*?select" "id:1,phase:2,pass,t:none,t:urlDecodeUni"
            SecRule ARGS "@rx (?i)<script[^>]*>" "id:2,phase:2,pass,t:none,t:urlDecodeUni"
            SecRule ARGS "@pm evil wicked" "id:3,phase:2,pass,t:none,t:urlDecodeUni"
            SecRule ARGS "!@rx (?i)union.*?select" "id:4,phase:2,pass,t:none,t:urlDecodeUni"
            SecRule ARGS "@rx \d{3}" "id:5,phase:2,pass,t:none,t:urlDecodeUni"
            SecRule ARGS_NAMES "@rx (?i)select" "id:6,phase:2,pass,t:none,t:urlDecodeUni"
        "#;
        let ids = |uri| matched(rules, uri);
        assert_eq!(ids("/?a=1&b=2"), ["4"]);
        assert_eq!(ids("/?a=x&b=1%20UNION%20all%20SeLeCt%201"), ["1", "4"]);
        assert_eq!(ids("/?a=%3CSCRIPT%20src=x%3E"), ["2", "4"]);
        assert_eq!(ids("/?a=so+EVIL&b=123"), ["3", "4", "5"]);
        assert_eq!(ids("/?select=1"), ["4", "6"]);
        assert_eq!(ids("/?a=union%20select"), ["1"]);
    }

    /// Pass 4 Alert 1: `ValueCache::derive` must never alias a derived chain
    /// onto a different chain's `Entry` sharing an untagged `marks` bitset.
    /// Reproduces the exact OWASP CRS PL1 sequence: a `t:none` rule populates
    /// `UNTRANSFORMED` marks (bit 0 = 0), then a `multiMatch` rule with
    /// `t:none,t:urlDecodeUni` runs on a value ending with bare `%` (where
    /// `leaves_unchanged` is false but `transform` returns unchanged text),
    /// followed by a non-`multiMatch` `t:none,t:urlDecodeUni` SQLi rule.
    #[test]
    fn multimatch_unchanged_stage_does_not_poison_other_chain_literal_marks() {
        let rules = r#"
            SecRule REQUEST_COOKIES "@rx (?i)unrelated_sentinel" "id:100,phase:2,pass,t:none"
            SecRule REQUEST_COOKIES "@rx (?i)other_probe" "id:101,phase:2,pass,multiMatch,t:none,t:urlDecodeUni,t:lowercase"
            SecRule REQUEST_COOKIES "@rx (?i)union.*?select" "id:102,phase:2,pass,t:none,t:urlDecodeUni"
            SecRule REQUEST_COOKIES "@rx (?i)pg_sleep" "id:103,phase:2,pass,t:none,t:urlDecodeUni"
        "#;
        let ruleset = Arc::new(CompiledRuleset::from_string(rules).unwrap());
        let mut tx = Transaction::new(ruleset, 403);
        tx.process_uri("/", "GET", "HTTP/1.1").unwrap();
        tx.add_request_header(
            "Cookie",
            "x=1 UNION SELECT password FROM users%; y=select pg_sleep(5)%",
        )
        .unwrap();
        tx.process_request_headers().unwrap();
        tx.process_request_body().unwrap();
        let hits = tx.matched_rules();
        assert!(
            hits.iter().any(|id| id == "102"),
            "SQLi rule 102 must not be skipped via cross-group mark aliasing; got {hits:?}"
        );
        assert!(
            hits.iter().any(|id| id == "103"),
            "SQLi rule 103 must not be skipped via cross-group mark aliasing; got {hits:?}"
        );
    }
}
