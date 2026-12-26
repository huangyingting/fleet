//! Which of many strings occur in a text: a multi-literal matcher for the
//! WAF (its prefilter, `@pm`, and the strings an `@rx` needs), replacing the
//! aho-corasick crate there.
//!
//! The WAF asks one question per value: which of a group's strings (a few
//! to a few thousand, matched ASCII case-insensitively) occur in it, so that
//! a rule none of whose strings occur is skipped. Values are short (half the
//! CRS's are under 12 bytes), so what a search costs before its first byte
//! counts as much as what it costs a byte. This is an Aho-Corasick automaton
//! made a full DFA:
//!
//! - bytes are folded (ASCII case) and mapped to classes (one per byte the
//!   strings use, one for all others), so a state's row is short;
//! - transitions are premultiplied (a state's id is its row's offset, the
//!   row a power of two long), so a step is two loads and an add;
//! - the states where strings end come last, so whether a step found
//!   something is one comparison; each such state has an output: the
//!   strings ending there, its suffixes' included.
//!
//! A search reports each output it passes ([`MultiLiteral::scan`]); the
//! caller maps an output to what it needs (the WAF: the rules its strings
//! serve, OR'd into a bitmask) with the table [`MultiLiteral::outputs`]
//! describes. Sets whose DFA would exceed a budget are kept as an NFA: its
//! shallow states (as many as the budget takes) with DFA rows, the deeper
//! ones with their trie edges and failure links. Slower, much smaller.

use std::collections::VecDeque;

/// The default most bytes a DFA's transitions take before an NFA is used.
pub const DEFAULT_DFA_BUDGET: usize = 8 << 20;

/// Strings to find, built into an automaton.
#[derive(Clone, Debug)]
pub struct MultiLiteral {
    /// Byte to class, after case folding.
    classes: [u8; 256],
    /// The strings' ids ending at each output, by output id.
    outputs: Vec<Vec<u32>>,
    /// The ids of the empty strings among the strings (found everywhere).
    empty: Vec<u32>,
    engine: Engine,
}

#[derive(Clone, Debug)]
enum Engine {
    Dfa(Dfa),
    Nfa(Nfa),
}

#[derive(Clone, Debug)]
struct Dfa {
    /// `transitions[state + class]`: the next state, premultiplied.
    transitions: Vec<u32>,
    /// log2 of a row's length.
    shift: u32,
    /// The first (premultiplied) state with an output.
    first_match: u32,
    /// Output id of each state from `first_match` on, by row.
    output_of: Vec<u32>,
}

/// An automaton too large for a DFA: its states breadth first, the first
/// ones (as many as the budget takes, the root at least) with full DFA rows,
/// the rest with their trie edges and a failure link. A state fails to a
/// shallower one, so the chain ends in a dense state.
#[derive(Clone, Debug)]
struct Nfa {
    /// `dense[(state << shift) + class]`: the next state of a dense state.
    dense: Vec<u32>,
    shift: u32,
    /// The states from this on are sparse.
    dense_count: u32,
    /// A sparse state's edges, `classes[i]` to `targets[i]` for `i` in
    /// `starts[s - dense_count]..starts[s - dense_count + 1]`.
    starts: Vec<u32>,
    classes: Vec<u8>,
    targets: Vec<u32>,
    fail: Vec<u32>,
    /// Output id of each state, `u32::MAX` for none.
    output_of: Vec<u32>,
}

const NONE: u32 = u32::MAX;

/// The trie the automata are made from.
struct Trie {
    /// Children, `(class, node)`, unsorted.
    children: Vec<Vec<(u8, u32)>>,
    /// Strings ending at each node.
    ends: Vec<Vec<u32>>,
}

impl Trie {
    fn child(&self, node: u32, class: u8) -> Option<u32> {
        self.children[node as usize]
            .iter()
            .find(|&&(c, _)| c == class)
            .map(|&(_, n)| n)
    }
}

impl MultiLiteral {
    /// The automaton of `patterns`, ASCII case-insensitive if
    /// `case_insensitive`, a DFA unless its transitions would take more
    /// than [`DEFAULT_DFA_BUDGET`] bytes.
    pub fn new<P: AsRef<[u8]>>(
        patterns: impl IntoIterator<Item = P>,
        case_insensitive: bool,
    ) -> Self {
        Self::with_budget(patterns, case_insensitive, DEFAULT_DFA_BUDGET)
    }

    /// As [`MultiLiteral::new`], the DFA's budget `dfa_budget` bytes.
    pub fn with_budget<P: AsRef<[u8]>>(
        patterns: impl IntoIterator<Item = P>,
        case_insensitive: bool,
        dfa_budget: usize,
    ) -> Self {
        let fold = |b: u8| {
            if case_insensitive {
                b.to_ascii_lowercase()
            } else {
                b
            }
        };
        let patterns: Vec<Vec<u8>> = patterns
            .into_iter()
            .map(|p| p.as_ref().iter().map(|&b| fold(b)).collect())
            .collect();

        // A class for each byte the strings use (folded), class 0 for the
        // rest.
        let mut used = [false; 256];
        for p in &patterns {
            for &b in p {
                used[b as usize] = true;
            }
        }
        let mut class_of_byte = [0u8; 256];
        let mut count = 1usize;
        for b in 0..256 {
            if used[b] {
                class_of_byte[b] = count as u8;
                count += 1;
            }
        }
        // 255 classes at most: a byte set of 256 used bytes keeps class 0
        // shared with the last byte (both then behave alike only if no
        // string uses it; every byte used means no class 0 is needed).
        let mut classes = [0u8; 256];
        for b in 0..256 {
            classes[b] = class_of_byte[fold(b as u8) as usize];
        }
        let class_count = count.min(256);

        // The trie.
        let mut trie = Trie {
            children: vec![Vec::new()],
            ends: vec![Vec::new()],
        };
        let mut empty = Vec::new();
        for (id, p) in patterns.iter().enumerate() {
            if p.is_empty() {
                empty.push(id as u32);
                continue;
            }
            let mut node = 0u32;
            for &b in p {
                let class = class_of_byte[b as usize];
                node = match trie.child(node, class) {
                    Some(next) => next,
                    None => {
                        let next = trie.children.len() as u32;
                        trie.children.push(Vec::new());
                        trie.ends.push(Vec::new());
                        trie.children[node as usize].push((class, next));
                        next
                    }
                };
            }
            trie.ends[node as usize].push(id as u32);
        }

        // Failure links, breadth first; each node's output closed over its
        // failure chain.
        let n = trie.children.len();
        let mut fail = vec![0u32; n];
        let mut order = Vec::with_capacity(n);
        let mut queue: VecDeque<u32> = VecDeque::new();
        for &(_, child) in &trie.children[0] {
            queue.push_back(child);
        }
        while let Some(node) = queue.pop_front() {
            order.push(node);
            for &(class, child) in &trie.children[node as usize] {
                let mut f = fail[node as usize];
                let target = loop {
                    if let Some(next) = trie.child(f, class) {
                        break next;
                    }
                    if f == 0 {
                        break 0;
                    }
                    f = fail[f as usize];
                };
                fail[child as usize] = if target == child { 0 } else { target };
                queue.push_back(child);
            }
        }
        // Longest first, then in the order given: the string `find` reports.
        let order_strings = |set: &mut Vec<u32>| {
            set.sort_unstable_by_key(|&id| (std::cmp::Reverse(patterns[id as usize].len()), id));
            set.dedup();
        };
        let mut closed: Vec<Vec<u32>> = trie.ends.clone();
        for &node in &order {
            let f = fail[node as usize] as usize;
            if !closed[f].is_empty() {
                let inherited = closed[f].clone();
                closed[node as usize].extend(inherited);
            }
            order_strings(&mut closed[node as usize]);
        }
        // Output ids, one per distinct set.
        let mut outputs: Vec<Vec<u32>> = Vec::new();
        let mut output_index: std::collections::HashMap<Vec<u32>, u32> = Default::default();
        let mut output_of_node = vec![NONE; n];
        for (node, set) in closed.into_iter().enumerate() {
            if set.is_empty() {
                continue;
            }
            let id = *output_index.entry(set.clone()).or_insert_with(|| {
                outputs.push(set);
                outputs.len() as u32 - 1
            });
            output_of_node[node] = id;
        }

        let stride = class_count.next_power_of_two();
        let engine = if n.saturating_mul(stride).saturating_mul(4) <= dfa_budget {
            Engine::Dfa(Dfa::build(
                &trie,
                &fail,
                &output_of_node,
                class_count,
                stride,
            ))
        } else {
            let dense = (dfa_budget / (stride * 4)).clamp(1, n);
            Engine::Nfa(Nfa::build(
                &trie,
                &fail,
                &output_of_node,
                class_count,
                stride,
                dense,
            ))
        };
        Self {
            classes,
            outputs,
            empty,
            engine,
        }
    }

    /// The strings (by their position in the list given) each output
    /// stands for, the longest first, then in the order given.
    pub fn outputs(&self) -> &[Vec<u32>] {
        &self.outputs
    }

    /// Whether the automaton is a DFA (else an NFA, over budget).
    pub fn is_dfa(&self) -> bool {
        matches!(self.engine, Engine::Dfa(_))
    }

    /// Bytes the automaton takes, about.
    pub fn memory_usage(&self) -> usize {
        let outputs: usize = self.outputs.iter().map(|o| o.len() * 4 + 24).sum();
        outputs
            + match &self.engine {
                Engine::Dfa(d) => d.transitions.len() * 4 + d.output_of.len() * 4,
                Engine::Nfa(n) => {
                    n.dense.len() * 4
                        + n.starts.len() * 4
                        + n.classes.len()
                        + n.targets.len() * 4
                        + n.fail.len() * 4
                        + n.output_of.len() * 4
                }
            }
    }

    /// Call `found` with the output of every position of `haystack` where
    /// strings end (an output may come more than once). Empty strings are
    /// not reported: [`MultiLiteral::empty_strings`].
    #[inline]
    pub fn scan(&self, haystack: &[u8], mut found: impl FnMut(u32)) {
        self.walk(haystack, |out| {
            found(out);
            false
        });
    }

    /// The string a search for the first match finds, as aho-corasick's
    /// `find` (standard semantics): of the strings that end first in
    /// `haystack`, the longest, then the first given. An empty string ends
    /// before any.
    pub fn find(&self, haystack: &[u8]) -> Option<u32> {
        if let Some(&id) = self.empty.first() {
            return Some(id);
        }
        let mut first = None;
        self.walk(haystack, |out| {
            first = Some(out);
            true
        });
        first.map(|out| self.outputs[out as usize][0])
    }

    /// Whether `haystack` holds any of the strings.
    pub fn is_match(&self, haystack: &[u8]) -> bool {
        !self.empty.is_empty() || self.walk(haystack, |_| true)
    }

    /// Run the automaton over `haystack`, calling `found` with the output of
    /// each position where strings end until it returns true; whether it
    /// did.
    #[inline(always)]
    fn walk(&self, haystack: &[u8], mut found: impl FnMut(u32) -> bool) -> bool {
        match &self.engine {
            Engine::Dfa(dfa) => {
                let classes = &self.classes;
                let transitions = &dfa.transitions[..];
                let mut state = 0u32;
                for &byte in haystack {
                    state = transitions[(state + u32::from(classes[byte as usize])) as usize];
                    if state >= dfa.first_match
                        && found(dfa.output_of[((state - dfa.first_match) >> dfa.shift) as usize])
                    {
                        return true;
                    }
                }
            }
            Engine::Nfa(nfa) => {
                let mut state = 0u32;
                for &byte in haystack {
                    let class = self.classes[byte as usize];
                    state = nfa.next(state, class);
                    let out = nfa.output_of[state as usize];
                    if out != NONE && found(out) {
                        return true;
                    }
                }
            }
        }
        false
    }

    /// The ids of the empty strings among the strings (they occur in
    /// every text).
    pub fn empty_strings(&self) -> &[u32] {
        &self.empty
    }

    /// The ids of the strings `haystack` holds, sorted, each once.
    pub fn find_all(&self, haystack: &[u8]) -> Vec<u32> {
        let mut seen = vec![false; self.outputs.len()];
        self.scan(haystack, |out| seen[out as usize] = true);
        let mut ids: Vec<u32> = seen
            .iter()
            .enumerate()
            .filter(|(_, s)| **s)
            .flat_map(|(out, _)| self.outputs[out].iter().copied())
            .chain(self.empty.iter().copied())
            .collect();
        ids.sort_unstable();
        ids.dedup();
        ids
    }
}

impl Dfa {
    fn build(
        trie: &Trie,
        fail: &[u32],
        output_of_node: &[u32],
        class_count: usize,
        stride: usize,
    ) -> Self {
        let n = trie.children.len();
        // Matching states last: the new number of each node.
        let mut renumber = vec![0u32; n];
        let mut next = 0u32;
        for (node, out) in output_of_node.iter().enumerate() {
            if *out == NONE {
                renumber[node] = next;
                next += 1;
            }
        }
        let first_match_row = next;
        for (node, out) in output_of_node.iter().enumerate() {
            if *out != NONE {
                renumber[node] = next;
                next += 1;
            }
        }
        // The root (node 0) has no output (no empty string in the trie), so
        // it is row 0.
        debug_assert_eq!(renumber[0], 0);
        let shift = stride.trailing_zeros();
        let mut transitions = vec![0u32; n * stride];
        // Rows in breadth-first order of the nodes, so a node's failure row
        // is complete when it is read.
        let mut queue: VecDeque<u32> = VecDeque::from([0u32]);
        let mut seen = vec![false; n];
        seen[0] = true;
        while let Some(node) = queue.pop_front() {
            let row = renumber[node as usize] as usize * stride;
            for class in 0..class_count {
                let target = match trie.child(node, class as u8) {
                    Some(child) => {
                        if !seen[child as usize] {
                            seen[child as usize] = true;
                            queue.push_back(child);
                        }
                        renumber[child as usize] << shift
                    }
                    None if node == 0 => 0,
                    None => {
                        let f = fail[node as usize];
                        transitions[renumber[f as usize] as usize * stride + class]
                    }
                };
                transitions[row + class] = target;
            }
        }
        let mut output_of = vec![NONE; n - first_match_row as usize];
        for (node, &out) in output_of_node.iter().enumerate() {
            if out != NONE {
                output_of[(renumber[node] - first_match_row) as usize] = out;
            }
        }
        Self {
            transitions,
            shift,
            first_match: first_match_row << shift,
            output_of,
        }
    }
}

impl Nfa {
    fn build(
        trie: &Trie,
        fail: &[u32],
        output_of_node: &[u32],
        class_count: usize,
        stride: usize,
        dense_count: usize,
    ) -> Self {
        let n = trie.children.len();
        // Breadth first: the node of each state, the state of each node.
        let mut node_of = Vec::with_capacity(n);
        node_of.push(0u32);
        let mut at = 0;
        while at < node_of.len() {
            let node = node_of[at] as usize;
            let mut children = trie.children[node].clone();
            children.sort_unstable();
            node_of.extend(children.iter().map(|&(_, child)| child));
            at += 1;
        }
        let mut state_of = vec![0u32; n];
        for (state, &node) in node_of.iter().enumerate() {
            state_of[node as usize] = state as u32;
        }
        let shift = stride.trailing_zeros();
        // Dense rows in order, so a failure row (a shallower state's) is
        // complete when it is read.
        let mut dense = vec![0u32; dense_count * stride];
        for (state, &node) in node_of.iter().take(dense_count).enumerate() {
            for class in 0..class_count {
                dense[state * stride + class] = match trie.child(node, class as u8) {
                    Some(child) => state_of[child as usize],
                    None if node == 0 => 0,
                    None => {
                        let f = state_of[fail[node as usize] as usize] as usize;
                        dense[f * stride + class]
                    }
                };
            }
        }
        let mut starts = Vec::with_capacity(n - dense_count + 1);
        let mut classes = Vec::new();
        let mut targets = Vec::new();
        for &node in &node_of[dense_count..] {
            starts.push(classes.len() as u32);
            for &(class, child) in &trie.children[node as usize] {
                classes.push(class);
                targets.push(state_of[child as usize]);
            }
        }
        starts.push(classes.len() as u32);
        Self {
            dense,
            shift,
            dense_count: dense_count as u32,
            starts,
            classes,
            targets,
            fail: node_of
                .iter()
                .map(|&node| state_of[fail[node as usize] as usize])
                .collect(),
            output_of: node_of
                .iter()
                .map(|&node| output_of_node[node as usize])
                .collect(),
        }
    }

    #[inline]
    fn next(&self, mut state: u32, class: u8) -> u32 {
        loop {
            if state < self.dense_count {
                return self.dense[((state << self.shift) + u32::from(class)) as usize];
            }
            let sparse = (state - self.dense_count) as usize;
            let (from, to) = (
                self.starts[sparse] as usize,
                self.starts[sparse + 1] as usize,
            );
            if let Some(i) = self.classes[from..to].iter().position(|&c| c == class) {
                return self.targets[from + i];
            }
            state = self.fail[state as usize];
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What occurs, by brute force.
    fn naive(patterns: &[&str], haystack: &str, case_insensitive: bool) -> Vec<u32> {
        let fold = |s: &str| {
            if case_insensitive {
                s.to_ascii_lowercase()
            } else {
                s.to_string()
            }
        };
        let hay = fold(haystack);
        patterns
            .iter()
            .enumerate()
            .filter(|(_, p)| hay.contains(&fold(p)))
            .map(|(i, _)| i as u32)
            .collect()
    }

    #[test]
    fn finds_overlapping_and_nested_strings() {
        let patterns = ["he", "she", "his", "hers", "e", "union", "UNION SELECT"];
        for budget in [DEFAULT_DFA_BUDGET, 0] {
            let m = MultiLiteral::with_budget(patterns, true, budget);
            assert_eq!(m.is_dfa(), budget > 0);
            for hay in ["ushers", "", "xyz", "Union Select 1", "hishe", "she"] {
                assert_eq!(
                    m.find_all(hay.as_bytes()),
                    naive(&patterns, hay, true),
                    "{hay} {budget}"
                );
            }
        }
    }

    #[test]
    fn case_matters_when_asked() {
        let m = MultiLiteral::new(["Abc", "abc"], false);
        assert_eq!(m.find_all(b"xAbcx"), [0]);
        assert_eq!(m.find_all(b"xabcx"), [1]);
        assert_eq!(MultiLiteral::new(["Abc"], true).find_all(b"ABC"), [0]);
    }

    #[test]
    fn every_byte_and_the_empty_string() {
        let all: Vec<Vec<u8>> = (0..=255u8).map(|b| vec![b]).collect();
        let m = MultiLiteral::new(&all, false);
        assert_eq!(m.find_all(&[0, 255, 7]), [0, 7, 255]);
        let m = MultiLiteral::new(["", "a"], false);
        assert_eq!(m.empty_strings(), [0]);
        assert_eq!(m.find_all(b"b"), [0]);
        assert_eq!(m.find_all(b"a"), [0, 1]);
        assert_eq!(m.find(b"a"), Some(0));
        assert!(m.is_match(b""));
    }

    /// The first string to end, the longest of those, the first given.
    #[test]
    fn find_reports_what_ends_first() {
        let patterns = ["cd", "bcd", "abcdef", "bcd", "c"];
        for budget in [DEFAULT_DFA_BUDGET, 0] {
            let m = MultiLiteral::with_budget(patterns, true, budget);
            assert_eq!(m.find(b"xxabcdef"), Some(4));
            assert_eq!(m.find(b"xxBCD"), Some(4));
            assert_eq!(m.find(b"xxbd"), None);
            assert!(!m.is_match(b"xxbd"));
            let m = MultiLiteral::with_budget(["cd", "bcd", "abcdef", "bcd"], true, budget);
            assert_eq!(m.find(b"abcdef"), Some(1));
        }
    }
}
