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
//! - transitions are premultiplied (a state's id is its row's offset), so
//!   a step is two loads and an add;
//! - rows are breadth first, so the shallow states, where most bytes of a
//!   text leave the automaton, share a few cache lines;
//! - the states where strings end come last, so whether a step found
//!   something is one comparison; each such state has an output (the
//!   strings ending there, its suffixes' included) in a last column of its
//!   row, next to the transition just read.
//!
//! A search reports each output it passes ([`MultiLiteral::scan`]); the
//! caller maps an output to what it needs (the WAF: the rules its strings
//! serve, OR'd into a bitmask) by the strings [`MultiLiteral::output`]
//! lists. Sets whose DFA would exceed a budget are kept as an NFA: its
//! shallow states (as many as the budget takes) with DFA rows, the deeper
//! ones with their trie edges and failure links. Slower, much smaller.

/// The default most bytes a DFA's transitions take before an NFA is used.
pub const DEFAULT_DFA_BUDGET: usize = 8 << 20;

/// Strings to find, built into an automaton.
#[derive(Clone, Debug)]
pub struct MultiLiteral {
    /// Byte to class, after case folding.
    classes: [u8; 256],
    /// Each output's own ending string ids (longest-first by trie depth, then
    /// in the order given): output `o`'s own ids are
    /// `output_ids[output_starts[o]..output_starts[o + 1]]`.
    output_ids: Vec<u32>,
    output_starts: Vec<u32>,
    /// Dictionary-suffix link: output id of `o`'s longest matching proper
    /// suffix (`NONE` if none). Always strictly smaller than `o` (BFS order).
    output_parent: Vec<u32>,
    /// The ids of the empty strings among the strings (found everywhere).
    empty: Vec<u32>,
    engine: Engine,
}

/// Iterator over the pattern ids of an output, longest first, then in the
/// order given.
#[derive(Clone, Debug)]
pub struct OutputIter<'a> {
    automaton: &'a MultiLiteral,
    slice: std::slice::Iter<'a, u32>,
    next_parent: u32,
}

impl<'a> Iterator for OutputIter<'a> {
    type Item = &'a u32;

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        loop {
            if let Some(id) = self.slice.next() {
                return Some(id);
            }
            if self.next_parent == NONE {
                return None;
            }
            let parent = self.next_parent;
            self.slice = self.automaton.output_own(parent).iter();
            self.next_parent = self.automaton.output_parent[parent as usize];
        }
    }
}

#[derive(Clone, Debug)]
enum Engine {
    Dfa(Dfa),
    Nfa(Nfa),
}

#[derive(Clone, Debug)]
struct Dfa {
    /// `transitions[state + class]`: the next state, premultiplied (a row
    /// is a column per class and one more); `transitions[state +
    /// classes]`, that column, the output of a state with one.
    transitions: Vec<u32>,
    /// The column of a row's output: the number of classes.
    output_column: u32,
    /// The first (premultiplied) state with an output.
    first_match: u32,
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

/// The trie the automata are made from, breadth first, in flat arrays.
struct Trie {
    /// Each node's first child and next sibling (`NONE` for none), and the
    /// class of the edge into it.
    first_child: Vec<u32>,
    next_sibling: Vec<u32>,
    class: Vec<u8>,
    /// Each node's failure link: the node of its longest proper suffix.
    fail: Vec<u32>,
    /// The nodes breadth first, the root first; a node's failure link comes
    /// before it.
    order: Vec<u32>,
}

impl Trie {
    fn child(&self, node: u32, class: u8) -> Option<u32> {
        self.children(node)
            .find(|&child| self.class[child as usize] == class)
    }

    fn children(&self, node: u32) -> impl Iterator<Item = u32> + '_ {
        let mut child = self.first_child[node as usize];
        std::iter::from_fn(move || {
            let this = child;
            (this != NONE).then(|| {
                child = self.next_sibling[this as usize];
                this
            })
        })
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
        let patterns: Vec<P> = patterns.into_iter().collect();
        assert!(
            patterns.len() < NONE as usize,
            "MultiLiteral pattern count exceeds u32::MAX - 1"
        );

        // A class for each byte the strings use (folded), class 0 for the
        // rest.
        let mut used = [false; 256];
        for p in &patterns {
            for &b in p.as_ref() {
                used[fold(b) as usize] = true;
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

        // The trie; the strings ending at a node, a list through
        // `next_end` (the last given first).
        let mut trie = Trie {
            first_child: vec![NONE],
            next_sibling: vec![NONE],
            class: vec![0],
            fail: Vec::new(),
            order: Vec::new(),
        };
        let mut first_end = vec![NONE];
        let mut next_end = vec![NONE; patterns.len()];
        let mut empty = Vec::new();
        for (id, p) in patterns.iter().enumerate() {
            let p = p.as_ref();
            if p.is_empty() {
                empty.push(id as u32);
                continue;
            }
            let mut node = 0u32;
            for &b in p {
                let class = classes[b as usize];
                node = match trie.child(node, class) {
                    Some(next) => next,
                    None => {
                        let next = u32::try_from(trie.first_child.len())
                            .ok()
                            .filter(|&x| x != NONE)
                            .expect("MultiLiteral trie node count exceeds u32::MAX - 1");
                        trie.first_child.push(NONE);
                        trie.next_sibling.push(trie.first_child[node as usize]);
                        trie.class.push(class);
                        first_end.push(NONE);
                        trie.first_child[node as usize] = next;
                        next
                    }
                };
            }
            next_end[id] = first_end[node as usize];
            first_end[node as usize] = id as u32;
        }

        // Failure links, breadth first.
        let n = trie.first_child.len();
        trie.fail = vec![0u32; n];
        trie.order = Vec::with_capacity(n);
        trie.order.push(0);
        let mut at = 0;
        while at < trie.order.len() {
            let node = trie.order[at];
            at += 1;
            let mut child = trie.first_child[node as usize];
            while child != NONE {
                if node != 0 {
                    let class = trie.class[child as usize];
                    let mut f = trie.fail[node as usize];
                    trie.fail[child as usize] = loop {
                        if let Some(next) = trie.child(f, class) {
                            break next;
                        }
                        if f == 0 {
                            break 0;
                        }
                        f = trie.fail[f as usize];
                    };
                }
                trie.order.push(child);
                child = trie.next_sibling[child as usize];
            }
        }

        // Outputs. A node ending no string has its failure node's; one
        // ending strings has its own: its own strings (all alike, in the
        // order given), plus a dictionary-suffix link (`output_parent`) to
        // its failure node's output (all shorter, assigned earlier in BFS
        // order). Each pattern id is stored once (`output_ids.len() <=
        // patterns.len()`), avoiding quadratic output expansion on
        // duplicate patterns or nested suffixes while keeping `output()`
        // longest-first, then order-given.
        let mut output_ids = Vec::new();
        let mut output_starts = vec![0u32];
        let mut output_parent = Vec::new();
        let mut output_of_node = vec![NONE; n];
        for &node in &trie.order[1..] {
            let inherited = output_of_node[trie.fail[node as usize] as usize];
            if first_end[node as usize] == NONE {
                output_of_node[node as usize] = inherited;
                continue;
            }
            let from = output_ids.len();
            let mut id = first_end[node as usize];
            while id != NONE {
                output_ids.push(id);
                id = next_end[id as usize];
            }
            output_ids[from..].reverse();
            let out_id = u32::try_from(output_parent.len())
                .ok()
                .filter(|&x| x != NONE)
                .expect("MultiLiteral output count exceeds u32::MAX - 1");
            debug_assert!(inherited == NONE || inherited < out_id);
            output_of_node[node as usize] = out_id;
            output_parent.push(inherited);
            let next_start =
                u32::try_from(output_ids.len()).expect("MultiLiteral output ids exceed u32::MAX");
            output_starts.push(next_start);
        }

        // Premultiplied states must fit a u32.
        let engine = if Dfa::size(n, class_count) <= dfa_budget.min(u32::MAX as usize) {
            Engine::Dfa(Dfa::build(&trie, &output_of_node, class_count))
        } else {
            let stride = class_count.next_power_of_two();
            let dense = (dfa_budget / (stride * 4)).clamp(1, n);
            Engine::Nfa(Nfa::build(
                &trie,
                &output_of_node,
                class_count,
                stride,
                dense,
            ))
        };
        Self {
            classes,
            output_ids,
            output_starts,
            output_parent,
            empty,
            engine,
        }
    }

    /// How many outputs there are (their ids are `0..output_count()`).
    pub fn output_count(&self) -> usize {
        self.output_parent.len()
    }

    /// The strings (by their position in the list given) output `output`
    /// stands for, the longest first, then in the order given.
    #[inline]
    pub fn output(&self, output: u32) -> OutputIter<'_> {
        OutputIter {
            automaton: self,
            slice: self.output_own(output).iter(),
            next_parent: self.output_parent[output as usize],
        }
    }

    /// The strings ending directly at `output`'s trie node (excluding
    /// shorter suffixes inherited via [`Self::output_parent`]), in the
    /// order given.
    #[inline]
    pub fn output_own(&self, output: u32) -> &[u32] {
        let output = output as usize;
        &self.output_ids
            [self.output_starts[output] as usize..self.output_starts[output + 1] as usize]
    }

    /// The output of `output`'s longest matching proper suffix, if any
    /// (always strictly smaller than `output`).
    #[inline]
    pub fn output_parent(&self, output: u32) -> Option<u32> {
        let parent = self.output_parent[output as usize];
        (parent != NONE).then_some(parent)
    }

    /// Whether the automaton is a DFA (else an NFA, over budget).
    pub fn is_dfa(&self) -> bool {
        matches!(self.engine, Engine::Dfa(_))
    }

    /// Bytes the automaton takes, about.
    pub fn memory_usage(&self) -> usize {
        let outputs =
            self.output_ids.len() * 4 + self.output_starts.len() * 4 + self.output_parent.len() * 4;
        outputs
            + match &self.engine {
                Engine::Dfa(d) => d.transitions.len() * 4,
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
        first.map(|out| self.output_own(out)[0])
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
                        && found(transitions[(state + dfa.output_column) as usize])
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
        let mut seen = vec![false; self.output_count()];
        self.scan(haystack, |out| seen[out as usize] = true);
        for out in (0..self.output_count()).rev() {
            if seen[out]
                && let Some(parent) = self.output_parent(out as u32)
            {
                seen[parent as usize] = true;
            }
        }
        let mut ids: Vec<u32> = seen
            .iter()
            .enumerate()
            .filter(|(_, s)| **s)
            .flat_map(|(out, _)| self.output_own(out as u32).iter().copied())
            .chain(self.empty.iter().copied())
            .collect();
        ids.sort_unstable();
        ids.dedup();
        ids
    }
}

impl Dfa {
    /// The bytes the DFA of `n` states with `class_count` classes takes.
    fn size(n: usize, class_count: usize) -> usize {
        n.saturating_mul(class_count + 1).saturating_mul(4)
    }

    fn build(trie: &Trie, output_of_node: &[u32], class_count: usize) -> Self {
        let n = trie.first_child.len();
        let stride = class_count + 1;
        // The row of each node: breadth first, so the shallow states, where
        // most bytes of a text leave the automaton, share a few cache lines;
        // and the states with an output last, so a step finds whether it
        // ended a string by one comparison. The root (no empty string is in
        // the trie) is row 0.
        let mut renumber = vec![0u32; n];
        let mut next = 0u32;
        for with_output in [false, true] {
            for &node in &trie.order {
                if (output_of_node[node as usize] != NONE) == with_output {
                    renumber[node as usize] = next * stride as u32;
                    next += 1;
                }
            }
        }
        let first_match = (trie.order.len() - output_of_node.iter().filter(|&&o| o != NONE).count())
            as u32
            * stride as u32;
        debug_assert_eq!(renumber[0], 0);
        let mut transitions = vec![0u32; n * stride];
        // Rows breadth first, so a node's failure row is complete when it
        // is read.
        for &node in &trie.order {
            let row = renumber[node as usize] as usize;
            if node != 0 {
                let fail = renumber[trie.fail[node as usize] as usize] as usize;
                transitions.copy_within(fail..fail + class_count, row);
            }
            for child in trie.children(node) {
                transitions[row + trie.class[child as usize] as usize] = renumber[child as usize];
            }
            transitions[row + class_count] = output_of_node[node as usize];
        }
        Self {
            transitions,
            output_column: class_count as u32,
            first_match,
        }
    }
}

impl Nfa {
    fn build(
        trie: &Trie,
        output_of_node: &[u32],
        class_count: usize,
        stride: usize,
        dense_count: usize,
    ) -> Self {
        let n = trie.first_child.len();
        // States breadth first.
        let mut state_of = vec![0u32; n];
        for (state, &node) in trie.order.iter().enumerate() {
            state_of[node as usize] = state as u32;
        }
        let shift = stride.trailing_zeros();
        // Dense rows in order, so a failure row (a shallower state's) is
        // complete when it is read.
        let mut dense = vec![0u32; dense_count * stride];
        for (state, &node) in trie.order.iter().take(dense_count).enumerate() {
            let row = state * stride;
            if node != 0 {
                let fail = state_of[trie.fail[node as usize] as usize] as usize * stride;
                dense.copy_within(fail..fail + class_count, row);
            }
            for child in trie.children(node) {
                dense[row + trie.class[child as usize] as usize] = state_of[child as usize];
            }
        }
        let mut starts = Vec::with_capacity(n - dense_count + 1);
        let mut classes = Vec::new();
        let mut targets = Vec::new();
        for &node in &trie.order[dense_count..] {
            starts.push(classes.len() as u32);
            for child in trie.children(node) {
                classes.push(trie.class[child as usize]);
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
            fail: trie
                .order
                .iter()
                .map(|&node| state_of[trie.fail[node as usize] as usize])
                .collect(),
            output_of: trie
                .order
                .iter()
                .map(|&node| output_of_node[node as usize])
                .collect(),
        }
    }

    #[inline]
    fn next(&self, mut state: u32, class: u8) -> u32 {
        loop {
            if state < self.dense_count {
                return self.dense[((state as usize) << self.shift) + usize::from(class)];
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
