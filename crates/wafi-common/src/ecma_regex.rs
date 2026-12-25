//! Whether a string is an ECMAScript regular expression (ECMA-262, as
//! JSON Schema's `regex` format and `pattern` mean), in Unicode mode (the
//! `u` flag): the pattern grammar and its early errors (quantifier bounds,
//! back references to groups that exist, group names, class ranges,
//! `\p{...}` names, modifier groups). Syntax only: nothing is matched.

use std::collections::HashMap;

use crate::unicode;

/// Whether `pattern` is a valid pattern.
pub fn is_valid(pattern: &str) -> bool {
    check(pattern).is_ok()
}

/// Why `pattern` is not valid.
pub fn check(pattern: &str) -> Result<(), String> {
    let chars: Vec<char> = pattern.chars().collect();
    let mut p = Parser {
        groups: capturing_groups(&chars),
        chars,
        at: 0,
        names: HashMap::new(),
        named_references: Vec::new(),
        steps: Vec::new(),
        path: Vec::new(),
        disjunctions: 0,
    };
    p.disjunction()?;
    if p.at < p.chars.len() {
        return Err(format!("unexpected {:?} at {}", p.chars[p.at], p.at));
    }
    for name in &p.named_references {
        if !p.names.contains_key(name) {
            return Err(format!("\\k<{name}> names no group"));
        }
    }
    Ok(())
}

/// The number of capturing groups (`(...)` and `(?<name>...)`), for back
/// references, which may come before their group.
fn capturing_groups(chars: &[char]) -> usize {
    let (mut count, mut i, mut in_class) = (0, 0, false);
    while i < chars.len() {
        match chars[i] {
            '\\' => i += 1,
            '[' => in_class = true,
            ']' => in_class = false,
            '(' if !in_class => {
                let named = chars.get(i + 1) == Some(&'?')
                    && chars.get(i + 2) == Some(&'<')
                    && !matches!(chars.get(i + 3), Some('=' | '!'));
                if chars.get(i + 1) != Some(&'?') || named {
                    count += 1;
                }
            }
            _ => {}
        }
        i += 1;
    }
    count
}

#[derive(Clone, Copy)]
struct Step {
    parent: usize,
    depth: usize,
    disj: usize,
    alt: usize,
}

struct Parser {
    chars: Vec<char>,
    at: usize,
    groups: usize,
    /// Each declared group name mapped to the `steps` index of its most recent
    /// declaration.
    names: HashMap<String, usize>,
    named_references: Vec<String>,
    /// Parent-indexed arena of `(disjunction, alternative)` tree nodes.
    steps: Vec<Step>,
    /// Stack of active `steps` indices from the outermost disjunction in.
    path: Vec<usize>,
    disjunctions: usize,
}

const SYNTAX: &str = "^$\\.*+?()[]{}|";

/// How deeply groups and lookarounds may nest. The parser recurses once per
/// level, so without a bound a pattern of thousands of `(` (which a request
/// can carry, in a field with `format: regex`) would overflow the stack.
const MAX_NESTING: usize = 256;

/// A class atom: a character, or a class escape (`\d`, `\p{...}`), which
/// cannot end a range.
enum ClassAtom {
    Char(u32),
    Set,
}

impl Parser {
    fn peek(&self) -> Option<char> {
        self.chars.get(self.at).copied()
    }

    fn peek_at(&self, n: usize) -> Option<char> {
        self.chars.get(self.at + n).copied()
    }

    fn eat(&mut self, c: char) -> bool {
        if self.peek() == Some(c) {
            self.at += 1;
            true
        } else {
            false
        }
    }

    fn error<T>(&self, what: &str) -> Result<T, String> {
        Err(format!("{what} at {}", self.at))
    }

    fn disjunction(&mut self) -> Result<(), String> {
        if self.path.len() >= MAX_NESTING {
            return self.error("groups nested too deeply");
        }
        let id = self.disjunctions;
        self.disjunctions += 1;
        let parent = self.path.last().copied().unwrap_or(usize::MAX);
        let depth = self.path.len();
        let mut alternative = 0;
        loop {
            let step_id = self.steps.len();
            self.steps.push(Step {
                parent,
                depth,
                disj: id,
                alt: alternative,
            });
            self.path.push(step_id);
            let result = self.alternative();
            self.path.pop();
            result?;
            if !self.eat('|') {
                return Ok(());
            }
            alternative += 1;
        }
    }

    fn alternative(&mut self) -> Result<(), String> {
        while let Some(c) = self.peek() {
            if c == '|' || c == ')' {
                return Ok(());
            }
            self.term()?;
        }
        Ok(())
    }

    fn term(&mut self) -> Result<(), String> {
        // Assertions (none may be quantified in Unicode mode).
        match (self.peek(), self.peek_at(1)) {
            (Some('^' | '$'), _) => {
                self.at += 1;
                return self.no_quantifier();
            }
            (Some('\\'), Some('b' | 'B')) => {
                self.at += 2;
                return self.no_quantifier();
            }
            (Some('('), Some('?')) => {
                let look = match (self.peek_at(2), self.peek_at(3)) {
                    (Some('=' | '!'), _) => Some(3),
                    (Some('<'), Some('=' | '!')) => Some(4),
                    _ => None,
                };
                if let Some(len) = look {
                    self.at += len;
                    self.disjunction()?;
                    if !self.eat(')') {
                        return self.error("unclosed group");
                    }
                    return self.no_quantifier();
                }
            }
            _ => {}
        }
        self.atom()?;
        self.quantifier()
    }

    fn no_quantifier(&mut self) -> Result<(), String> {
        let at = self.at;
        if self.quantifier_prefix()?.is_some() {
            self.at = at;
            return self.error("nothing to repeat");
        }
        Ok(())
    }

    /// A quantifier's bounds, if one is next (consumed).
    fn quantifier_prefix(&mut self) -> Result<Option<(u64, Option<u64>)>, String> {
        match self.peek() {
            Some('*') => {
                self.at += 1;
                Ok(Some((0, None)))
            }
            Some('+') => {
                self.at += 1;
                Ok(Some((1, None)))
            }
            Some('?') => {
                self.at += 1;
                Ok(Some((0, Some(1))))
            }
            Some('{') => {
                let start = self.at;
                self.at += 1;
                let Some(min) = self.digits() else {
                    self.at = start;
                    return self.error("a lone {");
                };
                let max = if self.eat(',') {
                    self.digits()
                } else {
                    Some(min)
                };
                if !self.eat('}') {
                    self.at = start;
                    return self.error("a lone {");
                }
                Ok(Some((min, max)))
            }
            _ => Ok(None),
        }
    }

    fn digits(&mut self) -> Option<u64> {
        let start = self.at;
        while self.peek().is_some_and(|c| c.is_ascii_digit()) {
            self.at += 1;
        }
        (self.at > start).then(|| {
            self.chars[start..self.at].iter().fold(0u64, |n, c| {
                n.saturating_mul(10)
                    .saturating_add(c.to_digit(10).unwrap_or(0) as u64)
            })
        })
    }

    fn quantifier(&mut self) -> Result<(), String> {
        if let Some((min, max)) = self.quantifier_prefix()? {
            if max.is_some_and(|max| max < min) {
                return self.error("quantifier bounds out of order");
            }
            self.eat('?');
            if matches!(self.peek(), Some('*' | '+' | '?' | '{')) {
                return self.error("nothing to repeat");
            }
        }
        Ok(())
    }

    fn atom(&mut self) -> Result<(), String> {
        let Some(c) = self.peek() else {
            return self.error("pattern ends early");
        };
        match c {
            '.' => {
                self.at += 1;
                Ok(())
            }
            '\\' => {
                self.at += 1;
                self.atom_escape()
            }
            '[' => self.class(),
            '(' => self.group(),
            c if SYNTAX.contains(c) => self.error(&format!("{c:?} needs escaping")),
            _ => {
                self.at += 1;
                Ok(())
            }
        }
    }

    fn group(&mut self) -> Result<(), String> {
        self.at += 1;
        if self.eat('?') {
            match self.peek() {
                Some(':') => self.at += 1,
                Some('<') => {
                    self.at += 1;
                    let name = self.group_name()?;
                    self.declare(name)?;
                }
                _ => self.modifiers()?,
            }
        }
        self.disjunction()?;
        if !self.eat(')') {
            return self.error("unclosed group");
        }
        Ok(())
    }

    /// `(?ims-ims:` (ES2025): each flag once, at least one, then `:`.
    fn modifiers(&mut self) -> Result<(), String> {
        let mut seen = String::new();
        let mut any = false;
        let mut removing = false;
        loop {
            match self.peek() {
                Some(c @ ('i' | 'm' | 's')) => {
                    if seen.contains(c) {
                        return self.error("a modifier repeated");
                    }
                    seen.push(c);
                    any = true;
                    self.at += 1;
                }
                Some('-') if !removing => {
                    removing = true;
                    self.at += 1;
                }
                Some(':') if any => {
                    self.at += 1;
                    return Ok(());
                }
                _ => return self.error("not a group"),
            }
        }
    }

    /// A group name, after its `<`, through its `>`.
    fn group_name(&mut self) -> Result<String, String> {
        let mut name = String::new();
        loop {
            let c = match self.peek() {
                Some('>') if !name.is_empty() => {
                    self.at += 1;
                    return Ok(name);
                }
                Some('\\') => {
                    self.at += 1;
                    if !self.eat('u') {
                        return self.error("bad group name");
                    }
                    self.unicode_escape()?
                }
                Some(c) => {
                    self.at += 1;
                    c as u32
                }
                None => return self.error("unclosed group name"),
            };
            let c = char::from_u32(c).ok_or_else(|| format!("bad group name at {}", self.at))?;
            let ok = if name.is_empty() {
                c == '$' || c == '_' || unicode::is_id_start(c)
            } else {
                c == '$' || c == '\u{200C}' || c == '\u{200D}' || unicode::is_id_continue(c)
            };
            if !ok {
                return self.error("bad group name");
            }
            name.push(c);
        }
    }

    /// A group name may repeat only in another alternative of a common
    /// disjunction (ES2025). Because declarations are visited in DFS pre-order
    /// and every prior pair of the same name is already separated by a common
    /// disjunction, comparing against only the most recent declaration is both
    /// necessary and sufficient.
    fn declare(&mut self, name: String) -> Result<(), String> {
        let current = *self
            .path
            .last()
            .expect("declare is always called inside a disjunction");
        if let Some(&prev) = self.names.get(&name) {
            let mut cur = prev;
            let mut child: Option<usize> = None;
            let apart = loop {
                let s = self.steps[cur];
                if self.path.get(s.depth) == Some(&cur) {
                    break match (child, self.path.get(s.depth + 1).copied()) {
                        (Some(a_child), Some(b_child)) => {
                            let a = self.steps[a_child];
                            let b = self.steps[b_child];
                            a.disj == b.disj && a.alt != b.alt
                        }
                        _ => false,
                    };
                }
                if s.parent == usize::MAX {
                    let b = self.steps[self.path[0]];
                    break s.disj == b.disj && s.alt != b.alt;
                }
                child = Some(cur);
                cur = s.parent;
            };
            if !apart {
                return self.error("a group name repeated");
            }
        }
        self.names.insert(name, current);
        Ok(())
    }

    fn atom_escape(&mut self) -> Result<(), String> {
        match self.peek() {
            Some('1'..='9') => {
                let n = self.digits().unwrap_or(0);
                if n as usize > self.groups {
                    return self.error("a back reference to no group");
                }
                Ok(())
            }
            Some('k') => {
                self.at += 1;
                if !self.eat('<') {
                    return self.error("\\k without a group name");
                }
                let name = self.group_name()?;
                self.named_references.push(name);
                Ok(())
            }
            _ => self.class_or_char_escape(false).map(drop),
        }
    }

    /// After a `\`: a class escape (`\d`, `\p{...}`) or a character escape.
    fn class_or_char_escape(&mut self, in_class: bool) -> Result<ClassAtom, String> {
        let Some(c) = self.peek() else {
            return self.error("a trailing \\");
        };
        self.at += 1;
        Ok(match c {
            'd' | 'D' | 's' | 'S' | 'w' | 'W' => ClassAtom::Set,
            'p' | 'P' => {
                self.property()?;
                ClassAtom::Set
            }
            'f' => ClassAtom::Char(0x0C),
            'n' => ClassAtom::Char(0x0A),
            'r' => ClassAtom::Char(0x0D),
            't' => ClassAtom::Char(0x09),
            'v' => ClassAtom::Char(0x0B),
            'b' if in_class => ClassAtom::Char(0x08),
            '-' if in_class => ClassAtom::Char('-' as u32),
            'c' => match self.peek() {
                Some(l) if l.is_ascii_alphabetic() => {
                    self.at += 1;
                    ClassAtom::Char(l as u32 % 32)
                }
                _ => return self.error("\\c without a letter"),
            },
            '0' => {
                if self.peek().is_some_and(|d| d.is_ascii_digit()) {
                    return self.error("an octal escape");
                }
                ClassAtom::Char(0)
            }
            'x' => {
                let value = self
                    .hex(2)
                    .ok_or_else(|| format!("bad \\x escape at {}", self.at))?;
                ClassAtom::Char(value)
            }
            'u' => ClassAtom::Char(self.unicode_escape()?),
            c if SYNTAX.contains(c) || c == '/' => ClassAtom::Char(c as u32),
            _ => return self.error("an unknown escape"),
        })
    }

    fn hex(&mut self, n: usize) -> Option<u32> {
        let digits: String = self.chars.get(self.at..self.at + n)?.iter().collect();
        if digits.len() != n || !digits.chars().all(|c| c.is_ascii_hexdigit()) {
            return None;
        }
        self.at += n;
        u32::from_str_radix(&digits, 16).ok()
    }

    /// After `\u`: `XXXX` (a surrogate pair as two), or `{X...}`.
    fn unicode_escape(&mut self) -> Result<u32, String> {
        if self.eat('{') {
            let start = self.at;
            while self.peek().is_some_and(|c| c.is_ascii_hexdigit()) {
                self.at += 1;
            }
            let digits: String = self.chars[start..self.at].iter().collect();
            let value = u32::from_str_radix(&digits, 16)
                .ok()
                .filter(|v| *v <= 0x10FFFF);
            return match (value, self.eat('}')) {
                (Some(v), true) => Ok(v),
                _ => self.error("bad \\u{...} escape"),
            };
        }
        let lead = self
            .hex(4)
            .ok_or_else(|| format!("bad \\u escape at {}", self.at))?;
        if (0xD800..0xDC00).contains(&lead)
            && self.peek() == Some('\\')
            && self.peek_at(1) == Some('u')
        {
            let back = self.at;
            self.at += 2;
            match self.hex(4) {
                Some(trail) if (0xDC00..0xE000).contains(&trail) => {
                    return Ok(0x10000 + ((lead - 0xD800) << 10) + (trail - 0xDC00));
                }
                _ => self.at = back,
            }
        }
        Ok(lead)
    }

    /// After `\p` or `\P`: `{Name}` or `{Name=Value}`.
    fn property(&mut self) -> Result<(), String> {
        if !self.eat('{') {
            return self.error("\\p without {");
        }
        let start = self.at;
        while self
            .peek()
            .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_' || c == '=')
        {
            self.at += 1;
        }
        let body: String = self.chars[start..self.at].iter().collect();
        if !self.eat('}') {
            return self.error("unclosed \\p{");
        }
        let ok = match body.split_once('=') {
            Some(("General_Category" | "gc", value)) => unicode::is_general_category(value),
            Some(("Script" | "sc" | "Script_Extensions" | "scx", value)) => {
                unicode::is_script(value)
            }
            Some(_) => false,
            None => {
                unicode::is_general_category(&body) || BINARY_PROPERTIES.contains(&body.as_str())
            }
        };
        if ok {
            Ok(())
        } else {
            self.error(&format!("unknown property {body}"))
        }
    }

    fn class(&mut self) -> Result<(), String> {
        self.at += 1;
        self.eat('^');
        loop {
            match self.peek() {
                None => return self.error("unclosed class"),
                Some(']') => {
                    self.at += 1;
                    return Ok(());
                }
                _ => {}
            }
            let first = self.class_atom()?;
            if self.peek() == Some('-') && self.peek_at(1).is_some_and(|c| c != ']') {
                self.at += 1;
                let last = self.class_atom()?;
                match (first, last) {
                    (ClassAtom::Char(a), ClassAtom::Char(b)) if a <= b => {}
                    (ClassAtom::Char(_), ClassAtom::Char(_)) => {
                        return self.error("class range out of order");
                    }
                    _ => return self.error("a class escape in a range"),
                }
            }
        }
    }

    fn class_atom(&mut self) -> Result<ClassAtom, String> {
        match self.peek() {
            Some('\\') => {
                self.at += 1;
                self.class_or_char_escape(true)
            }
            Some(c) => {
                self.at += 1;
                Ok(ClassAtom::Char(c as u32))
            }
            None => self.error("unclosed class"),
        }
    }
}

/// The binary properties ECMA-262 names (and their aliases).
const BINARY_PROPERTIES: &[&str] = &[
    "ASCII",
    "ASCII_Hex_Digit",
    "AHex",
    "Alphabetic",
    "Alpha",
    "Any",
    "Assigned",
    "Bidi_Control",
    "Bidi_C",
    "Bidi_Mirrored",
    "Bidi_M",
    "Case_Ignorable",
    "CI",
    "Cased",
    "Changes_When_Casefolded",
    "CWCF",
    "Changes_When_Casemapped",
    "CWCM",
    "Changes_When_Lowercased",
    "CWL",
    "Changes_When_NFKC_Casefolded",
    "CWKCF",
    "Changes_When_Titlecased",
    "CWT",
    "Changes_When_Uppercased",
    "CWU",
    "Dash",
    "Default_Ignorable_Code_Point",
    "DI",
    "Deprecated",
    "Dep",
    "Diacritic",
    "Dia",
    "Emoji",
    "Emoji_Component",
    "EComp",
    "Emoji_Modifier",
    "EMod",
    "Emoji_Modifier_Base",
    "EBase",
    "Emoji_Presentation",
    "EPres",
    "Extended_Pictographic",
    "ExtPict",
    "Extender",
    "Ext",
    "Grapheme_Base",
    "Gr_Base",
    "Grapheme_Extend",
    "Gr_Ext",
    "Hex_Digit",
    "Hex",
    "IDS_Binary_Operator",
    "IDSB",
    "IDS_Trinary_Operator",
    "IDST",
    "ID_Continue",
    "IDC",
    "ID_Start",
    "IDS",
    "Ideographic",
    "Ideo",
    "Join_Control",
    "Join_C",
    "Logical_Order_Exception",
    "LOE",
    "Lowercase",
    "Lower",
    "Math",
    "Noncharacter_Code_Point",
    "NChar",
    "Pattern_Syntax",
    "Pat_Syn",
    "Pattern_White_Space",
    "Pat_WS",
    "Quotation_Mark",
    "QMark",
    "Radical",
    "Regional_Indicator",
    "RI",
    "Sentence_Terminal",
    "STerm",
    "Soft_Dotted",
    "SD",
    "Terminal_Punctuation",
    "Term",
    "Unified_Ideograph",
    "UIdeo",
    "Uppercase",
    "Upper",
    "Variation_Selector",
    "VS",
    "White_Space",
    "space",
    "XID_Continue",
    "XIDC",
    "XID_Start",
    "XIDS",
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_ecmascript() {
        for p in [
            "",
            "a|b",
            "a{2,3}",
            "a{2,}",
            "[^a-z]",
            "a+?",
            "([abc])+\\s+$",
            "(?<name>x)",
            "(?<n>a)\\k<n>",
            "(?<=a+)b",
            "(?<!a)b",
            "(?=a)",
            "[]",
            "[^]",
            "\\cA",
            "\\u{1F600}",
            "\\uD83D\\uDE00",
            "\\p{L}",
            "\\p{Letter}",
            "\\p{Script=Greek}",
            "\\P{scx=Hira}",
            "\\p{ASCII_Hex_Digit}",
            "[\\d-]",
            "[-a]",
            "[a-]",
            "\\1(a)",
            "(?i:a)",
            "(?-m:a)",
            "(?i-s:a)",
            "(?<a>x)|(?<a>y)",
            "\\/",
            "[\\b]",
            "\\0",
            "^\\$\\.",
            "(?<$é1>a)",
        ] {
            assert!(is_valid(p), "{p:?}: {:?}", check(p));
        }
    }

    #[test]
    fn refuses_what_ecmascript_does() {
        for p in [
            "^(abc]",
            "*a",
            "[z-a]",
            "\\",
            "a)",
            "[abc",
            "\\a",
            "(?P<name>x)",
            "(?P<n>a)(?P=n)",
            "(?#comment)a",
            "(?i)abc",
            "(?ims)abc",
            "a{3,2}",
            "a**",
            "\\2(a)",
            "\\k<nope>(?<n>a)",
            "(?<a>x)(?<a>y)",
            "[\\d-z]",
            "\\p{Nope}",
            "\\p{Script=Nope}",
            "\\p{Foo=Bar}",
            "a{",
            "}",
            "]",
            "(?<1a>x)",
            "(?=a)*",
            "\\b+",
            "\\u{110000}",
            "\\x4",
            "\\01",
            "(?ii:a)",
            "(?-:a)",
            "(?<a>x)(?:(?<a>y))",
        ] {
            assert!(!is_valid(p), "{p:?} accepted");
        }
    }

    #[test]
    fn deep_nesting_is_refused_not_a_stack_overflow() {
        // On a 2 MiB stack, like a tokio worker's.
        std::thread::Builder::new()
            .stack_size(2 << 20)
            .spawn(|| {
                let nested = |n: usize, open: &str| open.repeat(n) + &")".repeat(n);
                assert!(is_valid(&nested(MAX_NESTING - 1, "(")));
                for open in ["(", "(?:", "(?=", "(?<!"] {
                    assert!(!is_valid(&nested(MAX_NESTING + 1, open)), "{open}");
                    assert!(!is_valid(&nested(100_000, open)), "{open}");
                }
            })
            .unwrap()
            .join()
            .unwrap();
    }

    #[test]
    fn pass7_wave7b1_named_group_scoping_and_linear_complexity() {
        // ES2025 sibling disjunction alternatives may reuse a group name.
        assert!(is_valid("(?<a>x)|(?<a>y)"));
        assert!(is_valid("(?:(?<a>x)|(?<a>y))|(?<a>z)"));
        assert!(is_valid("(?:(?<a>x)|(?<a>y))\\k<a>"));
        // Same alternative (even with nested disjunctions) must be rejected.
        assert!(!is_valid("(?<a>x)(?<a>y)"));
        assert!(!is_valid("(?<a>x)(?:(?<a>y)|z)"));
        assert!(!is_valid("(?:(?<a>x)|z)(?<a>y)"));
        // Deeply nested repeated named groups in sibling alternatives must stay linear.
        let mut pat = "(?:".repeat(120);
        for i in 0..2_000 {
            if i > 0 {
                pat.push('|');
            }
            pat.push_str("(?<a>x)");
        }
        pat.push_str(&")".repeat(120));
        assert!(is_valid(&pat));
    }
}
