//! Internationalized domain names: Punycode (RFC 3492), UTS #46 processing
//! (ToASCII, nontransitional), and IDNA2008's rules for labels (RFC 5891,
//! derived properties and contextual rules of RFC 5892, the Bidi rule of
//! RFC 5893), on the tables of [`crate::unicode`].
//!
//! UTS #46 is checked against Unicode's own test (IdnaTestV2.txt);
//! [`hostname`] and [`idn_hostname`] are what JSON Schema's `hostname`
//! and `idn-hostname` formats mean. ASCII names, the common case, are
//! checked in one pass over their bytes without allocating.

use std::borrow::Cow;

use crate::unicode::{self, Bidi, Idna, Joining, Script, Uts46};

pub mod punycode {
    const BASE: u32 = 36;
    const T_MIN: u32 = 1;
    const T_MAX: u32 = 26;
    const SKEW: u32 = 38;
    const DAMP: u32 = 700;
    const INITIAL_BIAS: u32 = 72;
    const INITIAL_N: u32 = 128;

    fn adapt(mut delta: u32, points: u32, first: bool) -> u32 {
        // (Divisions by constants, which compile to multiplications.)
        delta = if first { delta / DAMP } else { delta / 2 };
        delta += div(delta, points).0;
        let mut k = 0;
        while delta > ((BASE - T_MIN) * T_MAX) / 2 {
            delta /= BASE - T_MIN;
            k += BASE;
        }
        k + (BASE - T_MIN + 1) * delta / (delta + SKEW)
    }

    fn threshold(k: u32, bias: u32) -> u32 {
        if k <= bias {
            T_MIN
        } else if k >= bias + T_MAX {
            T_MAX
        } else {
            k - bias
        }
    }

    /// The Unicode label of a Punycode one (without `xn--`); digits are
    /// read in either case.
    pub fn decode(input: &str) -> Option<String> {
        let (mut output, digits): (Vec<char>, &str) = match input.rfind('-') {
            Some(i) => {
                let mut output = Vec::with_capacity(input.len());
                output.extend(input[..i].chars());
                (output, &input[i + 1..])
            }
            None => (Vec::with_capacity(input.len()), input),
        };
        if !output.iter().all(char::is_ascii) || !digits.is_ascii() {
            return None;
        }
        let (mut n, mut i, mut bias) = (INITIAL_N, 0u32, INITIAL_BIAS);
        let mut digits = digits.bytes().peekable();
        while digits.peek().is_some() {
            let old = i;
            let mut w = 1u32;
            let mut k = BASE;
            loop {
                let d = match digits.next()? {
                    c @ b'a'..=b'z' => c - b'a',
                    c @ b'A'..=b'Z' => c - b'A',
                    c @ b'0'..=b'9' => c - b'0' + 26,
                    _ => return None,
                } as u32;
                i = i.checked_add(d.checked_mul(w)?)?;
                let t = threshold(k, bias);
                if d < t {
                    break;
                }
                w = w.checked_mul(BASE - t)?;
                k += BASE;
            }
            let len = output.len() as u32 + 1;
            bias = adapt(i - old, len, old == 0);
            let (quotient, remainder) = div(i, len);
            n = n.checked_add(quotient)?;
            i = remainder;
            output.insert(i as usize, char::from_u32(n)?);
            i += 1;
        }
        Some(output.into_iter().collect())
    }

    /// The Punycode form of a label (without `xn--`).
    pub fn encode(input: &str) -> Option<String> {
        let mut output = String::new();
        encode_into(input, &mut output)?;
        Some(output)
    }

    /// [`encode`], appended to `output`.
    pub(super) fn encode_into(input: &str, output: &mut String) -> Option<()> {
        // The code points, on the stack for labels of up to 64 (the longest
        // DNS allows is 63 bytes).
        let mut stack = [0u32; 64];
        let heap: Vec<u32>;
        let total = input.chars().count();
        let points: &[u32] = if total <= stack.len() {
            for (slot, c) in stack.iter_mut().zip(input.chars()) {
                *slot = c.into();
            }
            &stack[..total]
        } else {
            heap = input.chars().map(u32::from).collect();
            &heap
        };
        let chars = || points.iter().copied();
        let start = output.len();
        output.extend(input.chars().filter(char::is_ascii));
        let basic = (output.len() - start) as u32;
        let mut handled = basic;
        if basic > 0 {
            output.push('-');
        }
        let (mut n, mut delta, mut bias) = (INITIAL_N, 0u32, INITIAL_BIAS);
        while (handled as usize) < total {
            let m = chars().filter(|&c| c >= n).min()?;
            delta = delta.checked_add((m - n).checked_mul(handled + 1)?)?;
            n = m;
            for c in chars() {
                if c < n {
                    delta = delta.checked_add(1)?;
                }
                if c == n {
                    let mut q = delta;
                    let mut k = BASE;
                    loop {
                        let t = threshold(k, bias);
                        if q < t {
                            break;
                        }
                        let (quotient, remainder) = div(q - t, BASE - t);
                        output.push(digit(t + remainder));
                        q = quotient;
                        k += BASE;
                    }
                    output.push(digit(q));
                    bias = adapt(delta, handled + 1, handled == basic);
                    delta = 0;
                    handled += 1;
                }
            }
            delta += 1;
            n += 1;
        }
        Some(())
    }

    /// Divisors up to this (Punycode's base, labels' lengths) are divided
    /// by multiplying.
    const SMALL: usize = 64;

    /// Each small divisor's multiplier and shift: `q / d` is `q * m >> s`
    /// for every 32-bit `q` (rounding the multiplier up, as Granlund and
    /// Montgomery do), sparing a hardware division per digit.
    static RECIPROCALS: [(u64, u32); SMALL + 1] = {
        let mut table = [(0, 0); SMALL + 1];
        let mut d = 1;
        while d <= SMALL as u64 {
            let bits = 64 - (d - 1).leading_zeros();
            let shift = 32 + bits;
            table[d as usize] = ((1u128 << shift).div_ceil(d as u128) as u64, shift);
            d += 1;
        }
        table
    };

    /// `q / d` and `q % d` (`d` > 0).
    pub(super) fn div(q: u32, d: u32) -> (u32, u32) {
        match RECIPROCALS.get(d as usize) {
            Some(&(m, shift)) => {
                let quotient = ((u128::from(q) * u128::from(m)) >> shift) as u32;
                (quotient, q - quotient * d)
            }
            None => (q / d, q % d),
        }
    }

    fn digit(d: u32) -> char {
        (if d < 26 {
            b'a' + d as u8
        } else {
            b'0' + (d - 26) as u8
        }) as char
    }
}

/// UTS #46 processing options (all on by default).
#[derive(Clone, Copy, Debug)]
pub struct Options {
    pub check_hyphens: bool,
    pub check_bidi: bool,
    pub check_joiners: bool,
    pub use_std3_ascii_rules: bool,
    pub verify_dns_length: bool,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            check_hyphens: true,
            check_bidi: true,
            check_joiners: true,
            use_std3_ascii_rules: true,
            verify_dns_length: true,
        }
    }
}

/// Why a name was refused (the UTS #46 step, as its test file names them).
pub type Error = &'static str;

/// UTS #46 processing (nontransitional): the labels in Unicode, or the
/// first error.
pub fn to_unicode(domain: &str, options: Options) -> Result<Vec<String>, Error> {
    let (normalized, disallowed) = map(domain);
    let labels = labels(&normalized, disallowed, options)?;
    Ok(labels.into_iter().map(Cow::into_owned).collect())
}

/// [`to_unicode`]'s labels of a mapped and normalised name: as they are in
/// it, or decoded from Punycode.
fn labels(
    normalized: &str,
    disallowed: bool,
    options: Options,
) -> Result<Vec<Cow<'_, str>>, Error> {
    let mut error = disallowed.then_some("P1");
    let mut labels = Vec::with_capacity(normalized.bytes().filter(|&b| b == b'.').count() + 1);
    let mut rtl = false;
    for label in normalized.split('.') {
        let (label, decoded) = match strip_ace(label) {
            Some(body) => {
                if !label.is_ascii() {
                    error.get_or_insert("P4");
                    labels.push(Cow::Borrowed(label));
                    continue;
                }
                match punycode::decode(body) {
                    Some(u) if !u.is_empty() && !u.is_ascii() => (Cow::Owned(u), true),
                    _ => {
                        error.get_or_insert("P4");
                        labels.push(Cow::Borrowed(label));
                        continue;
                    }
                }
            }
            None => (Cow::Borrowed(label), false),
        };
        match valid_label(&label, decoded, options) {
            Ok(right_to_left) => rtl |= right_to_left,
            Err(e) => {
                error.get_or_insert(e);
            }
        }
        labels.push(label);
    }
    // (A label failing the checks above made an error already, before any
    // the Bidi rule could make, so its direction is not needed.)
    if options.check_bidi && rtl {
        for label in &labels {
            if !label.is_empty() && !bidi_rule(label) {
                error.get_or_insert("B");
            }
        }
    }
    match error {
        Some(e) => Err(e),
        None => Ok(labels),
    }
}

/// Whether a label has a right-to-left character (Bidi R, AL or AN).
fn right_to_left(label: &str) -> bool {
    label
        .chars()
        .any(|c| matches!(unicode::bidi(c), Bidi::R | Bidi::AL | Bidi::AN))
}

/// UTS #46 mapping (nontransitional) and NFC, and whether a code point
/// was disallowed.
fn map(domain: &str) -> (String, bool) {
    let mut mapped = String::with_capacity(domain.len());
    let mut disallowed = false;
    // Characters that stay are copied a run at a time.
    let mut run = 0;
    for (i, c) in domain.char_indices() {
        let replacement = match unicode::uts46(c) {
            Uts46::Valid | Uts46::Deviation => continue,
            Uts46::Disallowed => {
                disallowed = true;
                continue;
            }
            Uts46::Ignored => "",
            Uts46::Mapped(at, len) => unicode::uts46_mapping(at, len),
        };
        mapped.push_str(&domain[run..i]);
        mapped.push_str(replacement);
        run = i + c.len_utf8();
    }
    mapped.push_str(&domain[run..]);
    (unicode::nfc_owned(mapped), disallowed)
}

/// UTS #46 ToASCII (nontransitional).
pub fn to_ascii(domain: &str, options: Options) -> Result<String, Error> {
    let (normalized, disallowed) = map(domain);
    let labels = labels(&normalized, disallowed, options)?;
    // Each label in ASCII (Punycode where it is not), then their lengths.
    let mut ascii = String::with_capacity(normalized.len() + 8);
    let mut label_lengths_fit = true;
    for (i, label) in labels.iter().enumerate() {
        if i > 0 {
            ascii.push('.');
        }
        let start = ascii.len();
        if label.is_ascii() {
            ascii.push_str(label);
        } else {
            ascii.push_str("xn--");
            punycode::encode_into(label, &mut ascii).ok_or("A3")?;
        }
        label_lengths_fit &= (1..=63).contains(&(ascii.len() - start));
    }
    if options.verify_dns_length {
        // (A final empty label, a root label, is an empty label too.)
        if !(1..=253).contains(&ascii.len()) {
            return Err("A4_1");
        }
        if !label_lengths_fit {
            return Err("A4_2");
        }
    }
    Ok(ascii)
}

/// Whether [`to_ascii`]'s last steps (DNS lengths verified) succeed on
/// [`to_unicode`]'s labels, without keeping what they make.
fn ascii_lengths_fit(labels: &[Cow<str>]) -> bool {
    let mut encoded = String::new();
    let mut length = 0;
    for label in labels {
        let len = if label.is_ascii() {
            label.len()
        } else {
            encoded.clear();
            if punycode::encode_into(label, &mut encoded).is_none() {
                return false;
            }
            4 + encoded.len()
        };
        if !(1..=63).contains(&len) {
            return false;
        }
        length += len + 1;
    }
    (1..=253).contains(&length.saturating_sub(1))
}

/// The label after `xn--` (in any case), if it has the prefix.
fn strip_ace(label: &str) -> Option<&str> {
    let prefix = label.get(..4)?;
    prefix.eq_ignore_ascii_case("xn--").then(|| &label[4..])
}

/// UTS #46 validity criteria (section 4.1) of a label.
/// Whether the label is right-to-left (has a character of Bidi class R,
/// AL or AN), when it passes.
fn valid_label(label: &str, decoded: bool, options: Options) -> Result<bool, Error> {
    if !decoded && label.is_ascii() {
        // (No ASCII character is right-to-left.)
        return valid_ascii_label(label, options).map(|()| false);
    }
    if decoded && !unicode::is_nfc(label) {
        return Err("V1");
    }
    // What the checks need, in one pass.
    let (mut first, mut last, mut third, mut fourth) = (None, None, None, None);
    let (mut std3, mut joiner, mut rtl) = (true, false, false);
    for (i, c) in label.chars().enumerate() {
        match i {
            0 => first = Some(c),
            2 => third = Some(c),
            3 => fourth = Some(c),
            _ => {}
        }
        last = Some(c);
        if c.is_ascii() {
            std3 &= matches!(c, 'a'..='z' | '0'..='9' | '-');
        } else {
            joiner |= matches!(c, '\u{200C}' | '\u{200D}');
            rtl |= matches!(unicode::bidi(c), Bidi::R | Bidi::AL | Bidi::AN);
        }
    }
    if options.check_hyphens {
        if third == Some('-') && fourth == Some('-') {
            return Err("V2");
        }
        if first == Some('-') || last == Some('-') {
            return Err("V3");
        }
    } else if strip_ace(label).is_some() {
        return Err("V4");
    }
    if first.is_some_and(unicode::is_mark) {
        return Err("V6");
    }
    // Decoded labels were not mapped: each must be valid as it is.
    if decoded
        && label
            .chars()
            .any(|c| !matches!(unicode::uts46(c), Uts46::Valid | Uts46::Deviation))
    {
        return Err("V7");
    }
    if options.use_std3_ascii_rules && !std3 {
        return Err("U1");
    }
    if options.check_joiners && joiner {
        let chars: Vec<char> = label.chars().collect();
        for (i, c) in chars.iter().enumerate() {
            if matches!(c, '\u{200C}' | '\u{200D}') && !context_j(&chars, i) {
                return Err("C");
            }
        }
    }
    Ok(rtl)
}

/// Whether a label's third and fourth characters are hyphens.
fn hyphens_at_3_and_4(label: &str) -> bool {
    let mut chars = label.chars().skip(2);
    chars.next() == Some('-') && chars.next() == Some('-')
}

/// [`valid_label`] of an ASCII label as it was in the name (not decoded):
/// the same checks, on bytes.
fn valid_ascii_label(label: &str, options: Options) -> Result<(), Error> {
    let bytes = label.as_bytes();
    if options.check_hyphens {
        if bytes.get(2) == Some(&b'-') && bytes.get(3) == Some(&b'-') {
            return Err("V2");
        }
        if bytes.first() == Some(&b'-') || bytes.last() == Some(&b'-') {
            return Err("V3");
        }
    } else if strip_ace(label).is_some() {
        return Err("V4");
    }
    if bytes.first().is_some_and(|&b| unicode::is_mark(b as char)) {
        return Err("V6");
    }
    if options.use_std3_ascii_rules
        && bytes
            .iter()
            .any(|b| !matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'-'))
    {
        return Err("U1");
    }
    // (No joiners in ASCII.)
    Ok(())
}

/// RFC 5892, appendix A.1 and A.2 (ZERO WIDTH NON-JOINER and JOINER).
fn context_j(chars: &[char], i: usize) -> bool {
    const VIRAMA: u8 = 9;
    if i > 0 && unicode::combining_class(chars[i - 1]) == VIRAMA {
        return true;
    }
    if chars[i] == '\u{200D}' {
        return false;
    }
    // (Joining_Type:{L,D})(Joining_Type:T)* ZWNJ (Joining_Type:T)*(Joining_Type:{R,D})
    let before = chars[..i]
        .iter()
        .rev()
        .find(|c| unicode::joining(**c) != Joining::T);
    let after = chars[i + 1..]
        .iter()
        .find(|c| unicode::joining(**c) != Joining::T);
    before.is_some_and(|c| matches!(unicode::joining(*c), Joining::L | Joining::D))
        && after.is_some_and(|c| matches!(unicode::joining(*c), Joining::R | Joining::D))
}

/// RFC 5892, appendix A.3 to A.9 (the CONTEXTO characters).
fn context_o(chars: &[char], i: usize) -> bool {
    let before = i.checked_sub(1).map(|j| chars[j]);
    let after = chars.get(i + 1).copied();
    match chars[i] {
        '\u{00B7}' => before == Some('l') && after == Some('l'),
        '\u{0375}' => after.is_some_and(|c| unicode::script(c) == Some(Script::Greek)),
        '\u{05F3}' | '\u{05F4}' => {
            before.is_some_and(|c| unicode::script(c) == Some(Script::Hebrew))
        }
        '\u{30FB}' => chars.iter().any(|c| {
            matches!(
                unicode::script(*c),
                Some(Script::Hiragana | Script::Katakana | Script::Han)
            )
        }),
        '\u{0660}'..='\u{0669}' => !chars.iter().any(|c| ('\u{06F0}'..='\u{06F9}').contains(c)),
        '\u{06F0}'..='\u{06F9}' => !chars.iter().any(|c| ('\u{0660}'..='\u{0669}').contains(c)),
        _ => false,
    }
}

/// RFC 5893, section 2: the Bidi rule, for a label of a domain name with
/// right-to-left labels.
fn bidi_rule(label: &str) -> bool {
    let mut classes = label.chars().map(unicode::bidi);
    let Some(first) = classes.next() else {
        return true;
    };
    let rtl = match first {
        Bidi::R | Bidi::AL => true,
        Bidi::L => false,
        _ => return false,
    };
    // The last class that is not NSM (the first, if all after it are).
    let (mut last, mut en, mut an) = (first, first == Bidi::EN, first == Bidi::AN);
    for class in std::iter::once(first).chain(classes) {
        let allowed = if rtl {
            matches!(
                class,
                Bidi::R
                    | Bidi::AL
                    | Bidi::AN
                    | Bidi::EN
                    | Bidi::ES
                    | Bidi::CS
                    | Bidi::ET
                    | Bidi::ON
                    | Bidi::BN
                    | Bidi::Nsm
            )
        } else {
            matches!(
                class,
                Bidi::L
                    | Bidi::EN
                    | Bidi::ES
                    | Bidi::CS
                    | Bidi::ET
                    | Bidi::ON
                    | Bidi::BN
                    | Bidi::Nsm
            )
        };
        if !allowed {
            return false;
        }
        if class != Bidi::Nsm {
            last = class;
        }
        en |= class == Bidi::EN;
        an |= class == Bidi::AN;
    }
    if rtl {
        matches!(last, Bidi::R | Bidi::AL | Bidi::EN | Bidi::AN) && !(en && an)
    } else {
        matches!(last, Bidi::L | Bidi::EN)
    }
}

/// A U-label by IDNA2008 (RFC 5891, section 5.4): in NFC, the hyphen rules,
/// no leading combining mark, and every code point PVALID, or CONTEXTJ or
/// CONTEXTO with its rule met.
pub fn valid_u_label(label: &str) -> bool {
    unicode::is_nfc(label) && valid_nfc_u_label(label)
}

/// [`valid_u_label`] of a label known to be in NFC.
fn valid_nfc_u_label(label: &str) -> bool {
    let mut chars = label.chars();
    let (Some(first), last) = (chars.next(), chars.next_back()) else {
        return false;
    };
    if hyphens_at_3_and_4(label)
        || first == '-'
        || last.unwrap_or(first) == '-'
        || unicode::is_mark(first)
    {
        return false;
    }
    // The contextual rules look around: the characters at hand for them.
    let mut all: Option<Vec<char>> = None;
    label
        .chars()
        .enumerate()
        .all(|(i, c)| match unicode::idna2008(c) {
            Idna::Pvalid => true,
            Idna::Disallowed => false,
            rule => {
                let chars = all.get_or_insert_with(|| label.chars().collect());
                match rule {
                    Idna::ContextJ => context_j(chars, i),
                    _ => context_o(chars, i),
                }
            }
        })
}

/// A host name of ASCII letters, digits and hyphens (RFC 1123), at most
/// 253 characters in labels of 1 to 63, no final dot. With `idna`, labels
/// with the `xn--` prefix must be A-labels: canonical Punycode of a valid
/// IDNA2008 U-label, under the Bidi rule.
pub fn hostname(s: &str, idna: bool) -> bool {
    if s.is_empty() || s.len() > 253 {
        return false;
    }
    // One pass over the bytes, labels checked as they end; A-labels (`xn--`,
    // in any case) are left to the rest.
    let bytes = s.as_bytes();
    let mut a_labels = false;
    let mut label = |label: &[u8]| {
        a_labels |= idna && label.len() >= 4 && label[..4].eq_ignore_ascii_case(b"xn--");
        matches!(label.len(), 1..=63) && label[0] != b'-' && label[label.len() - 1] != b'-'
    };
    let mut start = 0;
    for (i, &b) in bytes.iter().enumerate() {
        match HOST_BYTES[b as usize] {
            LDH => {}
            DOT => {
                if !label(&bytes[start..i]) {
                    return false;
                }
                start = i + 1;
            }
            _ => return false,
        }
    }
    if !label(&bytes[start..]) {
        return false;
    }
    if !a_labels {
        return true;
    }
    // With `idna`, the U-labels of the A-labels, in order, and whether any
    // is right-to-left (the others, letters, digits and hyphens, are not;
    // the Bidi rule sees them as they are).
    let mut decoded = Vec::new();
    let mut rtl = false;
    for label in s.split('.') {
        let bytes = label.as_bytes();
        let ldh = matches!(bytes.len(), 1..=63)
            && bytes
                .iter()
                .all(|&b| b.is_ascii_alphanumeric() || b == b'-')
            && bytes[0] != b'-'
            && bytes[bytes.len() - 1] != b'-';
        if !ldh {
            return false;
        }
        if idna && let Some(body) = strip_ace(label) {
            match a_label(body) {
                Some(u) => {
                    rtl |= right_to_left(&u);
                    decoded.push(u);
                }
                None => return false,
            }
        }
    }
    if !rtl {
        return true;
    }
    let mut decoded = decoded.iter();
    s.split('.').all(|label| match strip_ace(label) {
        Some(_) => bidi_rule(decoded.next().expect("decoded above")),
        None => bidi_rule(label),
    })
}

const LDH: u8 = 1;
const DOT: u8 = 2;

/// Letters, digits and hyphens (LDH), and full stops (DOT), by byte.
static HOST_BYTES: [u8; 256] = {
    let mut table = [0; 256];
    let mut b = 0;
    while b < 256 {
        if (b as u8).is_ascii_alphanumeric() || b == b'-' as usize {
            table[b] = LDH;
        }
        b += 1;
    }
    table[b'.' as usize] = DOT;
    table
};

/// The U-label of an A-label's Punycode, if it is canonical and valid.
fn a_label(body: &str) -> Option<String> {
    let u = punycode::decode(body)?;
    let canonical = punycode::encode(&u).is_some_and(|again| again.eq_ignore_ascii_case(body));
    (canonical && !u.is_ascii() && valid_u_label(&u)).then_some(u)
}

/// An internationalized host name: UTS #46 processing (mapping, NFC, the
/// label checks, the Bidi rule, DNS lengths), then IDNA2008's rules for
/// each label (derived properties, contextual rules), A-labels canonical;
/// labels separated by any of the four full stops, none empty, no final one.
pub fn idn_hostname(s: &str) -> bool {
    if s.is_ascii()
        && let Some(valid) = ascii_idn_hostname(s)
    {
        return valid;
    }
    let dots = ['.', '\u{3002}', '\u{FF0E}', '\u{FF61}'];
    if s.is_empty() || s.split(dots).any(str::is_empty) {
        return false;
    }
    // ToASCII's checks (to_ascii), on to_unicode's labels.
    let (mapped, disallowed) = map(s);
    let Ok(labels) = labels(&mapped, disallowed, Options::default()) else {
        return false;
    };
    if !ascii_lengths_fit(&labels) {
        return false;
    }
    // A-labels must be canonical Punycode too.
    for label in mapped.split('.') {
        if let Some(body) = strip_ace(label)
            && a_label(body).is_none()
        {
            return false;
        }
    }
    // (The labels are in NFC: those of the mapped name are, decoded ones
    // were held to it.)
    labels.iter().all(|l| l.is_ascii() || valid_nfc_u_label(l))
}

/// [`idn_hostname`] of an ASCII name, without allocating: each label
/// mapped as UTS #46 maps it and held to the same rules. `None` (decided
/// the general way) where a character is not simply mapped (see
/// [`unicode::ascii_simple`]) or a label is an A-label.
fn ascii_idn_hostname(s: &str) -> Option<bool> {
    let mut length = 0;
    for label in s.split('.') {
        let bytes = label.as_bytes();
        let (Some(&first), Some(&last)) = (bytes.first(), bytes.last()) else {
            return Some(false);
        };
        let mut head = [0u8; 4];
        let mut std3 = true;
        for (i, &b) in bytes.iter().enumerate() {
            let m = unicode::ascii_simple(b);
            if m == 0 {
                return None;
            }
            if let Some(h) = head.get_mut(i) {
                *h = m;
            }
            std3 &= matches!(m, b'a'..=b'z' | b'0'..=b'9' | b'-');
        }
        if bytes.len() >= 4 && head.eq_ignore_ascii_case(b"xn--") {
            return None;
        }
        // V2, V3, V6, U1 (valid_label), A4_2 (to_ascii).
        let (first, last) = (unicode::ascii_simple(first), unicode::ascii_simple(last));
        let hyphens = (bytes.len() >= 4 && head[2] == b'-' && head[3] == b'-')
            || first == b'-'
            || last == b'-';
        if hyphens || unicode::is_mark(first as char) || !std3 || bytes.len() > 63 {
            return Some(false);
        }
        length += bytes.len() + 1;
    }
    // A4_1.
    Some(length - 1 <= 253)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn small_divisions_are_exact() {
        for d in 1..=70 {
            for q in (0..100_000).chain([u32::MAX, u32::MAX - 1, u32::MAX / d, 1 << 31]) {
                assert_eq!(punycode::div(q, d), (q / d, q % d), "{q} / {d}");
            }
        }
    }

    #[test]
    fn punycode_round_trips() {
        // RFC 3492, section 7.1 (a few of its samples).
        for (unicode, ascii) in [
            (
                "\u{0644}\u{064A}\u{0647}\u{0645}\u{0627}\u{0628}\u{062A}\u{0643}\u{0644}\u{0645}\u{0648}\u{0634}\u{0639}\u{0631}\u{0628}\u{064A}\u{061F}",
                "egbpdaj6bu4bxfgehfvwxn",
            ),
            (
                "\u{4ED6}\u{4EEC}\u{4E3A}\u{4EC0}\u{4E48}\u{4E0D}\u{8BF4}\u{4E2D}\u{6587}",
                "ihqwcrb4cv8a8dqg056pqjye",
            ),
            ("b\u{fc}cher", "bcher-kva"),
            ("-> $1.00 <-", "-> $1.00 <--"),
        ] {
            assert_eq!(punycode::encode(unicode).as_deref(), Some(ascii));
            assert_eq!(punycode::decode(ascii).as_deref(), Some(unicode));
        }
        assert_eq!(punycode::decode("X"), None);
        assert_eq!(
            punycode::decode("bcher-KVA").as_deref(),
            Some("b\u{fc}cher")
        );
    }

    #[test]
    fn host_names() {
        assert!(hostname("www.example.com", true));
        assert!(hostname("xn--bcher-kva.example", true) && hostname("Xn--bcher-kva.example", true));
        assert!(!hostname("xn--X", true) && hostname("xn--X", false));
        assert!(!hostname("example.", true) && !hostname("-a.b", true) && !hostname("a_b", true));
        assert!(hostname("a--b.com", true));
        assert!(
            idn_hostname("실례.테스트")
                && idn_hostname("ｘｎ--nxasmq6b")
                && idn_hostname("a\u{200B}b")
        );
        assert!(
            !idn_hostname("〮실례.테스트") && !idn_hostname("example。") && !idn_hostname("xn---9uc")
        );
        assert!(idn_hostname("l\u{B7}l") && !idn_hostname("a\u{B7}l"));
        assert!(!idn_hostname("\u{0660}\u{0661}") && idn_hostname("\u{0628}\u{0660}\u{0628}"));
        assert_eq!(
            to_ascii("Bücher.example", Options::default()).as_deref(),
            Ok("xn--bcher-kva.example")
        );
    }

    /// Unicode's own test of UTS #46 (IdnaTestV2.txt), where at hand
    /// (WAFI_TEST_UCD names its directory): ToASCII, nontransitional, with
    /// every check on; an error where the file has one, else its result.
    #[test]
    fn unicode_idna_test() {
        let Ok(dir) = std::env::var("WAFI_TEST_UCD") else {
            return;
        };
        let text = std::fs::read_to_string(format!("{dir}/IdnaTestV2.txt")).unwrap();
        let unescape = |s: &str| -> String {
            let s = s.trim();
            if s == "\"\"" {
                return String::new();
            }
            let mut out = String::new();
            let mut rest = s;
            while let Some(i) = rest.find("\\u") {
                out.push_str(&rest[..i]);
                let hex = &rest[i + 2..i + 6];
                out.push(
                    char::from_u32(u32::from_str_radix(hex, 16).unwrap()).unwrap_or('\u{FFFD}'),
                );
                rest = &rest[i + 6..];
            }
            out.push_str(rest);
            out
        };
        let (mut passed, mut failures) = (0, Vec::new());
        for line in text.lines() {
            let line = line.split('#').next().unwrap();
            if line.trim().is_empty() {
                continue;
            }
            let f: Vec<&str> = line.split(';').collect();
            let source = unescape(f[0]);
            let to_unicode = if f[1].trim().is_empty() {
                source.clone()
            } else {
                unescape(f[1])
            };
            let unicode_status = f[2].trim();
            let ascii = if f[3].trim().is_empty() {
                to_unicode.clone()
            } else {
                unescape(f[3])
            };
            let status = if f[4].trim().is_empty() {
                unicode_status
            } else {
                f[4].trim()
            };
            let want_error = !status.is_empty() && status != "[]";
            let got = to_ascii(&source, Options::default());
            match (&got, want_error) {
                (Err(_), true) => passed += 1,
                (Ok(a), false) if *a == ascii => passed += 1,
                _ => failures.push(format!(
                    "{source:?}: got {got:?}, want {} {status}",
                    if want_error {
                        "an error"
                    } else {
                        ascii.as_str()
                    }
                )),
            }
        }
        assert!(
            failures.is_empty(),
            "{passed} passed, {} failed:\n{}",
            failures.len(),
            failures[..failures.len().min(40)].join("\n")
        );
        assert!(passed > 6000, "{passed}");
    }
}
