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
    /// The longest Punycode decoded (bytes) and the longest label encoded
    /// (characters), as the `idna` crate has them: time grows with the
    /// square of the length, and DNS labels are 63 bytes at most.
    const MAX_DECODE: usize = 2000;
    const MAX_ENCODE: usize = 1000;

    fn adapt(mut delta: u32, points: u32, first: bool) -> u32 {
        // (Divisions by constants, which compile to multiplications.)
        delta = if first { delta / DAMP } else { delta / 2 };
        delta += div(delta, points).0;
        let mut k = 0;
        while delta > ((BASE - T_MIN) * T_MAX) / 2 {
            delta /= BASE - T_MIN;
            k += BASE;
        }
        k + u32::from(ADAPTED[delta as usize])
    }

    /// The last step of [`adapt`] for each `delta` it can have then (at
    /// most 455): `36 · delta / (delta + 38)`, without a division.
    static ADAPTED: [u8; ((BASE - T_MIN) * T_MAX / 2 + 1) as usize] = {
        let mut table = [0; ((BASE - T_MIN) * T_MAX / 2 + 1) as usize];
        let mut delta = 0;
        while delta < table.len() as u32 {
            table[delta as usize] = ((BASE - T_MIN + 1) * delta / (delta + SKEW)) as u8;
            delta += 1;
        }
        table
    };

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
        let mut output = String::with_capacity(input.len() * 2);
        decode_into(input, &mut output)?;
        Some(output)
    }

    /// [`decode`], into `output` (emptied first).
    pub(super) fn decode_into(input: &str, output: &mut String) -> Option<()> {
        output.clear();
        if input.len() > MAX_DECODE {
            return None;
        }
        // The last delimiter ends the basic code points, if there are any
        // before it (RFC 3492, 6.2): a leading one is no delimiter, and
        // then not a digit either.
        let (basic, digits) = match input.rfind('-') {
            Some(i) if i > 0 => (&input[..i], &input[i + 1..]),
            _ => ("", input),
        };
        if !basic.is_ascii() || !digits.is_ascii() {
            return None;
        }
        // The code points, inserted where they go: at most one per byte of
        // the input, on the stack for labels as DNS has them.
        let mut stack = ['\0'; 64];
        let mut heap = Vec::new();
        let chars: &mut [char] = if input.len() <= stack.len() {
            &mut stack
        } else {
            heap.resize(input.len(), '\0');
            &mut heap
        };
        for (slot, c) in chars.iter_mut().zip(basic.chars()) {
            *slot = c;
        }
        let mut count = basic.len();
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
            let len = count as u32 + 1;
            bias = adapt(i - old, len, old == 0);
            let (quotient, remainder) = div(i, len);
            n = n.checked_add(quotient)?;
            i = remainder;
            let at = i as usize;
            chars.copy_within(at..count, at + 1);
            chars[at] = char::from_u32(n)?;
            count += 1;
            i += 1;
        }
        output.extend(&chars[..count]);
        Some(())
    }

    /// The Punycode form of a label (without `xn--`).
    pub fn encode(input: &str) -> Option<String> {
        let mut output = String::new();
        encode_into(input, &mut output)?;
        Some(output)
    }

    /// [`encode`], appended to `output`.
    pub(super) fn encode_into(input: &str, output: &mut String) -> Option<()> {
        // (Encoding takes time growing with the square of the length.)
        if input.len() > MAX_ENCODE && input.chars().count() > MAX_ENCODE {
            return None;
        }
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
        let start = output.len();
        output.extend(input.chars().filter(char::is_ascii));
        let basic = (output.len() - start) as u32;
        if basic > 0 {
            output.push('-');
        }
        // No sum can overflow when the label is short enough (RFC 3492,
        // section 6.4): its digits are then worked out without checks.
        let unchecked = (total as u32 + 1).checked_mul(char::MAX as u32 - INITIAL_N);
        if unchecked.is_some() && total < u32::MAX as usize {
            deltas::<false>(points, basic, output)
        } else {
            deltas::<true>(points, basic, output)
        }
    }

    /// The deltas of [`encode_into`] as digits, `CHECKED` for overflow (or
    /// not, where it cannot happen).
    fn deltas<const CHECKED: bool>(points: &[u32], basic: u32, output: &mut String) -> Option<()> {
        let add = |a: u32, b: u32| {
            if CHECKED {
                a.checked_add(b)
            } else {
                Some(a + b)
            }
        };
        let mul = |a: u32, b: u32| {
            if CHECKED {
                a.checked_mul(b)
            } else {
                Some(a * b)
            }
        };
        let total = points.len();
        let mut handled = basic;
        let (mut n, mut delta, mut bias) = (INITIAL_N, 0u32, INITIAL_BIAS);
        while (handled as usize) < total {
            let m = points.iter().copied().filter(|&c| c >= n).min()?;
            delta = add(delta, mul(m - n, handled + 1)?)?;
            n = m;
            for &c in points {
                if c < n {
                    delta = add(delta, 1)?;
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
                        output.push(digit(t + remainder) as char);
                        q = quotient;
                        k += BASE;
                    }
                    output.push(digit(q) as char);
                    bias = adapt(delta, handled + 1, handled == basic);
                    delta = 0;
                    handled += 1;
                }
            }
            delta = add(delta, 1)?;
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

    fn digit(d: u32) -> u8 {
        if d < 26 {
            b'a' + d as u8
        } else {
            b'0' + (d - 26) as u8
        }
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
    let mut labels = Vec::new();
    each_label(&normalized, disallowed, options, false, |label, _| {
        labels.push(label.to_string())
    })?;
    Ok(labels)
}

/// [`to_unicode`]'s checks of a mapped and normalised name, and each label
/// in Unicode as it is in the name or decoded from Punycode, with that
/// label of the name (`each(label, source)`, called before the checks are
/// done: what it makes is to be dropped on an error). With `dns_lengths`
/// (ToASCII's DNS lengths verified), an A-label too long for DNS is an
/// error before it is decoded.
fn each_label(
    normalized: &str,
    disallowed: bool,
    options: Options,
    dns_lengths: bool,
    mut each: impl FnMut(&str, &str),
) -> Result<(), Error> {
    let mut error = disallowed.then_some("P1");
    let mut rtl = false;
    let mut decoded = String::new();
    for source in normalized.split('.') {
        // An A-label too long for DNS (it stays as it is) is refused before
        // it is decoded.
        if dns_lengths && source.len() > 63 && strip_ace(source).is_some() {
            error.get_or_insert("A4_2");
            continue;
        }
        let Some((label, was_punycode)) = unicode_label(source, &mut decoded) else {
            error.get_or_insert("P4");
            continue;
        };
        match valid_label(label, was_punycode, options) {
            Ok(right_to_left) => rtl |= right_to_left,
            Err(e) => {
                error.get_or_insert(e);
            }
        }
        each(label, source);
    }
    // (A label failing the checks above made an error already, before any
    // the Bidi rule could make, so its direction is not needed; the labels
    // are decoded again, as rarely as names are right-to-left.)
    if options.check_bidi && rtl && error.is_none() {
        for source in normalized.split('.') {
            if let Some((label, _)) = unicode_label(source, &mut decoded)
                && !label.is_empty()
                && !bidi_rule(label)
            {
                error = Some("B");
                break;
            }
        }
    }
    match error {
        Some(e) => Err(e),
        None => Ok(()),
    }
}

/// A label of the mapped name in Unicode: as it is, or decoded from its
/// Punycode into `buffer` (and whether it was); `None` where that fails
/// (or gives nothing, or ASCII).
fn unicode_label<'l>(source: &'l str, buffer: &'l mut String) -> Option<(&'l str, bool)> {
    let Some(body) = strip_ace(source) else {
        return Some((source, false));
    };
    if !source.is_ascii() {
        return None;
    }
    punycode::decode_into(body, buffer)?;
    (!buffer.is_empty() && !buffer.is_ascii()).then_some((buffer.as_str(), true))
}

/// Whether a label has a right-to-left character (Bidi R, AL or AN).
fn right_to_left(label: &str) -> bool {
    label
        .chars()
        .any(|c| matches!(unicode::bidi(c), Bidi::R | Bidi::AL | Bidi::AN))
}

/// UTS #46 mapping (nontransitional) and NFC, and whether a code point
/// was disallowed.
fn map(domain: &str) -> (Cow<'_, str>, bool) {
    let mut mapped = String::new();
    let mut disallowed = false;
    // Characters that stay are copied a run at a time (and a name that
    // stays as it is, as most do, not at all).
    let mut run = 0;
    for (i, c) in domain.char_indices() {
        if c.is_ascii() && unicode::ascii_simple(c as u8) == c as u8 || unicode::plain(c) {
            continue;
        }
        let replacement = match unicode::uts46(c) {
            Uts46::Valid | Uts46::Deviation => continue,
            Uts46::Disallowed => {
                disallowed = true;
                continue;
            }
            Uts46::Ignored => "",
            Uts46::Mapped(at, len) => unicode::uts46_mapping(at, len),
        };
        if mapped.capacity() == 0 {
            mapped.reserve(domain.len() + 8);
        }
        mapped.push_str(&domain[run..i]);
        mapped.push_str(replacement);
        run = i + c.len_utf8();
    }
    if run == 0 {
        return (unicode::nfc_cow(domain), disallowed);
    }
    mapped.push_str(&domain[run..]);
    (Cow::Owned(unicode::nfc_owned(mapped)), disallowed)
}

/// UTS #46 ToASCII (nontransitional).
pub fn to_ascii(domain: &str, options: Options) -> Result<String, Error> {
    if let Some(ascii) = ascii_to_ascii(domain, options) {
        return ascii;
    }
    to_ascii_generally(domain, options)
}

/// [`to_ascii`] the general way, for any name.
fn to_ascii_generally(domain: &str, options: Options) -> Result<String, Error> {
    let (normalized, disallowed) = map(domain);
    // Each label in ASCII (Punycode where it is not), then their lengths.
    let mut ascii = String::with_capacity(normalized.len() + 8);
    let (mut label_lengths_fit, mut encoded) = (true, true);
    each_label(
        &normalized,
        disallowed,
        options,
        options.verify_dns_length,
        |label, source| {
            let start = ascii.len();
            if label.is_ascii() {
                ascii.push_str(label);
            } else if let Some(a_label) = given_a_label(source) {
                ascii.push_str(a_label);
            } else {
                ascii.push_str("xn--");
                encoded &= punycode::encode_into(label, &mut ascii).is_some();
            }
            label_lengths_fit &= (1..=63).contains(&(ascii.len() - start));
            // (A full stop after each, the last one's taken off below.)
            ascii.push('.');
        },
    )?;
    ascii.pop();
    if !encoded {
        return Err("A3");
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

/// A label's length in ASCII, as [`to_ascii`] makes it (`None` where its
/// Punycode overflows); `encoded` is room for the Punycode.
fn ascii_length(label: &str, source: &str, encoded: &mut String) -> Option<usize> {
    if label.is_ascii() {
        Some(label.len())
    } else if let Some(a_label) = given_a_label(source) {
        Some(a_label.len())
    } else {
        encoded.clear();
        punycode::encode_into(label, encoded)?;
        Some(4 + encoded.len())
    }
}

/// A label of the mapped name that [`each_label`] decoded from Punycode:
/// encoding what it decoded to gives it back (Punycode is canonical, as
/// the tests check), so its Punycode need not be made again.
fn given_a_label(source: &str) -> Option<&str> {
    strip_ace(source).map(|_| source)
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
        let bytes = label.as_bytes();
        let std3 = bytes
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || b == b'-');
        return valid_ascii_label(bytes, std3, options).map(|()| false);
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
        } else if !unicode::plain(c) {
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

/// [`to_ascii`] of an ASCII name each of whose characters maps to one ASCII
/// character (itself or, upper case, its lower case), on bytes as the
/// `idna` crate's passthrough of plain labels: one pass that checks each
/// label as it ends ([`valid_ascii_label`], or A-labels decoded) and its
/// length, then the name as it is or in lower case. `None` for any other
/// name, or a right-to-left one (the general way).
fn ascii_to_ascii(domain: &str, options: Options) -> Option<Result<String, Error>> {
    let bytes = domain.as_bytes();
    // Faster still (`idna` passes such labels through unchecked too):
    // lower-case letters and full stops only (no hyphen, no A-label,
    // nothing to map), so only the lengths to check.
    let mut label = 0;
    let mut lengths_fit = true;
    if bytes.iter().all(|&b| {
        if b.is_ascii_lowercase() {
            label += 1;
            true
        } else if b == b'.' {
            lengths_fit &= (1..=63).contains(&label);
            label = 0;
            true
        } else {
            false
        }
    }) {
        lengths_fit &= (1..=63).contains(&label);
        return Some(match options.verify_dns_length {
            true if !(1..=253).contains(&bytes.len()) => Err("A4_1"),
            true if !lengths_fit => Err("A4_2"),
            _ => Ok(domain.to_owned()),
        });
    }
    let (mut error, mut lengths_fit) = (None, true);
    let (mut lowered, mut decoded) = (String::new(), String::new());
    // A label's checks as it ends (`None`: the general way); `std3`: as
    // `valid_ascii_label` takes it.
    let mut label_ends = |label: &[u8], std3: bool| {
        lengths_fit &= (1..=63).contains(&label.len());
        // (After an error, labels are not checked: the first is said.)
        if error.is_some() {
            return Some(());
        }
        if label.len() < 4 || !label[..4].eq_ignore_ascii_case(b"xn--") {
            error = valid_ascii_label(label, std3, options).err();
        } else if options.verify_dns_length && label.len() > 63 {
            error = Some("A4_2");
        } else {
            // An A-label: decoded and checked as `each_label` does; it
            // stays as it is (in lower case: see `given_a_label`).
            lowered.clear();
            lowered.extend(label[4..].iter().map(|b| b.to_ascii_lowercase() as char));
            error = match punycode::decode_into(&lowered, &mut decoded) {
                Some(()) if !decoded.is_empty() && !decoded.is_ascii() => {
                    match valid_label(&decoded, true, options) {
                        // Right-to-left: the Bidi rule, the general way.
                        Ok(true) => return None,
                        Ok(false) => None,
                        Err(e) => Some(e),
                    }
                }
                _ => Some("P4"),
            };
        }
        Some(())
    };
    // One pass over the bytes (not a split, then each label's).
    let (mut start, mut std3, mut upper) = (0, true, false);
    for (i, &b) in bytes.iter().enumerate() {
        match HOST_BYTES[b as usize] {
            LDH => upper |= b.is_ascii_uppercase(),
            DOT => {
                label_ends(&bytes[start..i], std3)?;
                (start, std3) = (i + 1, true);
            }
            _ if unicode::ascii_simple(b) == 0 => return None,
            _ => std3 = false,
        }
    }
    label_ends(&bytes[start..], std3)?;
    if let Some(e) = error {
        return Some(Err(e));
    }
    if options.verify_dns_length {
        if !(1..=253).contains(&bytes.len()) {
            return Some(Err("A4_1"));
        }
        if !lengths_fit {
            return Some(Err("A4_2"));
        }
    }
    Some(Ok(match upper {
        true => domain.to_ascii_lowercase(),
        false => domain.to_owned(),
    }))
}

/// [`valid_label`] of an ASCII label as it was in the name (not decoded):
/// the same checks, on bytes (taken in lower case: as mapped). `std3`:
/// whether its bytes are all letters, digits or hyphens. (No ASCII
/// character is a mark (V6) or a joiner.)
fn valid_ascii_label(bytes: &[u8], std3: bool, options: Options) -> Result<(), Error> {
    if options.check_hyphens {
        if bytes.get(2) == Some(&b'-') && bytes.get(3) == Some(&b'-') {
            return Err("V2");
        }
        if bytes.first() == Some(&b'-') || bytes.last() == Some(&b'-') {
            return Err("V3");
        }
    } else if bytes.len() >= 4 && bytes[..4].eq_ignore_ascii_case(b"xn--") {
        return Err("V4");
    }
    if options.use_std3_ascii_rules && !std3 {
        return Err("U1");
    }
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
            _ if unicode::plain(c) => true,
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
    // No empty label, between any of the four full stops.
    let mut empty = true;
    for c in s.chars() {
        let dot = matches!(c, '.' | '\u{3002}' | '\u{FF0E}' | '\u{FF61}');
        if dot && empty {
            return false;
        }
        empty = dot;
    }
    if empty {
        return false;
    }
    // ToASCII's checks (to_ascii), on to_unicode's labels (A-labels are
    // canonical Punycode as decoded: see `given_a_label`); the labels must
    // be valid U-labels (they are in NFC: those of the mapped name are,
    // decoded ones were held to it).
    let (mapped, disallowed) = map(s);
    // A label of more than 63 characters cannot fit DNS's 63 bytes in
    // ASCII (Punycode has a byte for each character, A-labels stay as they
    // are): refused before Punycode is decoded or made.
    if mapped
        .split('.')
        .any(|label| label.len() > 63 && label.chars().count() > 63)
    {
        return false;
    }
    let (mut valid, mut length, mut encoded) = (true, 0, String::new());
    let checked = each_label(
        &mapped,
        disallowed,
        Options::default(),
        true,
        |label, source| {
            let fits = ascii_length(label, source, &mut encoded).filter(|n| (1..=63).contains(n));
            length += fits.unwrap_or(0) + 1;
            valid &= fits.is_some() && (label.is_ascii() || valid_nfc_u_label(label));
        },
    );
    checked.is_ok() && valid && (1..=253).contains(&(length - 1))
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
        let a_label = bytes.len() >= 4 && head.eq_ignore_ascii_case(b"xn--");
        // A4_2 (A-labels stay as they are).
        if bytes.len() > 63 {
            return Some(false);
        }
        if a_label {
            return None;
        }
        // V2, V3, V6, U1 (valid_label), A4_2 (to_ascii).
        let (first, last) = (unicode::ascii_simple(first), unicode::ascii_simple(last));
        let hyphens = (bytes.len() >= 4 && head[2] == b'-' && head[3] == b'-')
            || first == b'-'
            || last == b'-';
        // (No ASCII character is a mark: V6.)
        if hyphens || !std3 || bytes.len() > 63 {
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

    /// Labels far beyond DNS's lengths are refused in linear time, not
    /// decoded or encoded in quadratic time (a request body can hold them).
    #[test]
    fn long_labels_cost_little() {
        // Time grows with the length, not its square: names 32 times as
        // long take not much more than 32 times as long, far under the
        // 1024 times of quadratic work (which took seconds on the longer
        // ones; linear work takes a few milliseconds). Timings on a busy
        // machine are noisy (other tests, big allocations' page faults):
        // the shortest of five runs, and three tries before failing.
        let options = Options {
            verify_dns_length: false,
            ..Options::default()
        };
        let hosts = |n: usize| {
            let label = "\u{e9}".repeat(n);
            let puny = punycode::encode(&label[..1000]).unwrap();
            [
                format!("xn--{}.example", "abc-".repeat(n / 4)),
                format!("xn--{puny}{}.example", "a".repeat(n)),
                format!("{label}.example"),
                format!("{}.example", "\u{e9}\u{4e00}a".repeat(n / 6)),
            ]
        };
        let time = |host: &str| {
            (0..5)
                .map(|_| {
                    let started = std::time::Instant::now();
                    assert!(!idn_hostname(host));
                    assert!(to_ascii(host, Options::default()).is_err());
                    drop(to_ascii(host, options));
                    drop(to_unicode(host, options));
                    started.elapsed()
                })
                .min()
                .unwrap()
        };
        for (short, long) in hosts(10_000).iter().zip(hosts(320_000)) {
            let linear = (0..3).any(|_| {
                let (short, long) = (time(short), time(&long));
                long < short * 200 + std::time::Duration::from_millis(2)
            });
            assert!(
                linear,
                "{} bytes: time grows faster than the length",
                long.len()
            );
        }
        assert!(punycode::decode(&"a".repeat(2001)).is_none());
        assert!(punycode::encode(&"\u{e9}".repeat(1001)).is_none());
    }

    /// Punycode is canonical: what decodes encodes back to itself (so
    /// `given_a_label` may keep A-labels as they are), checked on bodies of
    /// random digits; a leading delimiter alone is no delimiter (RFC 3492,
    /// 6.2), and so no Punycode.
    #[test]
    fn decoded_punycode_encodes_back() {
        let digits = b"abcdefghijklmnopqrstuvwxyz0123456789-";
        let mut seed = 0x2545_F491_4F6C_DD1Du64;
        let mut checked = 0;
        for _ in 0..400_000 {
            let mut next = || {
                seed ^= seed << 13;
                seed ^= seed >> 7;
                seed ^= seed << 17;
                seed
            };
            let n = 1 + next() % 10;
            let body: String = (0..n)
                .map(|_| digits[(next() % 37) as usize] as char)
                .collect();
            let Some(u) = punycode::decode(&body) else {
                continue;
            };
            if u.is_empty() || u.is_ascii() {
                continue;
            }
            assert_eq!(punycode::encode(&u).as_deref(), Some(body.as_str()));
            checked += 1;
        }
        assert!(checked > 100_000, "{checked}");
        for body in ["-", "-C3cA", "-b1ac0a", "-cb1b"] {
            assert_eq!(punycode::decode(body), None, "{body}");
        }
        assert!(to_ascii("xn---b1ac0a", Options::default()).is_err());
        assert!(to_unicode("xn---cb1b.", Options::default()).is_err());
        assert!(!idn_hostname("xn---b1ac0a") && !hostname("xn---b1ac0a", true));
        assert_eq!(punycode::decode("a-").as_deref(), Some("a"));
    }

    /// The ASCII fast path gives what the general way gives.
    #[test]
    fn ascii_names_read_alike_both_ways() {
        const PIECES: &[&str] = &[
            "a",
            "Z",
            "q",
            "0",
            "9",
            "-",
            "--",
            "_",
            ".",
            "..",
            "xn--",
            "XN--",
            "xn--bcher-kva",
            "xn--mgbh0fb",
            "xn--nxasmq6b",
            "xn--a",
            "xn---b1ac0a",
            "xn--ls8h",
            "ab",
            "Ab",
            " ",
            "*",
            "~",
            "\u{7f}",
            "\0",
        ];
        let mut seed = 0x9E37_79B9_7F4A_7C15u64;
        let mut next = move || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        let mut fast = 0;
        for i in 0..100_000 {
            let mut name: String = (0..1 + next() % 8)
                .map(|_| PIECES[(next() % PIECES.len() as u64) as usize])
                .collect();
            if i % 100 == 0 {
                name = name.repeat(1 + (next() % 40) as usize);
            }
            for options in [
                Options::default(),
                Options {
                    check_hyphens: false,
                    use_std3_ascii_rules: false,
                    verify_dns_length: false,
                    ..Options::default()
                },
            ] {
                if let Some(quick) = ascii_to_ascii(&name, options) {
                    assert_eq!(quick, to_ascii_generally(&name, options), "{name:?}");
                    fast += 1;
                }
            }
        }
        assert!(fast > 50_000, "{fast}");
    }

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
