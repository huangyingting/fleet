//! JSON values for schema validation, with numbers kept exactly as
//! written (any size, any precision: `serde_json` without its
//! `arbitrary_precision` feature reads them into `f64`, and turning that
//! feature on changes how every crate's types read JSON). The method names
//! follow `serde_json::Value`'s, so the validator reads the same.
//!
//! The reader is strict JSON (RFC 8259) with a nesting limit. It is on the
//! request path, so it allocates only for strings, arrays and objects:
//! numbers of up to 18 digits without an exponent (nearly all) are held
//! as an integer and a scale, from which their text is written back as it
//! was; others keep their digits and text. Objects are vectors sorted by
//! key (a repeated key: the last one counts), so a key's place in its
//! object is an index, and the validator's annotations are bit sets.
//! Arrays and objects are gathered on a per-thread stack and get one
//! allocation each, of their size.
//!
//! The body is checked to be UTF-8 first, at once (vector kernels where
//! the CPU has them, else a shift-based DFA, both faster than `std`'s;
//! see `scan`), and the end of each string's plain run is found 32 or
//! 16 bytes at a time (else 16 in two words). These are the only `unsafe`
//! code here: vector loads, and the text the validation vouches for.

use std::fmt;

/// Arrays and objects nested this deep are refused (as `serde_json`
/// refuses them: 127 deep is read).
const MAX_DEPTH: usize = 128;
/// Numbers with more digits than this compare exactly but are multiples
/// (`multipleOf`) in binary floating point: exact division of very long
/// numbers costs time a request should not be able to ask for.
const EXACT_DIGITS: usize = 4096;
/// The most digits a [`Repr::Small`] holds (under 2^63).
const SMALL_DIGITS: usize = 18;

#[derive(Clone, Debug, PartialEq)]
#[repr(u8)]
pub enum Value {
    Null,
    Bool(bool),
    Number(Number),
    String(String),
    Array(Vec<Value>),
    Object(Map),
}

/// Whether two strings are equal; short ones compared in a word or two
/// (a library call costs more than the comparison).
#[inline]
pub(super) fn same(a: &[u8], b: &[u8]) -> bool {
    let n = a.len();
    if n != b.len() {
        return false;
    }
    let word4 = |s: &[u8], i: usize| u32::from_le_bytes(s[i..i + 4].try_into().expect("4 bytes"));
    let word8 = |s: &[u8], i: usize| u64::from_le_bytes(s[i..i + 8].try_into().expect("8 bytes"));
    match n {
        0 => true,
        // (These cover every byte, the halves overlapping.)
        1..=3 => a[0] == b[0] && a[n / 2] == b[n / 2] && a[n - 1] == b[n - 1],
        4..=7 => word4(a, 0) == word4(b, 0) && word4(a, n - 4) == word4(b, n - 4),
        8..=16 => word8(a, 0) == word8(b, 0) && word8(a, n - 8) == word8(b, n - 8),
        _ => a == b,
    }
}

/// The order of two keys (as `str`'s), mostly decided by their first
/// bytes.
#[inline]
pub(super) fn cmp_keys(a: &str, b: &str) -> std::cmp::Ordering {
    let (x, y) = (a.as_bytes(), b.as_bytes());
    match (x.first(), y.first()) {
        (Some(p), Some(q)) if p != q => p.cmp(q),
        _ if same(x, y) => std::cmp::Ordering::Equal,
        _ => x.cmp(y),
    }
}

/// An object: its members sorted by key, keys unique.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Map(Vec<(String, Value)>);

impl Map {
    pub fn new() -> Self {
        Self::default()
    }

    /// Members in any order; of a repeated key, the last one counts.
    fn from_members(mut members: Vec<(String, Value)>) -> Self {
        if !members
            .windows(2)
            .all(|w| cmp_keys(&w[0].0, &w[1].0).is_lt())
        {
            // Stable, so repeats stay in order: keep the last of each.
            members.sort_by(|a, b| cmp_keys(&a.0, &b.0));
            members.dedup_by(|later, kept| {
                let repeat = later.0 == kept.0;
                if repeat {
                    std::mem::swap(later, kept);
                }
                repeat
            });
        }
        Self(members)
    }

    /// Members in any order; rejects any repeated key.
    fn from_members_unique(mut members: Vec<(String, Value)>) -> Result<Self, ()> {
        if !members
            .windows(2)
            .all(|w| cmp_keys(&w[0].0, &w[1].0).is_lt())
        {
            members.sort_by(|a, b| cmp_keys(&a.0, &b.0));
            if members.windows(2).any(|w| w[0].0 == w[1].0) {
                return Err(());
            }
        }
        Ok(Self(members))
    }

    /// The place of `key`.
    pub fn index_of(&self, key: &str) -> Option<usize> {
        // Small objects, the usual: lengths rule most out.
        if self.0.len() <= 8 {
            return self
                .0
                .iter()
                .position(|(k, _)| same(k.as_bytes(), key.as_bytes()));
        }
        self.0.binary_search_by(|(k, _)| cmp_keys(k, key)).ok()
    }

    pub fn get(&self, key: &str) -> Option<&Value> {
        self.index_of(key).map(|i| &self.0[i].1)
    }

    pub fn contains_key(&self, key: &str) -> bool {
        self.index_of(key).is_some()
    }

    /// The previous value of `key`, if it had one.
    pub fn insert(&mut self, key: String, value: Value) -> Option<Value> {
        match self.0.binary_search_by(|(k, _)| k.cmp(&key)) {
            Ok(i) => Some(std::mem::replace(&mut self.0[i].1, value)),
            Err(i) => {
                self.0.insert(i, (key, value));
                None
            }
        }
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// The members, in key order.
    pub fn iter(&self) -> impl DoubleEndedIterator<Item = (&String, &Value)> + ExactSizeIterator {
        self.0.iter().map(|(k, v)| (k, v))
    }

    pub fn keys(&self) -> impl DoubleEndedIterator<Item = &String> + ExactSizeIterator {
        self.0.iter().map(|(k, _)| k)
    }

    pub fn values(&self) -> impl DoubleEndedIterator<Item = &Value> + ExactSizeIterator {
        self.0.iter().map(|(_, v)| v)
    }

    /// The value of the member at `i`.
    pub fn value(&self, i: usize) -> &Value {
        &self.0[i].1
    }

    /// The members as a slice, in key order.
    pub fn members(&self) -> &[(String, Value)] {
        &self.0
    }
}

impl<'a> IntoIterator for &'a Map {
    type Item = (&'a String, &'a Value);
    type IntoIter = std::iter::Map<
        std::slice::Iter<'a, (String, Value)>,
        fn(&'a (String, Value)) -> (&'a String, &'a Value),
    >;
    fn into_iter(self) -> Self::IntoIter {
        self.0.iter().map(|(k, v)| (k, v))
    }
}

impl FromIterator<(String, Value)> for Map {
    fn from_iter<I: IntoIterator<Item = (String, Value)>>(members: I) -> Self {
        Self::from_members(members.into_iter().collect())
    }
}

/// A number, exactly as written.
#[derive(Clone, Debug)]
pub struct Number(Repr);

#[derive(Clone, Debug)]
enum Repr {
    /// `mantissa × 10^-scale`, written `[-]int[.frac]` with `scale`
    /// fraction digits: at most [`SMALL_DIGITS`] digits and no negative
    /// zero, so the text follows from the two.
    Small {
        mantissa: i64,
        scale: u8,
    },
    Big(Box<Exact>),
}

/// `(-1)^negative × digits × 10^exponent`, with no leading or trailing
/// zeros in `digits` (zero: no digits).
#[derive(Clone, Debug)]
struct Exact {
    negative: bool,
    digits: Vec<u8>,
    exponent: i64,
    /// Written without a fraction or exponent (draft 4's integers).
    integer_literal: bool,
    text: Box<str>,
}

/// A number's sign, digits and exponent, as [`Exact`] has them.
struct Parts<'a> {
    negative: bool,
    digits: std::borrow::Cow<'a, [u8]>,
    exponent: i64,
}

const POW10: [i64; 19] = {
    let mut p = [1i64; 19];
    let mut i = 1;
    while i < 19 {
        p[i] = p[i - 1] * 10;
        i += 1;
    }
    p
};

impl PartialEq for Number {
    fn eq(&self, other: &Self) -> bool {
        self.cmp_value(other) == std::cmp::Ordering::Equal
    }
}

impl fmt::Display for Number {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.0 {
            Repr::Small { mantissa, scale } => {
                let magnitude = mantissa.unsigned_abs();
                let unit = POW10[usize::from(*scale)] as u64;
                if *mantissa < 0 {
                    f.write_str("-")?;
                }
                write!(f, "{}", magnitude / unit)?;
                if *scale > 0 {
                    write!(
                        f,
                        ".{:0width$}",
                        magnitude % unit,
                        width = usize::from(*scale)
                    )?;
                }
                Ok(())
            }
            Repr::Big(n) => f.write_str(&n.text),
        }
    }
}

impl Number {
    /// A JSON number literal (as the grammar has it).
    pub fn parse(text: &str) -> Option<Self> {
        match Self::small(text.as_bytes()) {
            Some(small) => Some(small),
            None => Exact::parse(text).map(|n| Self(Repr::Big(Box::new(n)))),
        }
    }

    /// A literal without an exponent, of up to [`SMALL_DIGITS`] digits, not
    /// a negative zero.
    fn small(bytes: &[u8]) -> Option<Self> {
        let (negative, rest) = match bytes.split_first() {
            Some((b'-', rest)) => (true, rest),
            _ => (false, bytes),
        };
        let (int, frac) = match rest.iter().position(|b| *b == b'.') {
            Some(dot) => (&rest[..dot], Some(&rest[dot + 1..])),
            None => (rest, None),
        };
        let frac_digits = frac.unwrap_or_default();
        if int.is_empty()
            || frac.is_some_and(<[u8]>::is_empty)
            || (int.len() > 1 && int[0] == b'0')
            || int.len() + frac_digits.len() > SMALL_DIGITS
        {
            return None;
        }
        let mut mantissa: i64 = 0;
        for b in int.iter().chain(frac_digits) {
            if !b.is_ascii_digit() {
                return None;
            }
            mantissa = mantissa * 10 + i64::from(b - b'0');
        }
        if negative && mantissa == 0 {
            return None;
        }
        Some(Self(Repr::Small {
            mantissa: if negative { -mantissa } else { mantissa },
            scale: frac_digits.len() as u8,
        }))
    }

    fn parts(&self) -> Parts<'_> {
        match &self.0 {
            Repr::Small { mantissa, scale } => {
                let mut m = mantissa.unsigned_abs();
                let mut exponent = -i64::from(*scale);
                let mut digits = Vec::new();
                if m != 0 {
                    while m % 10 == 0 {
                        m /= 10;
                        exponent += 1;
                    }
                    while m > 0 {
                        digits.push((m % 10) as u8);
                        m /= 10;
                    }
                    digits.reverse();
                }
                Parts {
                    negative: *mantissa < 0,
                    digits: digits.into(),
                    exponent: if *mantissa == 0 { 0 } else { exponent },
                }
            }
            Repr::Big(n) => Parts {
                negative: n.negative,
                digits: n.digits.as_slice().into(),
                exponent: n.exponent,
            },
        }
    }

    pub fn is_zero(&self) -> bool {
        match &self.0 {
            Repr::Small { mantissa, .. } => *mantissa == 0,
            Repr::Big(n) => n.digits.is_empty(),
        }
    }

    /// Hash the number's exact canonical decimal value (consistent with
    /// [`PartialEq`] / [`Self::cmp_value`]) so distinct numbers that round to
    /// the same `f64` cannot cause deterministic hash collisions in
    /// `uniqueItems`.
    pub(crate) fn hash_exact<H: std::hash::Hasher>(&self, h: &mut H) {
        match &self.0 {
            Repr::Small { mantissa, scale } => {
                if *mantissa == 0 {
                    h.write_u8(0);
                    return;
                }
                let mut m = mantissa.unsigned_abs();
                let mut exponent = -i64::from(*scale);
                while m % 10 == 0 {
                    m /= 10;
                    exponent += 1;
                }
                let mut buf = [0u8; 20];
                let mut start = buf.len();
                while m > 0 {
                    start -= 1;
                    buf[start] = (m % 10) as u8;
                    m /= 10;
                }
                let digits = &buf[start..];
                h.write_u8(if *mantissa < 0 { 1 } else { 2 });
                h.write_i64(exponent);
                h.write_usize(digits.len());
                h.write(digits);
            }
            Repr::Big(n) => {
                if n.digits.is_empty() {
                    h.write_u8(0);
                    return;
                }
                h.write_u8(if n.negative { 1 } else { 2 });
                h.write_i64(n.exponent);
                h.write_usize(n.digits.len());
                h.write(&n.digits);
            }
        }
    }

    pub fn is_positive(&self) -> bool {
        match &self.0 {
            Repr::Small { mantissa, .. } => *mantissa > 0,
            Repr::Big(n) => !n.negative && !n.digits.is_empty(),
        }
    }

    /// Whether it is an integer: by value, or (draft 4) as written.
    pub fn is_integer(&self, by_value: bool) -> bool {
        match &self.0 {
            Repr::Small { mantissa, scale } => {
                *scale == 0 || (by_value && mantissa % POW10[usize::from(*scale)] == 0)
            }
            Repr::Big(n) => {
                if by_value {
                    n.exponent >= 0
                } else {
                    n.integer_literal
                }
            }
        }
    }

    pub fn as_f64(&self) -> Option<f64> {
        match &self.0 {
            Repr::Small { mantissa, scale: 0 } if mantissa.unsigned_abs() < 1 << 53 => {
                Some(*mantissa as f64)
            }
            Repr::Small { .. } => self.to_string().parse().ok(),
            Repr::Big(n) => n.text.parse().ok(),
        }
    }

    pub fn as_u64(&self) -> Option<u64> {
        match &self.0 {
            Repr::Small { mantissa, scale } => {
                let unit = POW10[usize::from(*scale)];
                (*mantissa >= 0 && mantissa % unit == 0).then(|| (mantissa / unit) as u64)
            }
            Repr::Big(n) if n.negative => None,
            Repr::Big(n) => n.magnitude(),
        }
    }

    pub fn as_i64(&self) -> Option<i64> {
        match &self.0 {
            Repr::Small { mantissa, scale } => {
                let unit = POW10[usize::from(*scale)];
                (mantissa % unit == 0).then(|| mantissa / unit)
            }
            Repr::Big(n) => {
                let magnitude = n.magnitude()?;
                if n.negative {
                    0i64.checked_sub_unsigned(magnitude)
                } else {
                    i64::try_from(magnitude).ok()
                }
            }
        }
    }

    /// The order of the values.
    #[inline]
    pub fn cmp_value(&self, other: &Self) -> std::cmp::Ordering {
        if let (
            Repr::Small {
                mantissa: a,
                scale: sa,
            },
            Repr::Small {
                mantissa: b,
                scale: sb,
            },
        ) = (&self.0, &other.0)
        {
            // (The same scale, integers mostly: as they are.)
            if sa == sb {
                return a.cmp(b);
            }
            // Both at the larger scale: under 10^36, in an i128.
            let scale = (*sa).max(*sb);
            let a = i128::from(*a) * i128::from(POW10[usize::from(scale - sa)]);
            let b = i128::from(*b) * i128::from(POW10[usize::from(scale - sb)]);
            return a.cmp(&b);
        }
        self.cmp_parts(other)
    }

    /// [`Number::cmp_value`] by digits (a number with many, out of line).
    #[inline(never)]
    fn cmp_parts(&self, other: &Self) -> std::cmp::Ordering {
        use std::cmp::Ordering::*;
        let (x, y) = (self.parts(), other.parts());
        match (x.digits.is_empty(), y.digits.is_empty()) {
            (true, true) => return Equal,
            (true, false) => return if y.negative { Greater } else { Less },
            (false, true) => return if x.negative { Less } else { Greater },
            _ => {}
        }
        if x.negative != y.negative {
            return if x.negative { Less } else { Greater };
        }
        // Magnitudes: the place of the first digit, then the digits.
        let place = |n: &Parts| (n.digits.len() as i128) + i128::from(n.exponent);
        let magnitude = place(&x)
            .cmp(&place(&y))
            .then_with(|| x.digits.cmp(&y.digits));
        if x.negative {
            magnitude.reverse()
        } else {
            magnitude
        }
    }

    /// Whether it is a multiple of `m` (positive), exactly.
    pub fn is_multiple_of(&self, m: &Self) -> bool {
        if self.is_zero() {
            return true;
        }
        if m.is_zero() {
            return false;
        }
        if let (
            Repr::Small {
                mantissa: a,
                scale: sa,
            },
            Repr::Small {
                mantissa: b,
                scale: sb,
            },
        ) = (&self.0, &m.0)
        {
            let scale = (*sa).max(*sb);
            let a = i128::from(*a).abs() * i128::from(POW10[usize::from(scale - sa)]);
            let b = i128::from(*b).abs() * i128::from(POW10[usize::from(scale - sb)]);
            return a % b == 0;
        }
        let (x, y) = (self.parts(), m.parts());
        if x.digits.len() > EXACT_DIGITS || y.digits.len() > EXACT_DIGITS {
            let (Some(x), Some(y)) = (self.as_f64(), m.as_f64()) else {
                return false;
            };
            let q = x / y;
            return q.is_finite() && q.fract() == 0.0;
        }
        let a = Big::from_digits(&x.digits);
        let b = Big::from_digits(&y.digits);
        // self = a·10^p, m = b·10^q.
        let shift = i128::from(x.exponent) - i128::from(y.exponent);
        if shift >= 0 {
            // b | a·10^shift: what of b a does not cover must be 2s and 5s,
            // at most `shift` of each.
            let mut rest = b.div(&a.gcd(&b));
            for f in [2, 5] {
                let mut count = 0i128;
                while count < shift && rest.rem_small(f) == 0 {
                    rest = rest.div_small(f);
                    count += 1;
                }
            }
            rest.is_one()
        } else {
            // b·10^-shift | a: impossible when that exceeds a.
            if -shift > x.digits.len() as i128 {
                return false;
            }
            let mut divisor = b;
            for _ in 0..-shift {
                divisor = divisor.mul_small(10);
            }
            a.rem(&divisor).is_zero()
        }
    }
}

impl Exact {
    fn parse(text: &str) -> Option<Self> {
        let bytes = text.as_bytes();
        let mut i = 0;
        let negative = bytes.first() == Some(&b'-');
        if negative {
            i += 1;
        }
        let int_start = i;
        while bytes.get(i).is_some_and(u8::is_ascii_digit) {
            i += 1;
        }
        let int = &bytes[int_start..i];
        if int.is_empty() || (int.len() > 1 && int[0] == b'0') {
            return None;
        }
        let mut frac: &[u8] = &[];
        if bytes.get(i) == Some(&b'.') {
            let start = i + 1;
            i = start;
            while bytes.get(i).is_some_and(u8::is_ascii_digit) {
                i += 1;
            }
            frac = &bytes[start..i];
            if frac.is_empty() {
                return None;
            }
        }
        let mut exponent: i64 = 0;
        let mut has_exponent = false;
        if matches!(bytes.get(i), Some(b'e' | b'E')) {
            has_exponent = true;
            i += 1;
            let sign = match bytes.get(i) {
                Some(b'-') => {
                    i += 1;
                    -1
                }
                Some(b'+') => {
                    i += 1;
                    1
                }
                _ => 1,
            };
            let start = i;
            while let Some(d) = bytes.get(i).filter(|b| b.is_ascii_digit()) {
                // Saturating: an exponent past i64 is as good as infinite.
                exponent = exponent
                    .saturating_mul(10)
                    .saturating_add(i64::from(d - b'0'));
                i += 1;
            }
            if i == start {
                return None;
            }
            exponent *= sign;
        }
        if i != bytes.len() {
            return None;
        }
        let mut digits: Vec<u8> = int.iter().chain(frac).map(|d| d - b'0').collect();
        exponent = exponent.saturating_sub(frac.len() as i64);
        let leading = digits.iter().take_while(|d| **d == 0).count();
        digits.drain(..leading);
        while digits.last() == Some(&0) {
            digits.pop();
            exponent = exponent.saturating_add(1);
        }
        if digits.is_empty() {
            exponent = 0;
        }
        Some(Self {
            negative: negative && !digits.is_empty(),
            digits,
            exponent,
            integer_literal: frac.is_empty() && !has_exponent,
            text: text.into(),
        })
    }

    /// The magnitude, if an integer that fits.
    fn magnitude(&self) -> Option<u64> {
        if self.exponent < 0 || self.digits.len() as i64 + self.exponent > 20 {
            return None;
        }
        let mut n: u64 = 0;
        for d in &self.digits {
            n = n.checked_mul(10)?.checked_add(u64::from(*d))?;
        }
        for _ in 0..self.exponent {
            n = n.checked_mul(10)?;
        }
        Some(n)
    }
}

/// Unsigned integers of any size (base 2^32, least significant first),
/// for exact `multipleOf`.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Big(Vec<u32>);

impl Big {
    fn from_digits(digits: &[u8]) -> Self {
        let mut n = Big(Vec::new());
        for d in digits {
            n = n.mul_small(10).add_small(u32::from(*d));
        }
        n
    }

    fn trim(mut self) -> Self {
        while self.0.last() == Some(&0) {
            self.0.pop();
        }
        self
    }

    fn is_zero(&self) -> bool {
        self.0.is_empty()
    }

    fn is_one(&self) -> bool {
        self.0 == [1]
    }

    fn mul_small(&self, m: u32) -> Self {
        let mut carry = 0u64;
        let mut out: Vec<u32> = self
            .0
            .iter()
            .map(|limb| {
                let v = u64::from(*limb) * u64::from(m) + carry;
                carry = v >> 32;
                v as u32
            })
            .collect();
        if carry > 0 {
            out.push(carry as u32);
        }
        Big(out).trim()
    }

    fn add_small(mut self, a: u32) -> Self {
        let mut carry = u64::from(a);
        for limb in &mut self.0 {
            if carry == 0 {
                break;
            }
            let v = u64::from(*limb) + carry;
            *limb = v as u32;
            carry = v >> 32;
        }
        if carry > 0 {
            self.0.push(carry as u32);
        }
        self.trim()
    }

    fn div_small(&self, d: u32) -> Self {
        let mut out = vec![0u32; self.0.len()];
        let mut rem = 0u64;
        for i in (0..self.0.len()).rev() {
            let v = (rem << 32) | u64::from(self.0[i]);
            out[i] = (v / u64::from(d)) as u32;
            rem = v % u64::from(d);
        }
        Big(out).trim()
    }

    fn rem_small(&self, d: u32) -> u32 {
        self.0.iter().rev().fold(0u64, |rem, limb| {
            ((rem << 32) | u64::from(*limb)) % u64::from(d)
        }) as u32
    }

    fn bits(&self) -> usize {
        match self.0.last() {
            Some(top) => (self.0.len() - 1) * 32 + (32 - top.leading_zeros() as usize),
            None => 0,
        }
    }

    fn bit(&self, i: usize) -> bool {
        self.0
            .get(i / 32)
            .is_some_and(|limb| (limb >> (i % 32)) & 1 == 1)
    }

    fn sub(&self, other: &Self) -> Self {
        let mut borrow = 0i64;
        let out = (0..self.0.len())
            .map(|i| {
                let v =
                    i64::from(self.0[i]) - i64::from(other.0.get(i).copied().unwrap_or(0)) - borrow;
                borrow = i64::from(v < 0);
                v.rem_euclid(1 << 32) as u32
            })
            .collect();
        Big(out).trim()
    }

    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.0
            .len()
            .cmp(&other.0.len())
            .then_with(|| self.0.iter().rev().cmp(other.0.iter().rev()))
    }

    /// Quotient and remainder, a bit at a time.
    fn div_rem(&self, d: &Self) -> (Self, Self) {
        let mut q = vec![0u32; self.0.len()];
        let mut r = Big(Vec::new());
        for i in (0..self.bits()).rev() {
            r = r.mul_small(2).add_small(u32::from(self.bit(i)));
            if r.cmp(d) != std::cmp::Ordering::Less {
                r = r.sub(d);
                q[i / 32] |= 1 << (i % 32);
            }
        }
        (Big(q).trim(), r)
    }

    fn div(&self, d: &Self) -> Self {
        self.div_rem(d).0
    }

    fn rem(&self, d: &Self) -> Self {
        self.div_rem(d).1
    }

    fn gcd(&self, other: &Self) -> Self {
        let (mut a, mut b) = (self.clone(), other.clone());
        while !b.is_zero() {
            let r = a.rem(&b);
            a = b;
            b = r;
        }
        a
    }
}

static NULL: Value = Value::Null;

impl Value {
    pub fn get(&self, key: &str) -> Option<&Value> {
        match self {
            Value::Object(map) => map.get(key),
            _ => None,
        }
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            Value::String(s) => Some(s),
            _ => None,
        }
    }

    pub fn as_bool(&self) -> Option<bool> {
        match self {
            Value::Bool(b) => Some(*b),
            _ => None,
        }
    }

    pub fn as_u64(&self) -> Option<u64> {
        match self {
            Value::Number(n) => n.as_u64(),
            _ => None,
        }
    }

    pub fn as_f64(&self) -> Option<f64> {
        match self {
            Value::Number(n) => n.as_f64(),
            _ => None,
        }
    }

    pub fn as_array(&self) -> Option<&Vec<Value>> {
        match self {
            Value::Array(a) => Some(a),
            _ => None,
        }
    }

    pub fn as_object(&self) -> Option<&Map> {
        match self {
            Value::Object(m) => Some(m),
            _ => None,
        }
    }

    pub fn as_object_mut(&mut self) -> Option<&mut Map> {
        match self {
            Value::Object(m) => Some(m),
            _ => None,
        }
    }

    pub fn is_boolean(&self) -> bool {
        matches!(self, Value::Bool(_))
    }

    pub fn is_number(&self) -> bool {
        matches!(self, Value::Number(_))
    }

    pub fn is_object(&self) -> bool {
        matches!(self, Value::Object(_))
    }

    pub fn is_array(&self) -> bool {
        matches!(self, Value::Array(_))
    }

    /// The value at a JSON pointer (RFC 6901).
    pub fn pointer(&self, pointer: &str) -> Option<&Value> {
        walk(self, pointer, |value, token| match value {
            Value::Object(map) => map.get(token),
            Value::Array(items) => items.get(index(token)?),
            _ => None,
        })
    }

    /// Strict JSON text.
    pub fn parse(text: &str) -> Result<Value, ParseError> {
        Self::parse_with(text, false)
    }

    /// Strict JSON text rejecting duplicate object keys at any depth.
    pub fn parse_unique(text: &str) -> Result<Value, ParseError> {
        Self::parse_with(text, true)
    }

    fn parse_with(text: &str, reject_duplicates: bool) -> Result<Value, ParseError> {
        // The thread's scratch space, kept from one document to the next
        // (up to a size).
        let (items, members, unescaped) = SCRATCH.take();
        let mut reader = Reader {
            bytes: text.as_bytes(),
            text,
            at: 0,
            scan: scan::Path::chosen(),
            reject_duplicates,
            items,
            members,
            unescaped,
        };
        let read = reader.document();
        let (mut items, mut members, unescaped) = (reader.items, reader.members, reader.unescaped);
        if items.capacity() <= SCRATCH_KEPT
            && members.capacity() <= SCRATCH_KEPT
            && unescaped.capacity() <= SCRATCH_KEPT * 64
        {
            // (Left over from an error.)
            items.clear();
            members.clear();
            SCRATCH.set((items, members, unescaped));
        }
        read
    }

    /// Strict JSON, as bytes (UTF-8).
    pub fn parse_bytes(bytes: &[u8]) -> Result<Value, ParseError> {
        let text = scan::Path::chosen().text(bytes).map_err(|e| ParseError {
            at: e.valid_up_to(),
            message: "not UTF-8".into(),
        })?;
        Self::parse(text)
    }

    /// Strict JSON, as bytes (UTF-8), rejecting duplicate object keys so
    /// schema validation cannot be bypassed via parser key-precedence
    /// differentials (first-key-wins vs last-key-wins).
    pub fn parse_bytes_unique(bytes: &[u8]) -> Result<Value, ParseError> {
        let text = scan::Path::chosen().text(bytes).map_err(|e| ParseError {
            at: e.valid_up_to(),
            message: "not UTF-8".into(),
        })?;
        Self::parse_unique(text)
    }
}

/// What a JSON pointer (RFC 6901) leads to from `root`, a step (an
/// unescaped token) at a time.
fn walk<'v, V>(
    root: &'v V,
    pointer: &str,
    step: impl Fn(&'v V, &str) -> Option<&'v V>,
) -> Option<&'v V> {
    if pointer.is_empty() {
        return Some(root);
    }
    let rest = pointer.strip_prefix('/')?;
    rest.split('/').try_fold(root, |value, token| {
        if token.contains('~') {
            step(value, &token.replace("~1", "/").replace("~0", "~"))
        } else {
            step(value, token)
        }
    })
}

/// An array index token.
fn index(token: &str) -> Option<usize> {
    if token.len() > 1 && token.starts_with('0') {
        return None;
    }
    token.parse().ok()
}

/// [`Value::pointer`] in a `serde_json` value (alike to the letter).
pub fn serde_pointer<'v>(
    root: &'v serde_json::Value,
    pointer: &str,
) -> Option<&'v serde_json::Value> {
    walk(root, pointer, |value, token| match value {
        serde_json::Value::Object(map) => map.get(token),
        serde_json::Value::Array(items) => items.get(index(token)?),
        _ => None,
    })
}

impl std::ops::Index<&str> for Value {
    type Output = Value;
    fn index(&self, key: &str) -> &Value {
        self.get(key).unwrap_or(&NULL)
    }
}

impl std::ops::Index<usize> for Value {
    type Output = Value;
    fn index(&self, i: usize) -> &Value {
        self.as_array().and_then(|a| a.get(i)).unwrap_or(&NULL)
    }
}

impl fmt::Display for Value {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Value::Null => f.write_str("null"),
            Value::Bool(b) => write!(f, "{b}"),
            Value::Number(n) => write!(f, "{n}"),
            Value::String(s) => write!(f, "{}", serde_json::Value::String(s.clone())),
            Value::Array(items) => {
                f.write_str("[")?;
                for (i, v) in items.iter().enumerate() {
                    if i > 0 {
                        f.write_str(",")?;
                    }
                    write!(f, "{v}")?;
                }
                f.write_str("]")
            }
            Value::Object(map) => {
                f.write_str("{")?;
                for (i, (k, v)) in map.iter().enumerate() {
                    if i > 0 {
                        f.write_str(",")?;
                    }
                    write!(f, "{}:{v}", serde_json::Value::String(k.clone()))?;
                }
                f.write_str("}")
            }
        }
    }
}

impl From<&serde_json::Value> for Value {
    fn from(v: &serde_json::Value) -> Self {
        match v {
            serde_json::Value::Null => Value::Null,
            serde_json::Value::Bool(b) => Value::Bool(*b),
            // serde_json writes its numbers back as JSON numbers.
            serde_json::Value::Number(n) => match n.as_i64() {
                Some(i) if i.unsigned_abs() < POW10[SMALL_DIGITS] as u64 => {
                    Value::Number(Number(Repr::Small {
                        mantissa: i,
                        scale: 0,
                    }))
                }
                _ => Number::parse(&n.to_string()).map_or(Value::Null, Value::Number),
            },
            serde_json::Value::String(s) => Value::String(s.clone()),
            serde_json::Value::Array(a) => Value::Array(a.iter().map(Value::from).collect()),
            serde_json::Value::Object(m) => {
                Value::Object(m.iter().map(|(k, v)| (k.clone(), Value::from(v))).collect())
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParseError {
    /// The byte offset.
    pub at: usize,
    pub message: String,
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} at byte {}", self.message, self.at)
    }
}

impl std::error::Error for ParseError {}

struct Reader<'a> {
    bytes: &'a [u8],
    text: &'a str,
    at: usize,
    scan: scan::Path,
    reject_duplicates: bool,
    /// The items and members of the arrays and objects being read, so
    /// each gets one allocation of its size (no growing).
    items: Vec<Value>,
    members: Vec<(String, Value)>,
    /// Strings with escapes, as they are read.
    unescaped: String,
}

/// Each byte of `w` that is zero, as its top bit (and, above the first,
/// maybe others: the first is exact).
fn zero_bytes(w: u64) -> u64 {
    w.wrapping_sub(0x0101_0101_0101_0101) & !w & 0x8080_8080_8080_8080
}

/// Where the plain run of a string from `at` ends: at a quote, a
/// backslash or a control character (or the end); 16 bytes at a time.
#[inline]
fn string_run(bytes: &[u8], mut at: usize) -> usize {
    let special = |w: u64| {
        zero_bytes(w ^ 0x2222_2222_2222_2222)
            | zero_bytes(w ^ 0x5c5c_5c5c_5c5c_5c5c)
            | (w.wrapping_sub(0x2020_2020_2020_2020) & !w & 0x8080_8080_8080_8080)
    };
    let word = |at: usize| u64::from_le_bytes(bytes[at..at + 8].try_into().expect("8 bytes"));
    // Two words a round: one branch for both.
    while at + 16 <= bytes.len() {
        let (a, b) = (special(word(at)), special(word(at + 8)));
        if a | b != 0 {
            return if a != 0 {
                at + (a.trailing_zeros() / 8) as usize
            } else {
                at + 8 + (b.trailing_zeros() / 8) as usize
            };
        }
        at += 16;
    }
    if at + 8 <= bytes.len() {
        let a = special(word(at));
        if a != 0 {
            return at + (a.trailing_zeros() / 8) as usize;
        }
        at += 8;
    }
    while bytes
        .get(at)
        .is_some_and(|b| *b != b'"' && *b != b'\\' && *b >= 0x20)
    {
        at += 1;
    }
    at
}

/// Vector kernels where the CPU has them (`wafi_common::simd`), chosen
/// once; `WAFI_SIMD=portable` keeps to the plain code.
///
/// - The end of a string's plain run: 32 bytes at a time with AVX2
///   (x86-64-v3), 16 with SSE2 (x86-64-v2) or NEON; each kernel takes
///   whole blocks and [`string_run`] the rest.
/// - UTF-8 validation of a document (AVX2, NEON): Keiser and Lemire's
///   method ("Validating UTF-8 in less than one instruction per byte",
///   2021), three table lookups by nibble of each byte and the one before,
///   and a check of the third and fourth bytes; a block of ASCII in one
///   test. An invalid document is read again by `std` for the place of
///   its error.
mod scan {
    use std::sync::OnceLock;

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(super) enum Path {
        Portable,
        /// Made only where AVX2 is detected (and allowed).
        #[cfg(target_arch = "x86_64")]
        Avx2,
        /// SSE2 is in every x86-64 CPU: made where x86-64-v2 is allowed.
        #[cfg(target_arch = "x86_64")]
        Sse2,
        /// Made only on Arm, where NEON always is.
        #[cfg(target_arch = "aarch64")]
        Neon,
    }

    impl Path {
        /// The best this CPU has, decided once.
        pub(super) fn chosen() -> Path {
            static PATH: OnceLock<Path> = OnceLock::new();
            *PATH.get_or_init(|| Path::all()[0])
        }

        /// Every path this CPU can run, best first.
        pub(super) fn all() -> Vec<Path> {
            #[allow(unused_mut)]
            let mut paths = Vec::new();
            #[cfg(target_arch = "x86_64")]
            {
                use wafi_common::simd::{Level, allows};
                if allows(Level::X86V3) && is_x86_feature_detected!("avx2") {
                    paths.push(Path::Avx2);
                }
                if allows(Level::X86V2) {
                    paths.push(Path::Sse2);
                }
            }
            #[cfg(target_arch = "aarch64")]
            if wafi_common::simd::allows(wafi_common::simd::Level::Neon) {
                paths.push(Path::Neon);
            }
            paths.push(Path::Portable);
            paths
        }

        /// `bytes` as text, if they are UTF-8 (`std::str::from_utf8`).
        pub(super) fn text(self, bytes: &[u8]) -> Result<&str, std::str::Utf8Error> {
            let valid = match self {
                // SAFETY: `Avx2` is made only where AVX2 is detected.
                #[cfg(target_arch = "x86_64")]
                Path::Avx2 => unsafe { x86::utf8_avx2(bytes) },
                // SAFETY: NEON is in every 64-bit Arm CPU.
                #[cfg(target_arch = "aarch64")]
                Path::Neon => unsafe { arm::utf8_neon(bytes) },
                _ => utf8(bytes),
            };
            if valid {
                // SAFETY: the kernel found `bytes` UTF-8 (it is tested
                // against `std` on every path, `utf8_paths_agree_with_std`).
                Ok(unsafe { std::str::from_utf8_unchecked(bytes) })
            } else {
                // (`std` for the place of the error.)
                std::str::from_utf8(bytes)
            }
        }

        /// [`super::string_run`], by this path.
        #[inline(always)]
        pub(super) fn string_run(self, bytes: &[u8], at: usize) -> usize {
            let at = match self {
                Path::Portable => at,
                // SAFETY: `Avx2` is made only where AVX2 is detected.
                #[cfg(target_arch = "x86_64")]
                Path::Avx2 => match unsafe { x86::string_run_avx2(bytes, at) } {
                    Ok(end) => return end,
                    Err(at) => at,
                },
                // SAFETY: SSE2 is in every x86-64 CPU.
                #[cfg(target_arch = "x86_64")]
                Path::Sse2 => match unsafe { x86::string_run_sse2(bytes, at) } {
                    Ok(end) => return end,
                    Err(at) => at,
                },
                // SAFETY: NEON is in every 64-bit Arm CPU.
                #[cfg(target_arch = "aarch64")]
                Path::Neon => match unsafe { arm::string_run_neon(bytes, at) } {
                    Ok(end) => return end,
                    Err(at) => at,
                },
            };
            super::string_run(bytes, at)
        }
    }

    /// Whether `bytes` are UTF-8, by a DFA whose next state is a shift of a
    /// row by the state (Per Vognsen's "shift-based DFA": a load and a
    /// shift a byte, the load ahead of the state), ASCII eight bytes at a
    /// time.
    fn utf8(bytes: &[u8]) -> bool {
        // States (as offsets of 6 bits): accept, reject, one continuation
        // to go, two, after E0 (A0..BF next), after ED (80..9F), three,
        // after F0 (90..BF), after F4 (80..8F).
        const ROWS: [u64; 256] = {
            const S: [u64; 9] = [0, 6, 12, 18, 24, 30, 36, 42, 48];
            let mut rows = [0u64; 256];
            let mut b = 0;
            while b < 256 {
                let mut next = [S[1]; 9];
                next[0] = match b {
                    0x00..=0x7f => S[0],
                    0xc2..=0xdf => S[2],
                    0xe0 => S[4],
                    0xe1..=0xec | 0xee..=0xef => S[3],
                    0xed => S[5],
                    0xf0 => S[7],
                    0xf1..=0xf3 => S[6],
                    0xf4 => S[8],
                    _ => S[1],
                };
                let cont = b >= 0x80 && b <= 0xbf;
                if cont {
                    next[2] = S[0];
                    next[3] = S[2];
                    next[6] = S[3];
                }
                if b >= 0xa0 && b <= 0xbf {
                    next[4] = S[2];
                }
                if b >= 0x80 && b <= 0x9f {
                    next[5] = S[2];
                }
                if b >= 0x90 && b <= 0xbf {
                    next[7] = S[3];
                }
                if b >= 0x80 && b <= 0x8f {
                    next[8] = S[3];
                }
                let mut row = 0u64;
                let mut s = 0;
                while s < 9 {
                    row |= next[s] << S[s];
                    s += 1;
                }
                rows[b] = row;
                b += 1;
            }
            rows
        };
        let mut state = 0u64;
        let mut at = 0;
        while at < bytes.len() {
            // ASCII between characters: four words at a time, then one.
            if state == 0 {
                let word =
                    |at: usize| u64::from_le_bytes(bytes[at..at + 8].try_into().expect("8 bytes"));
                while at + 32 <= bytes.len()
                    && (word(at) | word(at + 8) | word(at + 16) | word(at + 24))
                        & 0x8080_8080_8080_8080
                        == 0
                {
                    at += 32;
                }
                while at + 8 <= bytes.len() && word(at) & 0x8080_8080_8080_8080 == 0 {
                    at += 8;
                }
            }
            let end = (at + 64).min(bytes.len());
            for b in &bytes[at..end] {
                state = (ROWS[usize::from(*b)] >> (state & 63)) & 63;
            }
            at = end;
        }
        state == 0
    }

    /// UTF-8 validation's tables (`x86::utf8_avx2`).
    #[cfg_attr(
        not(any(target_arch = "x86_64", target_arch = "aarch64")),
        allow(dead_code)
    )]
    mod tables {
        /// The UTF-8 error classes (bits) by nibble: of the byte before,
        /// high and low, and of the byte, high; a pair of bytes is in error
        /// where all three share a bit.
        const TOO_SHORT: u8 = 1 << 0;
        const TOO_LONG: u8 = 1 << 1;
        const OVERLONG_3: u8 = 1 << 2;
        const TOO_LARGE: u8 = 1 << 3;
        const SURROGATE: u8 = 1 << 4;
        const OVERLONG_2: u8 = 1 << 5;
        const TOO_LARGE_1000: u8 = 1 << 6;
        const OVERLONG_4: u8 = 1 << 6;
        const TWO_CONTS: u8 = 1 << 7;
        const CARRY: u8 = TOO_SHORT | TOO_LONG | TWO_CONTS;
        pub(super) const BYTE_1_HIGH: [u8; 16] = [
            TOO_LONG,
            TOO_LONG,
            TOO_LONG,
            TOO_LONG,
            TOO_LONG,
            TOO_LONG,
            TOO_LONG,
            TOO_LONG,
            TWO_CONTS,
            TWO_CONTS,
            TWO_CONTS,
            TWO_CONTS,
            TOO_SHORT | OVERLONG_2,
            TOO_SHORT,
            TOO_SHORT | OVERLONG_3 | SURROGATE,
            TOO_SHORT | TOO_LARGE | TOO_LARGE_1000 | OVERLONG_4,
        ];
        pub(super) const BYTE_1_LOW: [u8; 16] = [
            CARRY | OVERLONG_3 | OVERLONG_2 | OVERLONG_4,
            CARRY | OVERLONG_2,
            CARRY,
            CARRY,
            CARRY | TOO_LARGE,
            CARRY | TOO_LARGE | TOO_LARGE_1000,
            CARRY | TOO_LARGE | TOO_LARGE_1000,
            CARRY | TOO_LARGE | TOO_LARGE_1000,
            CARRY | TOO_LARGE | TOO_LARGE_1000,
            CARRY | TOO_LARGE | TOO_LARGE_1000,
            CARRY | TOO_LARGE | TOO_LARGE_1000,
            CARRY | TOO_LARGE | TOO_LARGE_1000,
            CARRY | TOO_LARGE | TOO_LARGE_1000,
            CARRY | TOO_LARGE | TOO_LARGE_1000 | SURROGATE,
            CARRY | TOO_LARGE | TOO_LARGE_1000,
            CARRY | TOO_LARGE | TOO_LARGE_1000,
        ];
        pub(super) const BYTE_2_HIGH: [u8; 16] = [
            TOO_SHORT,
            TOO_SHORT,
            TOO_SHORT,
            TOO_SHORT,
            TOO_SHORT,
            TOO_SHORT,
            TOO_SHORT,
            TOO_SHORT,
            TOO_LONG | OVERLONG_2 | TWO_CONTS | OVERLONG_3 | TOO_LARGE_1000 | OVERLONG_4,
            TOO_LONG | OVERLONG_2 | TWO_CONTS | OVERLONG_3 | TOO_LARGE,
            TOO_LONG | OVERLONG_2 | TWO_CONTS | SURROGATE | TOO_LARGE,
            TOO_LONG | OVERLONG_2 | TWO_CONTS | SURROGATE | TOO_LARGE,
            TOO_SHORT,
            TOO_SHORT,
            TOO_SHORT,
            TOO_SHORT,
        ];
    }

    /// Each kernel: the end of the run (`Ok`) if it is in the whole
    /// blocks from `at`, else where they stop (`Err`).
    #[cfg(target_arch = "x86_64")]
    mod x86 {
        use std::arch::x86_64::*;

        #[target_feature(enable = "avx2")]
        fn table(t: &[u8; 16]) -> __m256i {
            // SAFETY: 16 bytes read from a 16-byte array.
            let half = unsafe { _mm_loadu_si128(t.as_ptr().cast()) };
            _mm256_set_m128i(half, half)
        }

        /// Whether `bytes` are UTF-8.
        #[target_feature(enable = "avx2")]
        pub(super) fn utf8_avx2(bytes: &[u8]) -> bool {
            use super::tables::{BYTE_1_HIGH, BYTE_1_LOW, BYTE_2_HIGH};
            let (high1, low1, high2) =
                (table(&BYTE_1_HIGH), table(&BYTE_1_LOW), table(&BYTE_2_HIGH));
            let nibble = _mm256_set1_epi8(0x0f);
            // The most each of the last three bytes of a block may be (a
            // sequence must not go on past the end).
            let mut max = [0xffu8; 32];
            max[29..].copy_from_slice(&[0xef, 0xdf, 0xbf]);
            // SAFETY: 32 bytes read from a 32-byte array.
            let max = unsafe { _mm256_loadu_si256(max.as_ptr().cast()) };
            let mut error = _mm256_setzero_si256();
            let mut previous = _mm256_setzero_si256();
            let mut incomplete = _mm256_setzero_si256();
            let mut i = 0;
            loop {
                let input = if i + 32 <= bytes.len() {
                    // SAFETY: i + 32 <= bytes.len().
                    unsafe { _mm256_loadu_si256(bytes.as_ptr().add(i).cast()) }
                } else {
                    // The last bytes, then zeros (ASCII).
                    let mut tail = [0u8; 32];
                    tail[..bytes.len() - i].copy_from_slice(&bytes[i..]);
                    // SAFETY: 32 bytes read from a 32-byte array.
                    unsafe { _mm256_loadu_si256(tail.as_ptr().cast()) }
                };
                if _mm256_movemask_epi8(input) == 0 {
                    // ASCII: only what the block before left unfinished.
                    error = _mm256_or_si256(error, incomplete);
                    incomplete = _mm256_setzero_si256();
                } else {
                    let before = _mm256_permute2x128_si256(previous, input, 0x21);
                    let prev1 = _mm256_alignr_epi8(input, before, 15);
                    let prev2 = _mm256_alignr_epi8(input, before, 14);
                    let prev3 = _mm256_alignr_epi8(input, before, 13);
                    let special = _mm256_and_si256(
                        _mm256_and_si256(
                            _mm256_shuffle_epi8(
                                high1,
                                _mm256_and_si256(_mm256_srli_epi16(prev1, 4), nibble),
                            ),
                            _mm256_shuffle_epi8(low1, _mm256_and_si256(prev1, nibble)),
                        ),
                        _mm256_shuffle_epi8(
                            high2,
                            _mm256_and_si256(_mm256_srli_epi16(input, 4), nibble),
                        ),
                    );
                    // A third or fourth byte (after 111_____ two before or
                    // 1111____ three before) must be a continuation.
                    let must = _mm256_and_si256(
                        _mm256_or_si256(
                            _mm256_subs_epu8(prev2, _mm256_set1_epi8((0xe0u8 - 0x80) as i8)),
                            _mm256_subs_epu8(prev3, _mm256_set1_epi8((0xf0u8 - 0x80) as i8)),
                        ),
                        _mm256_set1_epi8(0x80u8 as i8),
                    );
                    error = _mm256_or_si256(error, _mm256_xor_si256(must, special));
                    incomplete = _mm256_subs_epu8(input, max);
                }
                previous = input;
                i += 32;
                if i >= bytes.len() {
                    break;
                }
            }
            // (A last block of the input's own bytes may end mid-sequence.)
            if bytes.len() % 32 == 0 {
                error = _mm256_or_si256(error, incomplete);
            }
            _mm256_testz_si256(error, error) == 1
        }

        #[target_feature(enable = "avx2")]
        pub(super) fn string_run_avx2(bytes: &[u8], mut at: usize) -> Result<usize, usize> {
            let (quote, backslash, control) = (
                _mm256_set1_epi8(b'"' as i8),
                _mm256_set1_epi8(b'\\' as i8),
                _mm256_set1_epi8(0x1f),
            );
            while at + 32 <= bytes.len() {
                // SAFETY: at + 32 <= bytes.len().
                let v = unsafe { _mm256_loadu_si256(bytes.as_ptr().add(at).cast()) };
                // A quote, a backslash, or a byte at most 0x1f (unsigned).
                let special = _mm256_or_si256(
                    _mm256_or_si256(_mm256_cmpeq_epi8(v, quote), _mm256_cmpeq_epi8(v, backslash)),
                    _mm256_cmpeq_epi8(_mm256_max_epu8(v, control), control),
                );
                let mask = _mm256_movemask_epi8(special) as u32;
                if mask != 0 {
                    return Ok(at + mask.trailing_zeros() as usize);
                }
                at += 32;
            }
            string_run_sse2(bytes, at)
        }

        #[target_feature(enable = "sse2")]
        pub(super) fn string_run_sse2(bytes: &[u8], mut at: usize) -> Result<usize, usize> {
            let (quote, backslash, control) = (
                _mm_set1_epi8(b'"' as i8),
                _mm_set1_epi8(b'\\' as i8),
                _mm_set1_epi8(0x1f),
            );
            while at + 16 <= bytes.len() {
                // SAFETY: at + 16 <= bytes.len().
                let v = unsafe { _mm_loadu_si128(bytes.as_ptr().add(at).cast()) };
                let special = _mm_or_si128(
                    _mm_or_si128(_mm_cmpeq_epi8(v, quote), _mm_cmpeq_epi8(v, backslash)),
                    _mm_cmpeq_epi8(_mm_max_epu8(v, control), control),
                );
                let mask = _mm_movemask_epi8(special) as u32;
                if mask != 0 {
                    return Ok(at + mask.trailing_zeros() as usize);
                }
                at += 16;
            }
            Err(at)
        }
    }

    #[cfg(target_arch = "aarch64")]
    mod arm {
        use std::arch::aarch64::*;

        /// Whether `bytes` are UTF-8 (as `x86::utf8_avx2`, 16 bytes a
        /// block).
        #[target_feature(enable = "neon")]
        pub(super) fn utf8_neon(bytes: &[u8]) -> bool {
            use super::tables::{BYTE_1_HIGH, BYTE_1_LOW, BYTE_2_HIGH};
            // SAFETY: each read is 16 bytes from a 16-byte array.
            let (high1, low1, high2) = unsafe {
                (
                    vld1q_u8(BYTE_1_HIGH.as_ptr()),
                    vld1q_u8(BYTE_1_LOW.as_ptr()),
                    vld1q_u8(BYTE_2_HIGH.as_ptr()),
                )
            };
            let nibble = vdupq_n_u8(0x0f);
            let mut max = [0xffu8; 16];
            max[13..].copy_from_slice(&[0xef, 0xdf, 0xbf]);
            // SAFETY: 16 bytes read from a 16-byte array.
            let max = unsafe { vld1q_u8(max.as_ptr()) };
            let mut error = vdupq_n_u8(0);
            let mut previous = vdupq_n_u8(0);
            let mut incomplete = vdupq_n_u8(0);
            let mut i = 0;
            loop {
                let input = if i + 16 <= bytes.len() {
                    // SAFETY: i + 16 <= bytes.len().
                    unsafe { vld1q_u8(bytes.as_ptr().add(i)) }
                } else {
                    let mut tail = [0u8; 16];
                    tail[..bytes.len() - i].copy_from_slice(&bytes[i..]);
                    // SAFETY: 16 bytes read from a 16-byte array.
                    unsafe { vld1q_u8(tail.as_ptr()) }
                };
                if vmaxvq_u8(input) < 0x80 {
                    error = vorrq_u8(error, incomplete);
                    incomplete = vdupq_n_u8(0);
                } else {
                    let prev1 = vextq_u8::<15>(previous, input);
                    let prev2 = vextq_u8::<14>(previous, input);
                    let prev3 = vextq_u8::<13>(previous, input);
                    let special = vandq_u8(
                        vandq_u8(
                            vqtbl1q_u8(high1, vshrq_n_u8::<4>(prev1)),
                            vqtbl1q_u8(low1, vandq_u8(prev1, nibble)),
                        ),
                        vqtbl1q_u8(high2, vshrq_n_u8::<4>(input)),
                    );
                    let must = vandq_u8(
                        vorrq_u8(
                            vqsubq_u8(prev2, vdupq_n_u8(0xe0 - 0x80)),
                            vqsubq_u8(prev3, vdupq_n_u8(0xf0 - 0x80)),
                        ),
                        vdupq_n_u8(0x80),
                    );
                    error = vorrq_u8(error, veorq_u8(must, special));
                    incomplete = vqsubq_u8(input, max);
                }
                previous = input;
                i += 16;
                if i >= bytes.len() {
                    break;
                }
            }
            if bytes.len() % 16 == 0 {
                error = vorrq_u8(error, incomplete);
            }
            vmaxvq_u8(error) == 0
        }

        #[target_feature(enable = "neon")]
        pub(super) fn string_run_neon(bytes: &[u8], mut at: usize) -> Result<usize, usize> {
            let (quote, backslash, control) =
                (vdupq_n_u8(b'"'), vdupq_n_u8(b'\\'), vdupq_n_u8(0x1f));
            while at + 16 <= bytes.len() {
                // SAFETY: at + 16 <= bytes.len().
                let v = unsafe { vld1q_u8(bytes.as_ptr().add(at)) };
                let special = vorrq_u8(
                    vorrq_u8(vceqq_u8(v, quote), vceqq_u8(v, backslash)),
                    vcleq_u8(v, control),
                );
                // Four bits a byte, as a 64-bit mask.
                let mask = vget_lane_u64::<0>(vreinterpret_u64_u8(vshrn_n_u16::<4>(
                    vreinterpretq_u16_u8(special),
                )));
                if mask != 0 {
                    return Ok(at + (mask.trailing_zeros() / 4) as usize);
                }
                at += 16;
            }
            Err(at)
        }
    }
}

thread_local! {
    static SCRATCH: std::cell::Cell<Scratch> =
        const { std::cell::Cell::new((Vec::new(), Vec::new(), String::new())) };
}

/// A reader's items, members and unescaped string, kept between documents.
type Scratch = (Vec<Value>, Vec<(String, Value)>, String);

/// The most scratch entries a thread keeps.
const SCRATCH_KEPT: usize = 1024;

impl Reader<'_> {
    fn document(&mut self) -> Result<Value, ParseError> {
        self.space();
        let value = self.value(0)?;
        self.space();
        if self.at != self.bytes.len() {
            return Err(self.error("trailing characters"));
        }
        Ok(value)
    }

    fn error(&self, message: &str) -> ParseError {
        ParseError {
            at: self.at,
            message: message.into(),
        }
    }

    #[inline]
    fn space(&mut self) {
        while matches!(self.bytes.get(self.at), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.at += 1;
        }
    }

    fn literal(&mut self, word: &str, value: Value) -> Result<Value, ParseError> {
        if self.bytes[self.at..].starts_with(word.as_bytes()) {
            self.at += word.len();
            Ok(value)
        } else {
            Err(self.error("expected a value"))
        }
    }

    fn value(&mut self, depth: usize) -> Result<Value, ParseError> {
        // An array or object at depth 127 is the 128th: one too many.
        if depth + 1 >= MAX_DEPTH && matches!(self.bytes.get(self.at), Some(b'[' | b'{')) {
            return Err(self.error("nested too deep"));
        }
        match self.bytes.get(self.at) {
            Some(b'n') => self.literal("null", Value::Null),
            Some(b't') => self.literal("true", Value::Bool(true)),
            Some(b'f') => self.literal("false", Value::Bool(false)),
            Some(b'"') => self.string().map(Value::String),
            Some(b'[') => {
                self.at += 1;
                self.space();
                if self.bytes.get(self.at) == Some(&b']') {
                    self.at += 1;
                    return Ok(Value::Array(Vec::new()));
                }
                let start = self.items.len();
                loop {
                    self.space();
                    let item = self.value(depth + 1)?;
                    self.items.push(item);
                    self.space();
                    match self.bytes.get(self.at) {
                        Some(b',') => self.at += 1,
                        Some(b']') => {
                            self.at += 1;
                            return Ok(Value::Array(self.items.split_off(start)));
                        }
                        _ => return Err(self.error("expected , or ]")),
                    }
                }
            }
            Some(b'{') => {
                self.at += 1;
                self.space();
                if self.bytes.get(self.at) == Some(&b'}') {
                    self.at += 1;
                    return Ok(Value::Object(Map::new()));
                }
                let start = self.members.len();
                loop {
                    self.space();
                    if self.bytes.get(self.at) != Some(&b'"') {
                        return Err(self.error("expected a key"));
                    }
                    let key = self.string()?;
                    self.space();
                    if self.bytes.get(self.at) != Some(&b':') {
                        return Err(self.error("expected :"));
                    }
                    self.at += 1;
                    self.space();
                    let value = self.value(depth + 1)?;
                    self.members.push((key, value));
                    self.space();
                    match self.bytes.get(self.at) {
                        Some(b',') => self.at += 1,
                        Some(b'}') => {
                            self.at += 1;
                            let members = self.members.split_off(start);
                            if self.reject_duplicates {
                                let map = Map::from_members_unique(members)
                                    .map_err(|()| self.error("duplicate object key"))?;
                                return Ok(Value::Object(map));
                            }
                            // A repeated key: the last one counts (as with
                            // serde_json).
                            return Ok(Value::Object(Map::from_members(members)));
                        }
                        _ => return Err(self.error("expected , or }")),
                    }
                }
            }
            Some(b'-' | b'0'..=b'9') => {
                if let Some(n) = self.small_number() {
                    return Ok(Value::Number(n));
                }
                let start = self.at;
                while matches!(
                    self.bytes.get(self.at),
                    Some(b'-' | b'+' | b'.' | b'e' | b'E' | b'0'..=b'9')
                ) {
                    self.at += 1;
                }
                Number::parse(&self.text[start..self.at])
                    .map(Value::Number)
                    .ok_or_else(|| ParseError {
                        at: start,
                        message: "invalid number".into(),
                    })
            }
            _ => Err(self.error("expected a value")),
        }
    }

    /// A number [`Repr::Small`] holds, read in one pass; anything else
    /// (or invalid) is left to the general reading.
    fn small_number(&mut self) -> Option<Number> {
        let bytes = self.bytes;
        let mut i = self.at;
        let negative = bytes[i] == b'-';
        if negative {
            i += 1;
        }
        let int_start = i;
        let mut mantissa: i64 = 0;
        while let Some(d) = bytes.get(i).filter(|b| b.is_ascii_digit()) {
            if i - int_start == SMALL_DIGITS {
                return None;
            }
            mantissa = mantissa * 10 + i64::from(d - b'0');
            i += 1;
        }
        let int_digits = i - int_start;
        if int_digits == 0 || (int_digits > 1 && bytes[int_start] == b'0') {
            return None;
        }
        let mut scale = 0;
        if bytes.get(i) == Some(&b'.') {
            i += 1;
            while let Some(d) = bytes.get(i).filter(|b| b.is_ascii_digit()) {
                if int_digits + scale == SMALL_DIGITS {
                    return None;
                }
                mantissa = mantissa * 10 + i64::from(d - b'0');
                scale += 1;
                i += 1;
            }
            if scale == 0 {
                return None;
            }
        }
        if matches!(
            bytes.get(i),
            Some(b'-' | b'+' | b'.' | b'e' | b'E' | b'0'..=b'9')
        ) || (negative && mantissa == 0)
        {
            return None;
        }
        self.at = i;
        Some(Number(Repr::Small {
            mantissa: if negative { -mantissa } else { mantissa },
            scale: scale as u8,
        }))
    }

    fn hex4(&mut self) -> Result<u32, ParseError> {
        let digits = self
            .text
            .get(self.at..self.at + 4)
            .ok_or_else(|| self.error("bad \\u escape"))?;
        let v = u32::from_str_radix(digits, 16).map_err(|_| self.error("bad \\u escape"))?;
        if !digits.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(self.error("bad \\u escape"));
        }
        self.at += 4;
        Ok(v)
    }

    fn string(&mut self) -> Result<String, ParseError> {
        self.at += 1;
        // Most strings have no escapes: one copy.
        let start = self.at;
        self.at = self.scan.string_run(self.bytes, self.at);
        if self.bytes.get(self.at) == Some(&b'"') {
            self.at += 1;
            return Ok(self.text[start..self.at - 1].to_string());
        }
        // Escapes: built in the reader's buffer (it grows once, not every
        // string), then copied out at its length.
        let mut out = std::mem::take(&mut self.unescaped);
        out.clear();
        out.push_str(&self.text[start..self.at]);
        let read = self.escapes(&mut out);
        let string = out.as_str().to_string();
        self.unescaped = out;
        read.map(|()| string)
    }

    /// The rest of a string from an escape (or its end), added to `out`.
    fn escapes(&mut self, out: &mut String) -> Result<(), ParseError> {
        loop {
            match self.bytes.get(self.at) {
                Some(b'"') => {
                    self.at += 1;
                    return Ok(());
                }
                Some(b'\\') => {
                    self.at += 1;
                    let escape = *self
                        .bytes
                        .get(self.at)
                        .ok_or_else(|| self.error("unterminated string"))?;
                    self.at += 1;
                    match escape {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{8}'),
                        b'f' => out.push('\u{c}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let first = self.hex4()?;
                            let c = if (0xD800..0xDC00).contains(&first) {
                                if !self.text[self.at..].starts_with("\\u") {
                                    return Err(self.error("a lone surrogate"));
                                }
                                self.at += 2;
                                let second = self.hex4()?;
                                if !(0xDC00..0xE000).contains(&second) {
                                    return Err(self.error("a lone surrogate"));
                                }
                                0x10000 + ((first - 0xD800) << 10) + (second - 0xDC00)
                            } else {
                                first
                            };
                            out.push(
                                char::from_u32(c).ok_or_else(|| self.error("a lone surrogate"))?,
                            );
                        }
                        _ => return Err(self.error("bad escape")),
                    }
                }
                Some(_) => return Err(self.error("control character in a string")),
                None => return Err(self.error("unterminated string")),
            }
            let run = self.at;
            self.at = self.scan.string_run(self.bytes, self.at);
            out.push_str(&self.text[run..self.at]);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn n(s: &str) -> Number {
        Number::parse(s).unwrap()
    }

    #[test]
    fn numbers_are_exact() {
        assert_eq!(n("1.0"), n("1"));
        assert_eq!(n("-0"), n("0"));
        assert_eq!(n("1e2"), n("100"));
        assert!(
            n("18446744073709551616")
                .cmp_value(&n("18446744073709551615"))
                .is_gt()
        );
        assert!(
            n("972783798187987123879878123.188781371")
                .cmp_value(&n("972783798187987123879878123.18878137"))
                .is_gt()
        );
        assert!(n("-1e400").cmp_value(&n("-1e399")).is_lt());
        assert!(n("12345678910111213141516171819202122232425262728293031").is_integer(false));
        assert!(
            n("1.0").is_integer(true) && !n("1.0").is_integer(false) && !n("1.5").is_integer(true)
        );
        assert!(n("1e308").is_multiple_of(&n("0.5")));
        assert!(n("0.0075").is_multiple_of(&n("0.0001")));
        assert!(!n("8.75000000000001").is_multiple_of(&n("0.25")));
        assert!(!n("1e-20").is_multiple_of(&n("1")));
        assert!(n("123456789012345678901234567890").is_multiple_of(&n("10")));
        assert!(!n("123456789012345678901234567891").is_multiple_of(&n("3")));
        assert!(n("7.5").is_multiple_of(&n("2.5")) && !n("7").is_multiple_of(&n("2.5")));
        assert_eq!(
            (n("42").as_u64(), n("-3").as_i64(), n("4.2").as_u64()),
            (Some(42), Some(-3), None)
        );
        for bad in ["01", "1.", ".5", "1e", "+1", "--1", "1x", "", "-"] {
            assert!(Number::parse(bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn small_numbers_are_exact_too() {
        // Held as an integer and a scale, written back as they were read.
        for text in [
            "0",
            "-7",
            "0.50",
            "-12.0",
            "123456789012345678",
            "-0.00000000000000001",
        ] {
            assert!(matches!(n(text).0, Repr::Small { .. }), "{text}");
            assert_eq!(n(text).to_string(), text);
        }
        for text in [
            "1234567890123456789",
            "0.000000000000000001",
            "1e2",
            "-0",
            "-0.0",
            "1.0E+2",
        ] {
            assert!(matches!(n(text).0, Repr::Big(_)), "{text}");
            assert_eq!(n(text).to_string(), text);
        }
        // Either way, the same values.
        assert_eq!(n("100"), n("1e2"));
        assert_eq!(n("-0.0"), n("0.00"));
        assert!(n("-0.5").cmp_value(&n("-0")).is_lt());
        assert!(
            n("999999999999999999")
                .cmp_value(&n("1000000000000000000"))
                .is_lt()
        );
        assert!(n("4.5").is_multiple_of(&n("1.5")) && n("4.5").is_multiple_of(&n("15e-1")));
        assert!(!n("4.6").is_multiple_of(&n("1.5")) && n("3").is_multiple_of(&n("1e-2")));
        assert!(n("4.0").is_integer(true) && !n("4.0").is_integer(false));
        assert_eq!(
            (n("4.0").as_u64(), n("-4.0").as_i64(), n("-4").as_u64()),
            (Some(4), Some(-4), None)
        );
        assert_eq!(
            (n("0.1").as_f64(), n("-3").as_f64()),
            (Some(0.1), Some(-3.0))
        );
        assert_eq!(
            Value::from(&serde_json::json!([3, -1.25, 18446744073709551615u64])).to_string(),
            "[3,-1.25,18446744073709551615]"
        );
    }

    #[test]
    fn reads_objects_and_strings() {
        // A repeated key: the last one counts; members in key order.
        let v = Value::parse(r#"{"b": 1, "a": 2, "b": 3}"#).unwrap();
        assert_eq!(v.to_string(), r#"{"a":2,"b":3}"#);
        let wide = (0..20)
            .rev()
            .map(|i| format!("\"k{i:02}\":{i}"))
            .collect::<Vec<_>>()
            .join(",");
        let v = Value::parse(&format!("{{{wide}}}")).unwrap();
        for i in 0..20 {
            assert_eq!(v[format!("k{i:02}").as_str()].as_u64(), Some(i));
        }
        assert_eq!(v["k"], Value::Null);
        // Quotes, escapes and control characters wherever they fall in the
        // eight bytes read at once.
        for k in 0..20 {
            let a = "é".repeat(k);
            let v = Value::parse(&format!(r#"["{a}\"{a}", "{a}"]"#)).unwrap();
            assert_eq!(v[0].as_str(), Some(format!("{a}\"{a}").as_str()));
            assert_eq!(v[1].as_str(), Some(a.as_str()));
            let e = Value::parse(&format!("[\"{a}\u{1}\"]")).unwrap_err();
            assert_eq!(e.at, 2 + a.len(), "{k}");
        }
        // Errors where they were, and nothing left behind by them.
        assert_eq!(
            Value::parse("[1-2]").unwrap_err().to_string(),
            "invalid number at byte 1"
        );
        assert_eq!(Value::parse("[[01]]").unwrap_err().at, 2);
        assert_eq!(Value::parse(r#"{"a":[1,{"b":2,}]}"#).unwrap_err().at, 15);
        assert_eq!(Value::parse("[1,[2]]").unwrap().to_string(), "[1,[2]]");
    }

    #[test]
    fn every_scan_path_finds_what_the_plain_code_does() {
        // Random bytes, mostly plain, now and then a quote, a backslash or a
        // control character, at every offset around the 16- and 32-byte
        // blocks.
        let mut state = 0x9e37_79b9_7f4a_7c15u64;
        let mut next = || {
            state ^= state >> 12;
            state ^= state << 25;
            state ^= state >> 27;
            state.wrapping_mul(0x2545_f491_4f6c_dd1d)
        };
        for _ in 0..3000 {
            let len = (next() % 100) as usize;
            let bytes: Vec<u8> = (0..len)
                .map(|_| match next() % 40 {
                    0 => b'"',
                    1 => b'\\',
                    2 => (next() % 32) as u8,
                    3 => 0x80 | (next() % 128) as u8,
                    _ => b' ' + (next() % 95) as u8,
                })
                .collect();
            for at in 0..=len {
                let want = string_run(&bytes, at);
                for path in scan::Path::all() {
                    assert_eq!(path.string_run(&bytes, at), want, "{path:?} {bytes:?} {at}");
                }
            }
        }
    }

    #[test]
    fn utf8_paths_agree_with_std() {
        let check = |bytes: &[u8]| {
            let want = std::str::from_utf8(bytes).map_err(|e| e.valid_up_to());
            for path in scan::Path::all() {
                let got = path.text(bytes).map_err(|e| e.valid_up_to());
                assert_eq!(got, want, "{path:?} {bytes:x?}");
            }
        };
        // Every one- and two-byte sequence, and every lead with every
        // second byte and a few thirds and fourths, at offsets across the
        // 16- and 32-byte blocks, in ASCII and before more text.
        let thirds = [0x00, 0x7f, 0x80, 0x9f, 0xa0, 0xbf, 0xc0, 0xff];
        for offset in [0, 1, 13, 14, 15, 16, 29, 30, 31, 32, 33, 62, 63] {
            for a in 0..=255u8 {
                for b in 0..=255u8 {
                    let mut bytes = vec![b'x'; offset];
                    bytes.extend([a, b]);
                    check(&bytes);
                    if a >= 0xc0 && (0x80..0xc0).contains(&b) {
                        for c in thirds {
                            for d in thirds {
                                let mut more = bytes.clone();
                                more.extend([c, d]);
                                check(&more);
                                more.extend(b"tail text");
                                check(&more);
                            }
                        }
                    }
                }
            }
        }
        // Text of every width, cut and changed at random.
        let mut state = 0x2545_f491_4f6c_dd1du64;
        let mut next = || {
            state ^= state >> 12;
            state ^= state << 25;
            state ^= state >> 27;
            state.wrapping_mul(0x2545_f491_4f6c_dd1d)
        };
        let text = "aé€😀 ascii 注意随时提交改动 \u{7ff}\u{800}\u{ffff}\u{10000}\u{10ffff}\u{d7ff}\u{e000}";
        for _ in 0..20000 {
            let mut bytes: Vec<u8> = text.repeat(1 + (next() % 6) as usize).into_bytes();
            let len = (next() as usize) % (bytes.len() + 1);
            bytes.truncate(len);
            if next() % 2 == 0 && !bytes.is_empty() {
                let i = (next() as usize) % bytes.len();
                bytes[i] = next() as u8;
            }
            check(&bytes);
        }
    }

    #[test]
    fn reads_json_strictly() {
        let v = Value::parse(
            r#" {"a": [1, 2.50, -3e2, "x\u00e9\ud83d\ude00\n"], "b": {"c": null}, "d": true} "#,
        )
        .unwrap();
        assert_eq!(v["a"][3].as_str(), Some("xé😀\n"));
        assert_eq!(v.pointer("/b/c"), Some(&Value::Null));
        assert_eq!(v["a"][1], Value::Number(n("2.5")));
        assert_eq!(
            v.to_string(),
            r#"{"a":[1,2.50,-3e2,"xé😀\n"],"b":{"c":null},"d":true}"#
        );
        for bad in [
            "",
            "{",
            "[1,]",
            "{\"a\":1,}",
            "'x'",
            "\"\\x\"",
            "\"\\ud800\"",
            "nul",
            "1 2",
            "[\"\u{1}\"]",
            "NaN",
        ] {
            assert!(Value::parse(bad).is_err(), "{bad:?}");
        }
        // As deep as serde_json reads, and one deeper.
        let nested = |n: usize| "[".repeat(n) + &"]".repeat(n);
        assert!(Value::parse(&nested(127)).is_ok() && Value::parse(&nested(128)).is_err());
        let deep = "[".repeat(200) + &"]".repeat(200);
        assert!(Value::parse(&deep).is_err());
        assert_eq!(
            Value::from(&serde_json::json!({"x": [1.5, "y"]})),
            Value::parse(r#"{"x":[1.5,"y"]}"#).unwrap()
        );
    }
}
