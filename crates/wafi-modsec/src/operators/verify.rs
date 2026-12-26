//! Data verification operators (@verifyCC, @verifySSN, @verifyCPF).
//!
//! Each takes a regular expression that finds candidates in the value, and
//! matches with the first candidate that passes its check, as ModSecurity v3
//! does. The candidate is the match, and with `capture` it is `TX:0`.

use super::pattern::compile_multi_line;
use super::traits::{Operator, OperatorResult};
use crate::error::Result;
use crate::line_regex::LineRegex;

/// Credit card number operator (`@verifyCC`), after `VerifyCC` in v3's
/// operators/verify_cc.cc.
pub struct VerifyCcOperator {
    regex: LineRegex,
}

impl VerifyCcOperator {
    /// Create the operator, compiling the pattern that finds candidates.
    pub fn new(pattern: &str) -> Result<Self> {
        Ok(Self {
            regex: compile_multi_line(pattern)?,
        })
    }
}

impl Operator for VerifyCcOperator {
    fn execute(&self, value: &str) -> OperatorResult {
        // The request's bytes: a byte that was not UTF-8 as itself
        let haystack = crate::bytes::request_bytes(value);
        let haystack = &*haystack;
        // v3 searches from each offset of the value in turn and checks the
        // match found from there (`VerifyCC::evaluate`). Every offset up to
        // a match's start finds that same match, so the search goes on from
        // the offset after its start: the candidates are the ones v3 checks,
        // overlapping ones included.
        let regex = self.regex.for_haystack(haystack);
        let mut offset = 0;
        while offset < haystack.len() {
            let Some(candidate) = regex.find_at(haystack, offset) else {
                break;
            };
            if luhn_verify(candidate.as_bytes()) {
                return OperatorResult::matched(crate::bytes::text(candidate.as_bytes()));
            }
            offset = candidate.start() + 1;
        }
        OperatorResult::no_match()
    }

    fn name(&self) -> &'static str {
        "verifyCC"
    }
}

/// US social security number operator (`@verifySSN`), after `VerifySSN` in
/// v3's operators/verify_ssn.cc.
pub struct VerifySsnOperator {
    candidates: Candidates,
}

impl VerifySsnOperator {
    /// Create the operator, compiling the pattern that finds candidates.
    pub fn new(pattern: &str) -> Result<Self> {
        Ok(Self {
            candidates: Candidates::new(pattern)?,
        })
    }
}

impl Operator for VerifySsnOperator {
    fn execute(&self, value: &str) -> OperatorResult {
        self.candidates.first_passing(value, ssn_verify)
    }

    fn name(&self) -> &'static str {
        "verifySSN"
    }
}

/// Brazilian CPF number operator (`@verifyCPF`), after `VerifyCPF` in v3's
/// operators/verify_cpf.cc.
pub struct VerifyCpfOperator {
    candidates: Candidates,
}

impl VerifyCpfOperator {
    /// Create the operator, compiling the pattern that finds candidates.
    pub fn new(pattern: &str) -> Result<Self> {
        Ok(Self {
            candidates: Candidates::new(pattern)?,
        })
    }
}

impl Operator for VerifyCpfOperator {
    fn execute(&self, value: &str) -> OperatorResult {
        self.candidates.first_passing(value, cpf_verify)
    }

    fn name(&self) -> &'static str {
        "verifyCPF"
    }
}

/// Austrian social insurance number operator (`@verifySVNR`), after
/// `VerifySVNR` in v3's operators/verify_svnr.cc; its candidates are found
/// as `@verifyCPF`'s are (the two `evaluate`s are the same).
pub struct VerifySvnrOperator {
    candidates: Candidates,
}

impl VerifySvnrOperator {
    /// Create the operator, compiling the pattern that finds candidates.
    pub fn new(pattern: &str) -> Result<Self> {
        Ok(Self {
            candidates: Candidates::new(pattern)?,
        })
    }
}

impl Operator for VerifySvnrOperator {
    fn execute(&self, value: &str) -> OperatorResult {
        self.candidates.first_passing(value, svnr_verify)
    }

    fn name(&self) -> &'static str {
        "verifySVNR"
    }
}

/// Numbers `VerifySVNR` rejects although their check digit holds
/// (`bad_svnr` in v3's operators/verify_svnr.h). v3 compares a number with
/// the first ten of its twelve only, so 8888888888 and 9999999999 pass;
/// that is kept.
const PLACEHOLDER_SVNRS: [&[u8; 10]; 10] = [
    b"0000000000",
    b"0123456789",
    b"1234567890",
    b"1111111111",
    b"2222222222",
    b"3333333333",
    b"4444444444",
    b"5555555555",
    b"6666666666",
    b"7777777777",
];

/// Whether `number` holds an Austrian social insurance number
/// (`VerifySVNR::verify`): its first ten digits (others, and anything after
/// a NUL, skipped; fewer than ten fail), not a placeholder, and the fourth
/// digit the check digit: 3, 7, 9, 5, 8, 4, 2, 1 and 6 times the others,
/// modulo 11, with 10 read as 0.
fn svnr_verify(number: &[u8]) -> bool {
    let mut svnr = [0u8; 10];
    let mut count = 0;
    for &byte in number.iter().take_while(|&&b| b != 0) {
        if count < svnr.len() && byte.is_ascii_digit() {
            svnr[count] = byte;
            count += 1;
        }
    }
    if count != svnr.len() || PLACEHOLDER_SVNRS.contains(&&svnr) {
        return false;
    }
    let d = svnr.map(|b| u32::from(b - b'0'));
    let sum = (d[0] * 3
        + d[1] * 7
        + d[2] * 9
        + d[4] * 5
        + d[5] * 8
        + d[6] * 4
        + d[7] * 2
        + d[8]
        + d[9] * 6)
        % 11;
    let check = if sum == 10 { 0 } else { sum };
    check == d[3]
}

/// The candidates `VerifySSN::evaluate` and `VerifyCPF::evaluate` check, as
/// v3.0.19 finds them: the value searched from each offset in turn, the
/// whole value the subject, so that anchors and look-behinds see its real
/// start; each match's groups that took part checked, the last first (as
/// `Utils::Regex::searchOneMatch` lists them, reversed); after a match none
/// of whose groups passes, the next search starts one byte after the
/// match's start. The first to pass is the match, and `TX:0`. (v3 steps a
/// byte at a time, or searches on after no match, for `\K`, `\G` and the
/// backtracking verbs, which the regex engine here does not take.)
struct Candidates {
    /// `None` for an empty pattern, which v3 never matches.
    regex: Option<LineRegex>,
}

impl Candidates {
    fn new(pattern: &str) -> Result<Self> {
        Ok(Self {
            regex: (!pattern.is_empty())
                .then(|| compile_multi_line(pattern))
                .transpose()?,
        })
    }

    fn first_passing(&self, value: &str, passes: impl Fn(&[u8]) -> bool) -> OperatorResult {
        // The request's bytes: a byte that was not UTF-8 as itself
        let haystack = crate::bytes::request_bytes(value);
        self.first(&haystack, passes)
            .map_or_else(OperatorResult::no_match, |candidate| {
                OperatorResult::matched(crate::bytes::text(candidate))
            })
    }

    /// The first candidate in `haystack` that passes.
    fn first<'h>(&self, haystack: &'h [u8], passes: impl Fn(&[u8]) -> bool) -> Option<&'h [u8]> {
        let regex = self.regex.as_ref()?.for_haystack(haystack);
        let mut locations = regex.capture_locations();
        let mut offset = 0;
        while offset < haystack.len() {
            let found = regex.captures_read_at(&mut locations, haystack, offset)?;
            let passing = (0..locations.len())
                .rev()
                .filter_map(|group| locations.get(group))
                .map(|(start, end)| &haystack[start..end])
                .find(|candidate| passes(candidate));
            if passing.is_some() {
                return passing;
            }
            offset = offset.max(found.start()) + 1;
        }
        None
    }
}

/// Whether `number` holds a social security number (`VerifySSN::verify`):
/// exactly nine digits, any other byte skipped, not all one digit and not
/// one ascending run, with an area (the first three) other than 000, 666
/// and 740 to 999, a group (the next two) other than 00 and a serial (the
/// last four) other than 0000.
fn ssn_verify(number: &[u8]) -> bool {
    let mut digits = number
        .iter()
        .filter(|b| b.is_ascii_digit())
        .map(|b| b - b'0');
    let mut num = [0u8; 9];
    for slot in &mut num {
        match digits.next() {
            Some(digit) => *slot = digit,
            None => return false,
        }
    }
    if digits.next().is_some() {
        return false;
    }
    let pairs = || num.windows(2);
    if pairs().all(|pair| pair[0] + 1 == pair[1]) || pairs().all(|pair| pair[0] == pair[1]) {
        return false;
    }
    let value = |digits: &[u8]| {
        digits
            .iter()
            .fold(0u32, |value, &digit| value * 10 + u32::from(digit))
    };
    let (area, group, serial) = (value(&num[..3]), value(&num[3..5]), value(&num[5..]));
    area != 0 && group != 0 && serial != 0 && area < 740 && area != 666
}

/// Numbers `VerifyCPF` rejects although their check digits hold
/// (`bad_cpf` in v3's operators/verify_cpf.h).
const PLACEHOLDER_CPFS: [&[u8; 11]; 11] = [
    b"00000000000",
    b"01234567890",
    b"11111111111",
    b"22222222222",
    b"33333333333",
    b"44444444444",
    b"55555555555",
    b"66666666666",
    b"77777777777",
    b"88888888888",
    b"99999999999",
];

/// Whether `number` holds a CPF (`VerifyCPF::verify`): its first eleven
/// digits, any other byte skipped and any later digit ignored, are no
/// placeholder and end in the two check digits of the ones before. v3
/// reads the candidate as a C string, so a NUL byte ends it.
fn cpf_verify(number: &[u8]) -> bool {
    let mut cpf = [0u8; 11];
    let mut count = 0;
    let digits = number
        .iter()
        .take_while(|&&b| b != 0)
        .filter(|b| b.is_ascii_digit());
    for (slot, &digit) in cpf.iter_mut().zip(digits) {
        *slot = digit;
        count += 1;
    }
    if count != cpf.len() || PLACEHOLDER_CPFS.contains(&&cpf) {
        return false;
    }
    let cpf = cpf.map(|digit| digit - b'0');
    // Each digit weighted by its distance from the end, plus two: modulo 11,
    // a remainder below 2 gives check digit 0 and any other 11 less it
    let check_digit = |digits: &[u8]| {
        let sum: usize = digits
            .iter()
            .enumerate()
            .map(|(i, &digit)| usize::from(digit) * (digits.len() + 1 - i))
            .sum();
        match sum % 11 {
            0 | 1 => 0,
            remainder => (11 - remainder) as u8,
        }
    };
    cpf[9] == check_digit(&cpf[..9]) && cpf[10] == check_digit(&cpf[..10])
}

/// The Luhn check over the digits of `number`, any other byte skipped
/// (`VerifyCC::luhnVerify`). No digit at all fails.
fn luhn_verify(number: &[u8]) -> bool {
    // Each digit doubled, less 9 above 9
    const DOUBLED: [u8; 10] = [0, 2, 4, 6, 8, 1, 3, 5, 7, 9];
    // The sum with the even positions from the left doubled, and with the
    // odd ones; which one doubles every second digit from the right depends
    // on the count of digits. Kept modulo 10, so no value can overflow it.
    let mut sums = [0u8; 2];
    let mut odd = 0;
    let mut digits = 0usize;
    for digit in number
        .iter()
        .filter(|b| b.is_ascii_digit())
        .map(|b| b - b'0')
    {
        sums[odd] = (sums[odd] + DOUBLED[usize::from(digit)]) % 10;
        sums[1 - odd] = (sums[1 - odd] + digit) % 10;
        odd = 1 - odd;
        digits += 1;
    }
    digits != 0 && sums[odd] == 0
}

/// A national identity number (`@validateNid`, Coraza): `cl` (Chile's RUT)
/// or `us` (a social security number), then a pattern finding candidates.
/// Every candidate the pattern finds, one after another, is checked: an
/// invalid one does not hide a valid one after it; the first valid one is
/// the match (TX:0 with `capture`). As Coraza's `internal/operators/
/// validate_nid.go`.
pub struct ValidateNidOperator {
    regex: LineRegex,
    valid: fn(&[u8]) -> bool,
}

impl ValidateNidOperator {
    /// Create the operator from `<country> <pattern>`.
    pub fn new(argument: &str) -> Result<Self> {
        let invalid = || {
            crate::error::Error::parse(
                format!("@validateNid expects `cl <pattern>` or `us <pattern>`, not '{argument}'"),
                "",
            )
        };
        let (country, pattern) = argument.split_once(' ').ok_or_else(invalid)?;
        let valid = match country {
            "cl" => nid_cl as fn(&[u8]) -> bool,
            "us" => nid_us,
            _ => return Err(invalid()),
        };
        Ok(Self {
            regex: compile_multi_line(pattern)?,
            valid,
        })
    }
}

impl Operator for ValidateNidOperator {
    fn execute(&self, value: &str) -> OperatorResult {
        let haystack = crate::bytes::request_bytes(value);
        let haystack = &*haystack;
        let regex = self.regex.for_haystack(haystack);
        let mut offset = 0;
        while offset <= haystack.len() {
            let Some(candidate) = regex.find_at(haystack, offset) else {
                break;
            };
            if (self.valid)(candidate.as_bytes()) {
                return OperatorResult::matched(crate::bytes::text(candidate.as_bytes()));
            }
            // The next candidate starts after this one (one byte on, after
            // an empty one).
            offset = candidate.end().max(candidate.start() + 1);
        }
        OperatorResult::no_match()
    }

    fn name(&self) -> &'static str {
        "validateNid"
    }
}

/// Go's `strconv.Atoi` as Coraza's checks use it: the number, the largest
/// one when it is too large, 0 when `digits` is not a number.
fn atoi(digits: &[u8]) -> i64 {
    if digits.is_empty() || !digits.iter().all(u8::is_ascii_digit) {
        return 0;
    }
    digits.iter().fold(0i64, |n, d| {
        n.saturating_mul(10).saturating_add(i64::from(d - b'0'))
    })
}

/// Whether `nid` is a Chilean RUT: its digits (and `k`) but the last, and
/// that last one their modulo-11 check digit (`k` for 10).
fn nid_cl(nid: &[u8]) -> bool {
    if nid.len() < 8 {
        return false;
    }
    let nid: Vec<u8> = nid
        .iter()
        .map(u8::to_ascii_lowercase)
        .filter(|&b| b.is_ascii_digit() || b == b'k')
        .collect();
    let Some((&check, body)) = nid.split_last() else {
        return false;
    };
    let (mut rut, mut sum, mut factor) = (atoi(body), 0i64, 2i64);
    while rut != 0 {
        sum += rut % 10 * factor;
        factor = if factor == 7 { 2 } else { factor + 1 };
        rut /= 10;
    }
    let expected = match sum % 11 {
        0 => b'0',
        1 => b'k',
        // 11 - 2..=10: one digit, 1 to 9
        v => b'0' + (11 - v) as u8,
    };
    expected == check
}

/// Whether `nid` is a US social security number as Coraza checks one: nine
/// digits or more (others ignored), area 001-665 or 667-899, group and
/// serial not zero, and not one repeated digit nor an ascending run.
fn nid_us(nid: &[u8]) -> bool {
    let digits: Vec<u8> = nid.iter().copied().filter(u8::is_ascii_digit).collect();
    if digits.len() < 9 {
        return false;
    }
    let (area, group, serial) = (atoi(&digits[..3]), atoi(&digits[3..5]), atoi(&digits[5..9]));
    if area == 0 || group == 0 || serial == 0 || area >= 900 || area == 666 {
        return false;
    }
    let equal = digits.windows(2).all(|w| w[0] == w[1]);
    let ascending = digits.windows(2).all(|w| w[1] == w[0] + 1);
    !equal && !ascending
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn luhn_reads_only_digits() {
        assert!(luhn_verify(b"4111111111111111"));
        assert!(luhn_verify(b"4111-1111 1111.1111"));
        assert!(!luhn_verify(b"4111111111111112"));
        assert!(luhn_verify(b"0"));
        assert!(!luhn_verify(b""));
        assert!(!luhn_verify(b"----"));
    }

    #[test]
    fn ssn_rules() {
        assert!(ssn_verify(b"536-22-8726"));
        assert!(ssn_verify(b"a5b3c6d2e2f8g7h2i6"));
        assert!(!ssn_verify(b"53622872"));
        assert!(!ssn_verify(b"5362287260"));
        assert!(!ssn_verify(b"012345678"));
        assert!(ssn_verify(b"012345679"));
        assert!(!ssn_verify(b"555555555"));
        assert!(!ssn_verify(b"666123456"));
        assert!(!ssn_verify(b"740123456"));
        assert!(ssn_verify(b"739123456"));
    }

    #[test]
    fn cpf_rules() {
        assert!(cpf_verify(b"529.982.247-25"));
        assert!(cpf_verify(b"52998224725"));
        assert!(cpf_verify(b"5299822472599"));
        assert!(!cpf_verify(b"52998224726"));
        assert!(!cpf_verify(b"5299822472"));
        assert!(!cpf_verify(b"11111111111"));
        assert!(!cpf_verify(b"01234567890"));
        // A NUL ends the candidate
        assert!(!cpf_verify(b"529982247\x0025"));
        assert!(cpf_verify(b"52998224725\x00"));
    }

    /// v3.0.19's rescan: the whole value is searched from each offset, so an
    /// anchor stays at its start, and the first candidate to pass is `TX:0`
    #[test]
    fn rescans_keep_anchors_and_take_the_first_valid_number() {
        let cpf = |pattern: &str, value: &str| {
            VerifyCpfOperator::new(pattern)
                .unwrap()
                .execute(value)
                .matched_value
        };
        assert_eq!(cpf(r"\A[0-9]{11}", "x01081751460"), None);
        assert_eq!(
            cpf(r"\A[0-9]{11}", "52998224725x").as_deref(),
            Some("52998224725")
        );
        assert_eq!(
            cpf("[0-9]{11}", "52998224725 01081751460").as_deref(),
            Some("52998224725")
        );
        // A candidate that fails moves the search on by a byte from its start
        assert_eq!(
            cpf("[0-9]{11}", "152998224725").as_deref(),
            Some("52998224725")
        );
        // A match's groups, the last first
        assert_eq!(
            cpf("([0-9]{11})-([0-9]{11})", "01081751460-52998224725").as_deref(),
            Some("52998224725")
        );
        let ssn = VerifySsnOperator::new(r"\A\d{3}-?\d{2}-?\d{4}").unwrap();
        assert!(!ssn.execute("x574-57-8065").matched);
        assert!(ssn.execute("574-57-8065").matched);
        assert!(
            !VerifyCpfOperator::new("")
                .unwrap()
                .execute("52998224725")
                .matched
        );
    }
}
