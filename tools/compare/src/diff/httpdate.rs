//! `wafi_common::httpdate` against `httpdate` 1.0.4: the comparison
//! tests/tools.rs and the differential fuzz target make.
//!
//! Deliberate differences (README.md):
//! - ours trims surrounding whitespace (header values may carry it);
//!   `httpdate` refuses it: compared on trimmed text;
//! - ours takes any year from 0 to 9999 the forms can write; `httpdate`
//!   refuses years before 1970;
//! - ours reads asctime dates with any number of spaces between their
//!   fields; `httpdate` takes exactly the form's: compared with the
//!   spaces made the form's;
//! - RFC 850 dates' two-digit years: ours reads them as RFC 9110 says (in
//!   this century unless more than 50 years ahead), `httpdate` as 19yy
//!   from 70 on and 20yy below; years the rules put in different
//!   centuries are left out;
//! - ours also trims white space HTTP does not have around a value (VT,
//!   FF, U+0085, U+2002 and the rest Unicode counts): reported
//!   2026-12-25, left out until decided.

use std::time::UNIX_EPOCH;

use wafi_common::httpdate;

use crate::same;

/// The two-digit year of an RFC 850 date (`Sunday, 06-Nov-94 ...`).
fn rfc850_year(text: &str) -> Option<i64> {
    let (_, rest) = text.split_once(", ")?;
    let date = rest.split(' ').next()?;
    date.rsplit('-')
        .next()?
        .parse()
        .ok()
        .filter(|_| date.contains('-'))
}

/// `text` read by both (and, when read, written back by both).
pub fn compare(text: &str) -> Result<(), String> {
    let text = text.trim_matches(|c: char| c.is_ascii_whitespace());
    if text != text.trim() {
        return Ok(());
    }
    let theirs = ::httpdate::parse_http_date(text).ok();
    let ours = httpdate::parse(text);
    if let Some(yy) = rfc850_year(text) {
        let now = 1970 + (UNIX_EPOCH.elapsed().unwrap().as_secs() / 31_556_952) as i64;
        let ours_year = now - now.rem_euclid(100) + yy;
        let ours_year = if ours_year > now + 50 {
            ours_year - 100
        } else {
            ours_year
        };
        let theirs_year = if yy >= 70 { 1900 + yy } else { 2000 + yy };
        if ours_year != theirs_year {
            return Ok(());
        }
    }
    if theirs.is_none() && ours.is_some_and(|t| t < UNIX_EPOCH) {
        return Ok(());
    }
    if theirs.is_none() && ours.is_some() && !text.contains(',') {
        let f: Vec<&str> = text.split(' ').filter(|p| !p.is_empty()).collect();
        if let [w, mon, d, clock, y] = f[..] {
            let spaced = format!("{w} {mon} {d:>2} {clock} {y}");
            return same(
                "parse (asctime)",
                ours,
                ::httpdate::parse_http_date(&spaced).ok(),
            );
        }
    }
    same("parse", ours, theirs)?;
    if let Some(t) = theirs {
        same("format", httpdate::format(t), ::httpdate::fmt_http_date(t))?;
    }
    Ok(())
}
