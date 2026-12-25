//! Small things the gateway needs that are written here rather than taken
//! from third parties: HTTP dates, file globs, a fast random number
//! generator, constant-time comparison.

/// HTTP dates (RFC 9110 §5.6.7): IMF-fixdate, and the obsolete RFC 850 and
/// asctime forms recipients must still accept. IMF-fixdate is read at
/// fixed places first; the forms are split into fields without
/// allocating.
pub mod httpdate {
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    const DAYS: [&str; 7] = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"];
    const LONG_DAYS: [&str; 7] = [
        "Monday",
        "Tuesday",
        "Wednesday",
        "Thursday",
        "Friday",
        "Saturday",
        "Sunday",
    ];

    /// Days since 1970-01-01 of a civil date (Howard Hinnant's
    /// `days_from_civil`).
    fn days(year: i64, month: i64, day: i64) -> i64 {
        let y = if month <= 2 { year - 1 } else { year };
        let era = y.div_euclid(400);
        let yoe = y - era * 400;
        let mp = (month + 9) % 12;
        let doy = (153 * mp + 2) / 5 + day - 1;
        let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
        era * 146_097 + doe - 719_468
    }

    fn days_in(year: i64, month: i64) -> i64 {
        match month {
            2 if year % 4 == 0 && (year % 100 != 0 || year % 400 == 0) => 29,
            2 => 28,
            4 | 6 | 9 | 11 => 30,
            _ => 31,
        }
    }

    /// The `N` fields of `text` split at `separator`, if exactly `N`.
    fn fields<const N: usize>(text: &str, separator: char) -> Option<[&str; N]> {
        let mut parts = text.split(separator);
        let fields = [(); N].map(|()| parts.next());
        if parts.next().is_some() || fields.iter().any(Option::is_none) {
            return None;
        }
        Some(fields.map(|f| f.unwrap_or_default()))
    }

    /// A number of `digits` decimal digits.
    fn number(text: &str, digits: std::ops::RangeInclusive<usize>) -> Option<i64> {
        if !digits.contains(&text.len()) {
            return None;
        }
        text.bytes().try_fold(0, |n, b| {
            b.is_ascii_digit().then(|| n * 10 + i64::from(b - b'0'))
        })
    }

    /// `hh:mm:ss` (in range or not).
    fn time(text: &str) -> Option<(i64, i64, i64)> {
        let [h, m, s] = fields(text, ':')?;
        let field = |p: &str| number(p, 2..=2);
        Some((field(h)?, field(m)?, field(s)?))
    }

    /// A two-digit year in full (RFC 9110 §5.6.7): in this century, unless
    /// that is more than 50 years ahead, then in the past one.
    pub(super) fn full_year(yy: i64) -> i64 {
        let now = this_year();
        let year = now - now.rem_euclid(100) + yy;
        if year > now + 50 { year - 100 } else { year }
    }

    /// The current year, as this thread last read the clock: again every
    /// 1024 calls (a date read costs less than the clock), so for a few
    /// calls after a New Year it may still be the last.
    fn this_year() -> i64 {
        use std::cell::Cell;
        thread_local! {
            static YEAR: Cell<(u32, i64)> = const { Cell::new((0, 0)) };
        }
        YEAR.with(|cached| {
            let (calls, year) = cached.get();
            if calls % 1024 != 0 {
                cached.set((calls.wrapping_add(1), year));
                return year;
            }
            let secs = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs() as i64;
            let year = civil(secs.div_euclid(86_400)).0;
            cached.set((calls.wrapping_add(1), year));
            year
        })
    }

    /// The year, month and day of a day since 1970-01-01 (Howard
    /// Hinnant's `civil_from_days`).
    fn civil(d: i64) -> (i64, i64, i64) {
        let z = d + 719_468;
        let era = z.div_euclid(146_097);
        let doe = z.rem_euclid(146_097);
        let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
        let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
        let mp = (5 * doy + 2) / 153;
        let day = doy - (153 * mp + 2) / 5 + 1;
        let month = if mp < 10 { mp + 3 } else { mp - 9 };
        (yoe + era * 400 + i64::from(month <= 2), month, day)
    }

    fn at(year: i64, month: &str, day: i64, clock: &str, weekday: usize) -> Option<SystemTime> {
        let month = MONTHS.iter().position(|m| *m == month)? as i64 + 1;
        at_time(year, month, day, time(clock)?, weekday)
    }

    fn at_time(
        year: i64,
        month: i64,
        day: i64,
        (h, m, s): (i64, i64, i64),
        weekday: usize,
    ) -> Option<SystemTime> {
        if !(1..=days_in(year, month)).contains(&day) || year < 1970 {
            return None;
        }
        if h > 23 || m > 59 || s > 59 {
            return None;
        }
        let d = days(year, month, day);
        // 1970-01-01 was a Thursday (index 3 from Monday).
        if (d + 3).rem_euclid(7) as usize != weekday {
            return None;
        }
        let secs = d * 86_400 + h * 3600 + m * 60 + s;
        Some(UNIX_EPOCH + Duration::from_secs(secs as u64))
    }

    /// `Sun, 06 Nov 1994 08:49:37 GMT`, `Sunday, 06-Nov-94 08:49:37 GMT`
    /// or `Sun Nov  6 08:49:37 1994`.
    pub fn parse(text: &str) -> Option<SystemTime> {
        // Optional white space is SP and HTAB only (RFC 9110 5.6.3).
        let text = text.trim_matches([' ', '\t']);
        let b = text.as_bytes();
        let fixed = match b.len() {
            29 => b.try_into().ok().and_then(fixdate),
            24 => b.try_into().ok().and_then(asctime),
            _ => rfc850(b),
        };
        if let Some(parsed) = fixed {
            return parsed;
        }
        if let Some((day, rest)) = text.split_once(", ") {
            if let Some(weekday) = DAYS.iter().position(|d| *d == day) {
                let [d, mon, year, clock, "GMT"] = fields(rest, ' ')? else {
                    return None;
                };
                return at(number(year, 4..=4)?, mon, number(d, 2..=2)?, clock, weekday);
            }
            let weekday = LONG_DAYS.iter().position(|d| *d == day)?;
            let [date, clock, "GMT"] = fields(rest, ' ')? else {
                return None;
            };
            let [d, mon, yy] = fields(date, '-')?;
            let year = full_year(number(yy, 2..=2)?);
            return at(year, mon, number(d, 2..=2)?, clock, weekday);
        }
        // asctime: the day of the month padded with a space.
        let mut f = text.split(' ').filter(|p| !p.is_empty());
        let [Some(day), Some(mon), Some(d), Some(clock), Some(year), None] =
            [(); 6].map(|()| f.next())
        else {
            return None;
        };
        let weekday = DAYS.iter().position(|w| *w == day)?;
        at(number(year, 4..=4)?, mon, number(d, 1..=2)?, clock, weekday)
    }

    /// The decimal digits of `b`, as a number.
    fn digits(b: &[u8]) -> Option<i64> {
        b.iter().try_fold(0, |n, &c| {
            c.is_ascii_digit().then(|| n * 10 + i64::from(c - b'0'))
        })
    }

    fn month(b: &[u8]) -> Option<i64> {
        Some(MONTHS.iter().position(|m| m.as_bytes() == b)? as i64 + 1)
    }

    /// `hh:mm:ss` at fixed places.
    fn clock(b: &[u8]) -> Option<(i64, i64, i64)> {
        if b.len() != 8 || b[2] != b':' || b[5] != b':' {
            return None;
        }
        Some((digits(&b[..2])?, digits(&b[3..5])?, digits(&b[6..])?))
    }

    /// `Sun, 06 Nov 1994 08:49:37 GMT` read at fixed places, if it starts
    /// as one (the day of the week, a comma and a space): what `parse`
    /// finds in it.
    fn fixdate(b: &[u8; 29]) -> Option<Option<SystemTime>> {
        let weekday = DAYS.iter().position(|d| d.as_bytes() == &b[..3])?;
        if &b[3..5] != b", " {
            return None;
        }
        let parsed = (|| {
            let spaced = [7, 11, 16].iter().all(|&i| b[i] == b' ');
            if !spaced || &b[25..] != b" GMT" {
                return None;
            }
            let (year, day) = (digits(&b[12..16])?, digits(&b[5..7])?);
            at_time(year, month(&b[8..11])?, day, clock(&b[17..25])?, weekday)
        })();
        Some(parsed)
    }

    /// `Sunday, 06-Nov-94 08:49:37 GMT` read at fixed places, if it starts
    /// as one (the day of the week in full, a comma and a space): what
    /// `parse` finds in it.
    fn rfc850(b: &[u8]) -> Option<Option<SystemTime>> {
        let comma = b.iter().position(|&c| c == b',')?;
        let weekday = LONG_DAYS.iter().position(|d| d.as_bytes() == &b[..comma])?;
        let rest = b[comma..].strip_prefix(b", ")?;
        let parsed = (|| {
            if rest.len() != 22 || rest[2] != b'-' || rest[6] != b'-' || rest[9] != b' ' {
                return None;
            }
            if &rest[18..] != b" GMT" {
                return None;
            }
            let year = full_year(digits(&rest[7..9])?);
            let (day, clock) = (digits(&rest[..2])?, clock(&rest[10..18])?);
            at_time(year, month(&rest[3..6])?, day, clock, weekday)
        })();
        Some(parsed)
    }

    /// `Sun Nov  6 08:49:37 1994` read at fixed places, if it is laid out
    /// exactly so (other spacing is left to `parse`).
    fn asctime(b: &[u8; 24]) -> Option<Option<SystemTime>> {
        let spaced = [3, 7, 10, 19].iter().all(|&i| b[i] == b' ');
        let weekday = DAYS.iter().position(|d| d.as_bytes() == &b[..3]);
        let (Some(weekday), true) = (weekday, spaced) else {
            return None;
        };
        let day = match b[8] {
            b' ' => digits(&b[9..10]),
            _ => digits(&b[8..10]),
        };
        let month = month(&b[4..7]);
        let (Some(day), Some(month), Some(clock), Some(year)) =
            (day, month, clock(&b[11..19]), digits(&b[20..]))
        else {
            return None;
        };
        Some(at_time(year, month, day, clock, weekday))
    }

    /// IMF-fixdate.
    pub fn format(time: SystemTime) -> String {
        let secs = time
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs() as i64;
        let (d, rest) = (secs.div_euclid(86_400), secs.rem_euclid(86_400));
        let (year, month, day) = civil(d);
        if !(0..10_000).contains(&year) {
            return format!(
                "{}, {day:02} {} {year:04} {:02}:{:02}:{:02} GMT",
                DAYS[(d + 3).rem_euclid(7) as usize],
                MONTHS[(month - 1) as usize],
                rest / 3600,
                rest % 3600 / 60,
                rest % 60
            );
        }
        // Written in place: `Sun, 06 Nov 1994 08:49:37 GMT`.
        let mut out = *b"Ddd, 00 Mmm 0000 00:00:00 GMT";
        out[..3].copy_from_slice(DAYS[(d + 3).rem_euclid(7) as usize].as_bytes());
        out[8..11].copy_from_slice(MONTHS[(month - 1) as usize].as_bytes());
        let digits = |out: &mut [u8], mut n: i64| {
            for o in out.iter_mut().rev() {
                *o = b'0' + (n % 10) as u8;
                n /= 10;
            }
        };
        digits(&mut out[5..7], day);
        digits(&mut out[12..16], year);
        digits(&mut out[17..19], rest / 3600);
        digits(&mut out[20..22], rest % 3600 / 60);
        digits(&mut out[23..25], rest % 60);
        String::from_utf8(out.to_vec()).expect("ASCII")
    }
}

/// File globs: `*`, `?` and `[...]` (`[!...]` negated, ranges) in each
/// path component, `**` for any number of directories. Matches come in
/// sorted order (rule files load in it). Each directory is read once per
/// glob, its names sorted (so the matches mostly are already); components
/// are matched as bytes when ASCII.
pub mod glob {
    use std::collections::HashMap;
    use std::ffi::OsString;
    use std::fs::FileType;
    use std::path::{Component, Path, PathBuf};
    use std::rc::Rc;

    #[derive(Debug, PartialEq, Eq)]
    pub struct Error(pub String);

    impl std::fmt::Display for Error {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            write!(f, "{}", self.0)
        }
    }

    impl std::error::Error for Error {}

    /// `text` with every glob character made literal (`[*]` for `*`).
    pub fn escape(text: &str) -> String {
        let mut out = String::with_capacity(text.len());
        for c in text.chars() {
            match c {
                '*' | '?' | '[' | ']' => {
                    out.push('[');
                    out.push(c);
                    out.push(']');
                }
                c => out.push(c),
            }
        }
        out
    }

    fn special(part: &str) -> bool {
        part.contains(['*', '?', '['])
    }

    /// Whether `name` matches one component's pattern.
    pub fn matches(pattern: &str, name: &str) -> Result<bool, Error> {
        // Bytes are characters when both are ASCII.
        if pattern.is_ascii() && name.is_ascii() {
            return matches_in(pattern.as_bytes(), name.as_bytes());
        }
        let p: Vec<char> = pattern.chars().collect();
        let n: Vec<char> = name.chars().collect();
        matches_in(&p, &n)
    }

    fn matches_in<C: Copy + Ord + From<u8>>(p: &[C], n: &[C]) -> Result<bool, Error> {
        let [star, question, open] = b"*?[".map(C::from);
        // Iterative wildcard matching with backtracking to the last `*`.
        let (mut pi, mut ni) = (0, 0);
        let mut last_star: Option<(usize, usize)> = None;
        while ni < n.len() {
            if let Some(&c) = p.get(pi) {
                if c == star {
                    last_star = Some((pi, ni));
                    pi += 1;
                    continue;
                }
                if c == question {
                    pi += 1;
                    ni += 1;
                    continue;
                }
                if c == open {
                    let (hit, next) = class(p, pi, n[ni])?;
                    if hit {
                        pi = next;
                        ni += 1;
                        continue;
                    }
                } else if c == n[ni] {
                    pi += 1;
                    ni += 1;
                    continue;
                }
            }
            match last_star {
                Some((sp, sn)) => {
                    pi = sp + 1;
                    ni = sn + 1;
                    last_star = Some((sp, sn + 1));
                }
                None => return Ok(false),
            }
        }
        while p.get(pi) == Some(&star) {
            pi += 1;
        }
        Ok(pi == p.len())
    }

    /// A `[...]` class at `start`: whether `c` is in it, and where it ends.
    fn class<C: Copy + Ord + From<u8>>(
        p: &[C],
        start: usize,
        c: C,
    ) -> Result<(bool, usize), Error> {
        let [bang, dash, close] = b"!-]".map(C::from);
        let mut i = start + 1;
        let negated = p.get(i) == Some(&bang);
        if negated {
            i += 1;
        }
        let mut hit = false;
        let mut first = true;
        loop {
            let Some(&x) = p.get(i) else {
                return Err(Error("unclosed `[` in a glob".into()));
            };
            if x == close && !first {
                return Ok((hit != negated, i + 1));
            }
            if p.get(i + 1) == Some(&dash) && p.get(i + 2).is_some_and(|y| *y != close) {
                hit |= (x..=p[i + 2]).contains(&c);
                i += 3;
            } else {
                hit |= x == c;
                i += 1;
            }
            first = false;
        }
    }

    /// The paths matching `pattern`, sorted (unreadable directories are
    /// left out).
    pub fn glob(pattern: &str) -> Result<Vec<PathBuf>, Error> {
        let path = Path::new(pattern);
        let mut listings = Listings::default();
        let mut bases = vec![PathBuf::new()];
        let parts: Vec<Component> = path.components().collect();
        for (i, part) in parts.iter().enumerate() {
            let last = i + 1 == parts.len();
            let text = part.as_os_str().to_string_lossy();
            let mut next = Vec::new();
            match part {
                Component::Normal(_) if text == "**" => {
                    for base in &bases {
                        if !last || base.is_file() {
                            next.push(base.clone());
                        }
                        walk(base, last, &mut listings, &mut next);
                    }
                }
                Component::Normal(_) if special(&text) => {
                    for base in &bases {
                        let Some(entries) = listings.of(base) else {
                            continue;
                        };
                        for (name, _) in entries.iter() {
                            let name = name.to_string_lossy();
                            if matches(&text, &name)? {
                                next.push(base.join(&*name));
                            }
                        }
                    }
                }
                _ => {
                    // A literal component (or a root, a `..`): kept as is;
                    // the last must exist.
                    for base in &bases {
                        let joined = base.join(part.as_os_str());
                        if !last || joined.symlink_metadata().is_ok() {
                            next.push(joined);
                        }
                    }
                }
            }
            bases = next;
        }
        // In `Path` order (component by component), by their bytes with
        // the separator below every other byte: the same order for these
        // paths, built by joining components (no `//` or `.` inside), and
        // much cheaper than comparing components.
        bases.sort_by(|a, b| by_components(bytes(a), bytes(b)));
        bases.dedup_by(|a, b| bytes(a) == bytes(b));
        Ok(bases)
    }

    fn bytes(path: &Path) -> &[u8] {
        path.as_os_str().as_encoded_bytes()
    }

    pub(super) fn by_components(a: &[u8], b: &[u8]) -> std::cmp::Ordering {
        let key = |c: u8| {
            if c == std::path::MAIN_SEPARATOR as u8 {
                0
            } else {
                u16::from(c) + 1
            }
        };
        match a.iter().zip(b).position(|(x, y)| x != y) {
            Some(i) => key(a[i]).cmp(&key(b[i])),
            None => a.len().cmp(&b.len()),
        }
    }

    /// Directories' entries (names in order, with their types if known),
    /// each read once.
    #[derive(Default)]
    struct Listings(HashMap<PathBuf, Option<Listing>>);

    type Listing = Rc<[(OsString, Option<FileType>)]>;

    impl Listings {
        /// `dir`'s entries, unless it cannot be read.
        fn of(&mut self, dir: &Path) -> Option<Listing> {
            let read = || {
                let probe = if dir.as_os_str().is_empty() {
                    Path::new(".")
                } else {
                    dir
                };
                let entries = std::fs::read_dir(probe).ok()?.filter_map(|e| e.ok());
                let mut entries: Vec<_> = entries
                    .map(|e| (e.file_name(), e.file_type().ok()))
                    .collect();
                entries.sort_by(|a, b| a.0.cmp(&b.0));
                Some(entries.into())
            };
            self.0.entry(dir.to_path_buf()).or_insert_with(read).clone()
        }
    }

    /// The paths under `dir`, depth first in name order (so sorted), that
    /// `**` stands for: the directories, and links (maybe to some); or,
    /// `last`, the files (links followed).
    fn walk(dir: &Path, last: bool, listings: &mut Listings, out: &mut Vec<PathBuf>) {
        let Some(entries) = listings.of(dir) else {
            return;
        };
        for (name, kind) in entries.iter() {
            let Some(kind) = kind else {
                continue;
            };
            if kind.is_dir() {
                let path = dir.join(name);
                walk(&path, last, listings, out);
                if !last {
                    out.push(path);
                }
            } else if (last && kind.is_file()) || kind.is_symlink() {
                let path = dir.join(name);
                if !last || kind.is_file() || path.is_file() {
                    out.push(path);
                }
            }
        }
    }
}

/// A fast, non-cryptographic random number generator (wyrand), one per
/// thread, seeded from the operating system's randomness. For jitter,
/// sampling and test names; never for secrets (those come from the system
/// directly).
pub mod rand {
    use std::cell::Cell;
    use std::ops::{Bound, RangeBounds};

    thread_local! {
        static STATE: Cell<u64> = Cell::new(seed());
    }

    /// The standard library's hasher keys come from the operating system.
    fn seed() -> u64 {
        use std::hash::{BuildHasher, Hasher};
        let mut h = std::collections::hash_map::RandomState::new().build_hasher();
        h.write_u64(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos() as u64,
        );
        h.finish()
    }

    #[inline]
    fn next() -> u64 {
        STATE.with(|s| {
            let x = s.get().wrapping_add(0xa076_1d64_78bd_642f);
            s.set(x);
            let t = u128::from(x) * u128::from(x ^ 0xe703_7ed1_a0b4_28db);
            (t as u64) ^ (t >> 64) as u64
        })
    }

    /// Uniform below `n` (Lemire's method, without bias).
    #[inline]
    fn below(n: u64) -> u64 {
        let mut m = u128::from(next()) * u128::from(n);
        if (m as u64) < n {
            let threshold = n.wrapping_neg() % n;
            while (m as u64) < threshold {
                m = u128::from(next()) * u128::from(n);
            }
        }
        (m >> 64) as u64
    }

    /// `below` on 32 bits (a narrower multiplication).
    #[inline]
    fn below_u32(n: u32) -> u32 {
        let mut m = u64::from(next() as u32) * u64::from(n);
        if (m as u32) < n {
            let threshold = n.wrapping_neg() % n;
            while (m as u32) < threshold {
                m = u64::from(next() as u32) * u64::from(n);
            }
        }
        (m >> 32) as u32
    }

    /// Uniform in a range of each type, through `below` of a width.
    macro_rules! ranges {
        ($($t:ident: $below:ident as $wide:ty;)*) => {$(
            #[inline]
            pub fn $t(range: impl RangeBounds<$t>) -> $t {
                let low = match range.start_bound() {
                    Bound::Included(&l) => l,
                    Bound::Excluded(&l) => l.checked_add(1).expect("an empty range"),
                    Bound::Unbounded => $t::MIN,
                };
                let high = match range.end_bound() {
                    Bound::Included(&h) => h,
                    Bound::Excluded(&h) => h.checked_sub(1).expect("an empty range"),
                    Bound::Unbounded => $t::MAX,
                };
                assert!(low <= high, "an empty range");
                match (high - low).checked_add(1) {
                    // The whole type.
                    None => next() as $t,
                    Some(n) => low + $below(n as $wide) as $t,
                }
            }
        )*};
    }

    ranges! {
        u64: below as u64;
        u32: below_u32 as u32;
        u8: below_u32 as u32;
        usize: below as u64;
    }

    /// Uniform in [0, 1).
    #[inline]
    pub fn f64() -> f64 {
        (next() >> 11) as f64 * (1.0 / (1u64 << 53) as f64)
    }
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, UNIX_EPOCH};

    use super::*;

    #[test]
    fn http_dates_in_all_three_forms() {
        let t = UNIX_EPOCH + Duration::from_secs(784_111_777);
        for text in [
            "Sun, 06 Nov 1994 08:49:37 GMT",
            "Sunday, 06-Nov-94 08:49:37 GMT",
            "Sun Nov  6 08:49:37 1994",
        ] {
            assert_eq!(httpdate::parse(text), Some(t), "{text}");
        }
        assert_eq!(httpdate::format(t), "Sun, 06 Nov 1994 08:49:37 GMT");
        // Two-digit years: this century unless more than 50 years ahead.
        let now: i64 = httpdate::format(std::time::SystemTime::now())[12..16]
            .parse()
            .unwrap();
        assert_eq!(httpdate::full_year(now % 100), now);
        assert_eq!(httpdate::full_year((now + 50) % 100), now + 50);
        assert_eq!(httpdate::full_year((now + 51) % 100), now - 49);
        assert_eq!(httpdate::full_year((now + 99) % 100), now - 1);
        let leap = httpdate::parse("Tue, 29 Feb 2000 00:00:00 GMT").unwrap();
        assert_eq!(httpdate::format(leap), "Tue, 29 Feb 2000 00:00:00 GMT");
        for bad in [
            "Mon, 06 Nov 1994 08:49:37 GMT", // the wrong day of the week
            "Sun, 6 Nov 1994 08:49:37 GMT",
            "Sun, 06 Nov 1994 08:49:37 UTC",
            "Sun, 31 Nov 1994 08:49:37 GMT",
            "Mon, 29 Feb 2100 00:00:00 GMT",
            "Sun, 06 Nov 1994 24:00:00 GMT",
            "Sun, 06 Foo 1994 08:49:37 GMT",
            "0",
            "",
        ] {
            assert_eq!(httpdate::parse(bad), None, "{bad}");
        }
        // Round trips over a few decades.
        for secs in (0..2_000_000_000u64).step_by(86_399_993) {
            let t = UNIX_EPOCH + Duration::from_secs(secs);
            assert_eq!(httpdate::parse(&httpdate::format(t)), Some(t));
        }
    }

    #[test]
    fn globs_match_components() {
        let m = |p: &str, n: &str| glob::matches(p, n).unwrap();
        assert!(m("*.conf", "REQUEST-901.conf"));
        assert!(m("*.conf", ".hidden.conf"));
        assert!(!m("*.conf", "x.conf.bak"));
        assert!(m("a?c", "abc") && !m("a?c", "ac"));
        assert!(m("[ab]x", "bx") && !m("[!ab]x", "bx") && m("[a-c]*", "cat"));
        assert!(m("[]]", "]") && m("*a*b*", "xxaxxbxx") && !m("*a*b", "ba"));
        assert!(glob::matches("[a", "a").is_err());
        assert_eq!(glob::escape("dir[1]/a*b?"), "dir[[]1[]]/a[*]b[?]");
        assert!(m(&glob::escape("x[1]*"), "x[1]*") && !m(&glob::escape("x*"), "xy"));

        let dir = std::env::temp_dir().join(format!("wafi-glob-{}", rand::u64(..)));
        for f in [
            "rules/b.conf",
            "rules/a.conf",
            "rules/c.data",
            "rules/sub/d.conf",
            "x[1]/e.conf",
        ] {
            let p = dir.join(f);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(p, "").unwrap();
        }
        let names = |pattern: &str| -> Vec<String> {
            glob::glob(&dir.join(pattern).to_string_lossy())
                .unwrap()
                .iter()
                .map(|p| p.strip_prefix(&dir).unwrap().to_string_lossy().into_owned())
                .collect()
        };
        assert_eq!(names("rules/*.conf"), ["rules/a.conf", "rules/b.conf"]);
        assert_eq!(
            names("rules/**/*.conf"),
            ["rules/a.conf", "rules/b.conf", "rules/sub/d.conf"]
        );
        assert_eq!(names("r*/c.data"), ["rules/c.data"]);
        assert_eq!(names("rules/none.conf"), Vec::<String>::new());
        assert_eq!(names("rules/a.conf"), ["rules/a.conf"]);
        assert_eq!(
            names(&format!("{}/*.conf", glob::escape("x[1]"))),
            ["x[1]/e.conf"]
        );
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// Paths joined from components order by bytes (the separator lowest)
    /// as `Path` orders them.
    #[test]
    fn glob_orders_paths_as_path_does() {
        let parts = ["a", "a.b", "a-b", "ab", "b", "..", "é", "A", "a b"];
        let path = || {
            let mut p = std::path::PathBuf::from(if crate::rand::u8(..2) == 0 { "/" } else { "" });
            for _ in 0..crate::rand::usize(1..4) {
                p.push(parts[crate::rand::usize(..parts.len())]);
            }
            p
        };
        for _ in 0..20_000 {
            let (a, b) = (path(), path());
            let bytes = |p: &std::path::PathBuf| p.as_os_str().as_encoded_bytes().to_vec();
            assert_eq!(
                glob::by_components(&bytes(&a), &bytes(&b)),
                a.cmp(&b),
                "{a:?} {b:?}"
            );
        }
    }

    #[test]
    fn random_numbers_stay_in_range_and_spread() {
        let mut seen = [0u32; 10];
        for _ in 0..100_000 {
            seen[rand::usize(..10)] += 1;
            assert!((5..=7).contains(&rand::u64(5..=7)));
            assert!(rand::u32(3..4) == 3);
            let f = rand::f64();
            assert!((0.0..1.0).contains(&f));
        }
        // Each of ten values about 10,000 times.
        assert!(
            seen.iter().all(|&n| (9_000..11_000).contains(&n)),
            "{seen:?}"
        );
        assert_ne!(rand::u64(..), rand::u64(..));
        let other = std::thread::spawn(|| rand::u64(..)).join().unwrap();
        assert_ne!(other, rand::u64(..));
    }
}
