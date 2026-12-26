//! The budget of argument bytes the JSON and XML body processors may build
//! from a body (libmodsecurity v3.0.19's `ArgumentBudget`,
//! `src/request_body_processor/argument_budget.h`).
//!
//! Both processors name every argument after the path of its parents, so
//! each leaf repeats the keys (or element names) of all its ancestors: a
//! 54 KB body with a 30 KB key over 4096 leaves builds 120 MB of names, and
//! every rule on `ARGS` reads all of them. The budget is max(8 × body size,
//! 64 KiB) bytes over the name and value of every argument added; going over
//! it stops the parse and is a body processor error (`REQBODY_ERROR`).
//! Ordinary documents, an array of a few hundred numbers under a short key
//! included, stay well below it.

/// Arguments may take this many times the body's size.
const FACTOR: usize = 8;
/// ...and at least this many bytes.
const FLOOR: usize = 64 * 1024;

#[derive(Debug, Clone)]
pub(super) struct ArgumentBudget {
    body: usize,
    used: usize,
    exceeded: bool,
}

impl ArgumentBudget {
    /// The budget for a body of `body` bytes.
    pub(super) fn new(body: usize) -> Self {
        ArgumentBudget {
            body,
            used: 0,
            exceeded: false,
        }
    }

    fn limit(&self) -> usize {
        self.body.saturating_mul(FACTOR).max(FLOOR)
    }

    /// Count an argument of a `name` and a `value` this long. False (and
    /// nothing counted) if it does not fit; once one has not, none does.
    pub(super) fn charge(&mut self, name: usize, value: usize) -> bool {
        if self.exceeded {
            return false;
        }
        let available = self.limit() - self.used;
        if name > available || value > available - name {
            self.exceeded = true;
            return false;
        }
        self.used += name + value;
        true
    }

    /// Whether a charge did not fit.
    pub(super) fn exceeded(&self) -> bool {
        self.exceeded
    }

    /// v3.0.19's message.
    pub(super) fn message(&self) -> String {
        format!(
            "Argument names and values exceed the limit of {} bytes for a {} byte request body",
            self.limit(),
            self.body
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_limit_is_eight_times_the_body_and_at_least_64_kib() {
        let mut small = ArgumentBudget::new(100);
        assert!(small.charge(65_000, 536));
        assert!(!small.charge(0, 1));
        assert!(small.exceeded());
        assert_eq!(
            small.message(),
            "Argument names and values exceed the limit of 65536 bytes for a 100 byte request body"
        );
        let mut large = ArgumentBudget::new(10_000);
        assert!(large.charge(40_000, 40_000));
        assert!(!large.charge(1, 0));
        // Once over, nothing more fits
        assert!(!large.charge(0, 0));
    }
}
