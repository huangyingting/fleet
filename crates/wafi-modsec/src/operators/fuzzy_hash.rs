//! `@fuzzyHash`: ModSecurity v3's ssdeep operator
//! (`operators/fuzzy_hash.cc`). The operand is a file of ssdeep digests
//! (one a line, as `ssdeep` lists them, `digest,"file name"`; other lines
//! compare as nothing) and, after the last blank, a threshold. A value
//! matches when its digest ([`wafi_common::ssdeep`]) scores at least the
//! threshold against one of them.

use wafi_common::ssdeep;

use super::traits::{Operator, OperatorResult};
use crate::error::{Error, Result};

/// The `@fuzzyHash` operator.
pub struct FuzzyHashOperator {
    digests: Vec<String>,
    threshold: i64,
}

impl FuzzyHashOperator {
    /// The operator of `operand`: `<file> <threshold>`, the file resolved
    /// beside the rule file.
    pub fn new(operand: &str) -> Result<Self> {
        let operand = operand.trim();
        let Some((file, threshold)) = operand.rsplit_once(' ') else {
            return Err(Error::parse(
                "Please use @fuzzyHash with filename and value",
                "",
            ));
        };
        let threshold: i64 = threshold
            .trim()
            .parse()
            .map_err(|_| Error::parse(format!("Expecting a digit, got: {threshold}"), ""))?;
        let text = std::fs::read(file.trim())
            .map_err(|e| Error::parse(format!("Failed to open file: {operand}. {e}"), ""))?;
        let digests = String::from_utf8_lossy(&text)
            .lines()
            .map(str::to_owned)
            .collect();
        Ok(Self { digests, threshold })
    }
}

impl Operator for FuzzyHashOperator {
    fn execute(&self, value: &str) -> OperatorResult {
        let bytes = crate::bytes::request_bytes(value);
        let Some(digest) = ssdeep::hash(&bytes) else {
            return OperatorResult::no_match();
        };
        let matched = self.digests.iter().any(|known| {
            let score = ssdeep::compare(known, &digest).map_or(-1, i64::from);
            score >= self.threshold
        });
        OperatorResult {
            matched,
            ..OperatorResult::default()
        }
    }

    fn name(&self) -> &'static str {
        "fuzzyHash"
    }
}
