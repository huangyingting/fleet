//! Operator parsing for SecRule.
//!
//! Optimized with perfect hash function for O(1) operator name lookup.

use crate::error::{Error, Result};

/// An operator specification in a SecRule.
#[derive(Debug, Clone)]
pub struct OperatorSpec {
    /// Whether the operator is negated (! prefix).
    pub negated: bool,
    /// The operator name.
    pub name: OperatorName,
    /// The operator argument.
    pub argument: String,
}

impl OperatorSpec {
    /// Whether the operand has `%{...}` macros to expand per transaction. A
    /// dataset operator's operand is the dataset's entries, taken as
    /// written (Coraza expands nothing in them).
    pub fn expands_macros(&self) -> bool {
        !matches!(
            self.name,
            OperatorName::PmFromDataset | OperatorName::IpMatchFromDataset
        ) && self.argument.contains("%{")
    }
}

/// Operator names supported by ModSecurity.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OperatorName {
    // Pattern matching
    /// Regular expression match.
    Rx,
    /// Every match of a regular expression (`@rxGlobal`, v3): all the
    /// matches' groups are the captures.
    RxGlobal,
    /// Phrase match (Aho-Corasick).
    Pm,
    /// Phrase match from file.
    PmFromFile,
    /// Phrase match (alias).
    Pmf,
    /// Phrase match against a `SecDataset` list (Coraza).
    PmFromDataset,
    /// A path template whose placeholders fill `ARGS_PATH` (Coraza).
    RestPath,

    // String comparison
    /// String equals.
    StreQ,
    /// Contains substring.
    Contains,
    /// Contains word.
    ContainsWord,
    /// Begins with.
    BeginsWith,
    /// Ends with.
    EndsWith,
    /// Within list.
    Within,
    /// String match (single pattern, case-insensitive).
    StrMatch,

    // Numeric comparison
    /// Equal.
    Eq,
    /// Not equal.
    Ne,
    /// Greater than.
    Gt,
    /// Greater than or equal.
    Ge,
    /// Less than.
    Lt,
    /// Less than or equal.
    Le,

    // Detection
    /// Detect SQL injection.
    DetectSqli,
    /// Detect XSS.
    DetectXss,

    // Validation
    /// Validate URL encoding.
    ValidateUrlEncoding,
    /// Validate UTF-8 encoding.
    ValidateUtf8Encoding,
    /// Validate byte range.
    ValidateByteRange,
    /// Validate hash.
    ValidateHash,
    /// Validate DTD.
    ValidateDtd,
    /// Validate schema.
    ValidateSchema,

    // Verification
    /// Verify credit card.
    VerifyCc,
    /// Verify SSN.
    VerifySsn,
    /// Verify CPF (Brazilian ID).
    VerifyCpf,
    /// Austrian social insurance number (`@verifySVNR`, v3).
    VerifySvnr,
    /// A national identity number, Chile's or the US's (`@validateNid`,
    /// Coraza).
    ValidateNid,

    // Network
    /// IP address match.
    IpMatch,
    /// IP address match from file.
    IpMatchFromFile,
    /// IP address match (alias).
    IpMatchF,
    /// IP address match against a `SecDataset` list (Coraza).
    IpMatchFromDataset,
    /// RBL lookup.
    Rbl,
    /// Geo lookup.
    GeoLookup,
    /// GSB lookup.
    GsbLookup,

    // File operations
    /// Inspect file.
    InspectFile,

    // Fuzzy matching
    /// Fuzzy hash.
    FuzzyHash,

    // Special
    /// No match (always false).
    NoMatch,
    /// Unconditional match (always true).
    UnconditionalMatch,
    /// Rsub (regex substitution).
    Rsub,
}

/// The operator a (lower-case) name stands for.
fn operator_named(name: &str) -> Option<OperatorName> {
    match name {
        "rx" => Some(OperatorName::Rx),
        "rxglobal" => Some(OperatorName::RxGlobal),
        "pm" => Some(OperatorName::Pm),
        "pmfromfile" => Some(OperatorName::PmFromFile),
        "pmf" => Some(OperatorName::Pmf),
        "pmfromdataset" => Some(OperatorName::PmFromDataset),
        "restpath" => Some(OperatorName::RestPath),
        "streq" => Some(OperatorName::StreQ),
        "contains" => Some(OperatorName::Contains),
        "containsword" => Some(OperatorName::ContainsWord),
        "beginswith" => Some(OperatorName::BeginsWith),
        "endswith" => Some(OperatorName::EndsWith),
        "within" => Some(OperatorName::Within),
        "strmatch" => Some(OperatorName::StrMatch),
        "eq" => Some(OperatorName::Eq),
        "ne" => Some(OperatorName::Ne),
        "gt" => Some(OperatorName::Gt),
        "ge" => Some(OperatorName::Ge),
        "lt" => Some(OperatorName::Lt),
        "le" => Some(OperatorName::Le),
        "detectsqli" => Some(OperatorName::DetectSqli),
        "detectxss" => Some(OperatorName::DetectXss),
        "validateurlencoding" => Some(OperatorName::ValidateUrlEncoding),
        "validateutf8encoding" => Some(OperatorName::ValidateUtf8Encoding),
        "validatebyterange" => Some(OperatorName::ValidateByteRange),
        "validatehash" => Some(OperatorName::ValidateHash),
        "validatedtd" => Some(OperatorName::ValidateDtd),
        "validateschema" => Some(OperatorName::ValidateSchema),
        "verifycc" => Some(OperatorName::VerifyCc),
        "verifyssn" => Some(OperatorName::VerifySsn),
        "verifycpf" => Some(OperatorName::VerifyCpf),
        "verifysvnr" => Some(OperatorName::VerifySvnr),
        "validatenid" => Some(OperatorName::ValidateNid),
        "ipmatch" => Some(OperatorName::IpMatch),
        "ipmatchfromfile" => Some(OperatorName::IpMatchFromFile),
        "ipmatchf" => Some(OperatorName::IpMatchF),
        "ipmatchfromdataset" => Some(OperatorName::IpMatchFromDataset),
        "rbl" => Some(OperatorName::Rbl),
        "geolookup" => Some(OperatorName::GeoLookup),
        "gsblookup" => Some(OperatorName::GsbLookup),
        "inspectfile" => Some(OperatorName::InspectFile),
        "fuzzyhash" => Some(OperatorName::FuzzyHash),
        "nomatch" => Some(OperatorName::NoMatch),
        "unconditionalmatch" => Some(OperatorName::UnconditionalMatch),
        "rsub" => Some(OperatorName::Rsub),
        _ => None,
    }
}

impl OperatorName {
    /// Parse an operator name from a string (O(1) lookup).
    // Not `std::str::FromStr`: an unrecognised SecLang token is a plain
    // `None` here, not a parse error with a payload, and callers branch on
    // that. Implementing the trait would force an error type nobody uses.
    #[allow(clippy::should_implement_trait)]
    #[inline]
    pub fn from_str(s: &str) -> Option<Self> {
        // Fast path: check if already lowercase ASCII
        if s.bytes().all(|b| b.is_ascii_lowercase()) {
            return operator_named(s);
        }
        // Slow path: need to lowercase
        let mut buf = [0u8; 32];
        let len = s.len().min(32);
        for (i, b) in s.bytes().take(len).enumerate() {
            buf[i] = b.to_ascii_lowercase();
        }
        let lower = std::str::from_utf8(&buf[..len]).ok()?;
        operator_named(lower)
    }

    /// Check if this operator requires an argument.
    #[inline]
    pub fn requires_argument(&self) -> bool {
        !matches!(
            self,
            Self::DetectSqli
                | Self::DetectXss
                | Self::ValidateUrlEncoding
                | Self::ValidateUtf8Encoding
                | Self::NoMatch
                | Self::UnconditionalMatch
                | Self::GeoLookup
        )
    }

    /// Whether this operator converts its argument to an integer (`@eq`,
    /// `@gt`, `@ge`, `@lt`, `@le`), so that an empty argument reads as 0.
    #[inline]
    pub fn reads_argument_as_integer(&self) -> bool {
        matches!(self, Self::Eq | Self::Gt | Self::Ge | Self::Lt | Self::Le)
    }
}

/// Parse an operator specification from a string.
#[inline]
pub fn parse_operator(input: &str) -> Result<OperatorSpec> {
    let input = input.trim();
    let bytes = input.as_bytes();

    // Check for negation
    let (negated, input) = if bytes.first() == Some(&b'!') {
        (true, input[1..].trim_start())
    } else {
        (false, input)
    };

    // Check for @ prefix
    if let Some(rest) = input.strip_prefix('@') {
        // Find the operator name and argument
        // Find the end of the operator name (first space or end)
        let space_pos = rest.bytes().position(|b| b.is_ascii_whitespace());
        let (name_str, argument) = match space_pos {
            Some(pos) => (&rest[..pos], rest[pos..].trim_start().to_string()),
            None => (rest, String::new()),
        };

        let name = OperatorName::from_str(name_str).ok_or_else(|| Error::UnknownOperator {
            name: name_str.to_string(),
        })?;

        Ok(OperatorSpec {
            negated,
            name,
            argument,
        })
    } else {
        // Default to @rx (regex) operator
        Ok(OperatorSpec {
            negated,
            name: OperatorName::Rx,
            argument: input.to_string(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_rx_operator() {
        let op = parse_operator("@rx ^admin").unwrap();
        assert_eq!(op.name, OperatorName::Rx);
        assert_eq!(op.argument, "^admin");
        assert!(!op.negated);
    }

    #[test]
    fn test_parse_implicit_rx() {
        let op = parse_operator("^admin").unwrap();
        assert_eq!(op.name, OperatorName::Rx);
        assert_eq!(op.argument, "^admin");
    }

    #[test]
    fn test_parse_negated_operator() {
        let op = parse_operator("!@rx ^admin").unwrap();
        assert_eq!(op.name, OperatorName::Rx);
        assert!(op.negated);
    }

    #[test]
    fn test_parse_contains() {
        let op = parse_operator("@contains /admin").unwrap();
        assert_eq!(op.name, OperatorName::Contains);
        assert_eq!(op.argument, "/admin");
    }

    #[test]
    fn test_parse_detectsqli() {
        let op = parse_operator("@detectSQLi").unwrap();
        assert_eq!(op.name, OperatorName::DetectSqli);
        assert!(op.argument.is_empty());
    }

    #[test]
    fn test_parse_pm() {
        let op = parse_operator("@pm admin root user").unwrap();
        assert_eq!(op.name, OperatorName::Pm);
        assert_eq!(op.argument, "admin root user");
    }

    #[test]
    fn test_operator_lookup_case_insensitive() {
        assert_eq!(OperatorName::from_str("rx"), Some(OperatorName::Rx));
        assert_eq!(OperatorName::from_str("RX"), Some(OperatorName::Rx));
        assert_eq!(OperatorName::from_str("Rx"), Some(OperatorName::Rx));
        assert_eq!(
            OperatorName::from_str("detectSQLi"),
            Some(OperatorName::DetectSqli)
        );
        assert_eq!(
            OperatorName::from_str("DETECTSQLI"),
            Some(OperatorName::DetectSqli)
        );
    }
}
