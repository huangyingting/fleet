//! Operator implementations for ModSecurity.

pub(crate) mod comparison;
mod detection;
mod fuzzy_hash;
mod geo;
mod inspect_file;
mod network;
mod pattern;
pub(crate) mod requirements;
pub(crate) mod restpath;
mod schema;
pub(crate) use requirements::{is_dotted, is_token};
mod traits;
mod validation;
mod verify;

pub use crate::bytes::Profile;
pub use comparison::{BeginsWithOperator, ContainsOperator, EndsWithOperator, StreqOperator};
pub use comparison::{EqOperator, GeOperator, GtOperator, LeOperator, LtOperator};
pub use detection::{DetectSqliOperator, DetectXssOperator};
pub(crate) use geo::geo_lookup;
pub use network::{IpMatchOperator, RblOperator};
pub use pattern::{PmOperator, RxOperator};
pub use traits::{Operator, OperatorResult};
pub use validation::{ValidateUrlEncodingOperator, ValidateUtf8EncodingOperator};
pub use verify::{VerifyCcOperator, VerifyCpfOperator, VerifySsnOperator};

use crate::error::Result;
use crate::parser::{OperatorName, OperatorSpec};
use std::sync::Arc;

/// Type alias for a compiled operator.
pub type CompiledOperator = dyn Operator;

/// Create an operator from a name and argument string.
/// This is a convenience function for testing and benchmarking.
pub fn create_operator(name: OperatorName, argument: &str) -> Result<Arc<dyn Operator>> {
    let spec = OperatorSpec {
        negated: false,
        name,
        argument: argument.to_string(),
    };
    compile_operator(&spec)
}

/// Create a compiled operator from a specification.
pub fn compile_operator(spec: &OperatorSpec) -> Result<Arc<dyn Operator>> {
    let name = &spec.name;
    let argument = &spec.argument;
    match name {
        OperatorName::Rx => Ok(Arc::new(RxOperator::new(argument)?)),
        OperatorName::RxGlobal => Ok(Arc::new(pattern::RxGlobalOperator::new(argument)?)),
        OperatorName::Pm => Ok(Arc::new(PmOperator::new(argument)?)),
        OperatorName::PmFromFile | OperatorName::Pmf => {
            Ok(Arc::new(PmOperator::from_file(argument)?))
        }
        // The parser made the operand the dataset's entries, a line each.
        OperatorName::PmFromDataset => Ok(Arc::new(PmOperator::from_dataset(argument)?)),
        OperatorName::IpMatchFromDataset => Ok(Arc::new(
            IpMatchOperator::new(&argument.replace('\n', ","))?.negated(spec.negated),
        )),
        OperatorName::Contains => Ok(Arc::new(ContainsOperator::new(argument))),
        OperatorName::BeginsWith => Ok(Arc::new(BeginsWithOperator::new(argument))),
        OperatorName::EndsWith => Ok(Arc::new(EndsWithOperator::new(argument))),
        OperatorName::StreQ => Ok(Arc::new(StreqOperator::new(argument))),
        OperatorName::Eq => Ok(Arc::new(EqOperator::new(argument))),
        OperatorName::Gt => Ok(Arc::new(GtOperator::new(argument))),
        OperatorName::Lt => Ok(Arc::new(LtOperator::new(argument))),
        OperatorName::Ge => Ok(Arc::new(GeOperator::new(argument))),
        OperatorName::Le => Ok(Arc::new(LeOperator::new(argument))),
        OperatorName::DetectSqli => Ok(Arc::new(DetectSqliOperator)),
        OperatorName::DetectXss => Ok(Arc::new(DetectXssOperator)),
        OperatorName::ValidateUrlEncoding => Ok(Arc::new(ValidateUrlEncodingOperator)),
        OperatorName::ValidateUtf8Encoding => Ok(Arc::new(ValidateUtf8EncodingOperator)),
        OperatorName::IpMatch => Ok(Arc::new(
            IpMatchOperator::new(argument)?.negated(spec.negated),
        )),
        OperatorName::IpMatchFromFile | OperatorName::IpMatchF => Ok(Arc::new(
            IpMatchOperator::from_file(argument)?.negated(spec.negated),
        )),
        OperatorName::NoMatch => Ok(Arc::new(NoMatchOperator)),
        OperatorName::UnconditionalMatch => Ok(Arc::new(UnconditionalMatchOperator)),
        OperatorName::ValidateByteRange => {
            Ok(Arc::new(ValidateByteRangeOperator::try_new(argument)?))
        }
        OperatorName::VerifyCc => Ok(Arc::new(VerifyCcOperator::new(argument)?)),
        OperatorName::VerifySsn => Ok(Arc::new(VerifySsnOperator::new(argument)?)),
        OperatorName::VerifyCpf => Ok(Arc::new(VerifyCpfOperator::new(argument)?)),
        OperatorName::VerifySvnr => Ok(Arc::new(verify::VerifySvnrOperator::new(argument)?)),
        OperatorName::RestPath => Ok(Arc::new(restpath::RestPathOperator::new(argument)?)),
        OperatorName::ValidateNid => Ok(Arc::new(verify::ValidateNidOperator::new(argument)?)),
        // Placeholder operators - acknowledge but don't match
        OperatorName::ValidateSchema if schema::JsonSchemaOperator::takes(argument) => {
            Ok(Arc::new(schema::JsonSchemaOperator::new(argument)?))
        }
        // v3's XML Schema and DTD validation is not implemented, nor
        // `@validateHash` (neither v3 nor Coraza has it): such a rule never
        // matches, which is said when it loads rather than passed over.
        OperatorName::ValidateHash | OperatorName::ValidateDtd | OperatorName::ValidateSchema => {
            tracing::warn!(
                operator = ?spec.name,
                argument = %argument,
                "operator not implemented: this rule never matches"
            );
            Ok(Arc::new(NoMatchOperator))
        }
        OperatorName::Rbl => Ok(Arc::new(RblOperator::new(argument))),
        // The engine runs @geoLookup (it fills GEO).
        OperatorName::GeoLookup => Ok(Arc::new(NoMatchOperator)),
        OperatorName::InspectFile => {
            Ok(Arc::new(inspect_file::InspectFileOperator::new(argument)?))
        }
        OperatorName::FuzzyHash => Ok(Arc::new(fuzzy_hash::FuzzyHashOperator::new(argument)?)),
        // Not implemented, as in v3.
        OperatorName::Rsub | OperatorName::GsbLookup => {
            tracing::warn!(
                operator = ?spec.name,
                argument = %argument,
                "operator not implemented: this rule never matches"
            );
            Ok(Arc::new(NoMatchOperator))
        }
        OperatorName::ContainsWord => Ok(Arc::new(comparison::ContainsWordOperator::new(argument))),
        OperatorName::Within => Ok(Arc::new(WithinOperator::new(argument))),
        OperatorName::StrMatch => Ok(Arc::new(ContainsOperator::new(argument))),
        OperatorName::Ne => Ok(Arc::new(NeOperator::new(argument))),
    }
}

/// Operator that never matches.
pub struct NoMatchOperator;

impl Operator for NoMatchOperator {
    fn execute(&self, _value: &str) -> OperatorResult {
        OperatorResult::no_match()
    }

    fn name(&self) -> &'static str {
        "noMatch"
    }
}

/// Operator that always matches.
pub struct UnconditionalMatchOperator;

impl Operator for UnconditionalMatchOperator {
    fn execute(&self, value: &str) -> OperatorResult {
        OperatorResult::matched(value.to_string())
    }

    fn name(&self) -> &'static str {
        "unconditionalMatch"
    }
}

/// Validates that all bytes are within specified ranges.
pub struct ValidateByteRangeOperator {
    ranges: Vec<(u8, u8)>,
    /// The bytes of `ranges`.
    allowed: crate::bytes::ByteSet,
}

/// A `@validateByteRange` entry ModSecurity v3 rejects, with v3's reason.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct InvalidByteRange {
    /// The entry as written between commas.
    pub entry: String,
    /// Why v3 rejects it, in the words of `ValidateByteRange::getRange`.
    pub reason: String,
}

impl ValidateByteRangeOperator {
    /// Create a byte range validator, skipping every entry ModSecurity v3
    /// rejects.
    pub fn new(spec: &str) -> Self {
        Self::parse(spec).0
    }

    /// Create a byte range validator, or fail at the first entry ModSecurity
    /// v3 rejects, as v3 fails the rule (`ValidateByteRange::init`).
    pub fn try_new(spec: &str) -> Result<Self> {
        match Self::parse(spec) {
            (operator, invalid) if invalid.is_empty() => Ok(operator),
            (_, invalid) => Err(crate::error::Error::Config {
                message: format!(
                    "invalid @validateByteRange entry '{}': {}",
                    invalid[0].entry, invalid[0].reason
                ),
            }),
        }
    }

    /// Read a comma-separated list such as `9,10,13,32-126` as ModSecurity
    /// v3 reads it (`ValidateByteRange::getRange` and `init`,
    /// src/operators/validate_byte_range.cc): an entry is a byte or two
    /// joined by the first `-`, each read with `std::stoi`. The validator
    /// checks the entries v3 accepts; the others are returned.
    pub(crate) fn parse(spec: &str) -> (Self, Vec<InvalidByteRange>) {
        let mut ranges = Vec::new();
        let mut invalid = Vec::new();
        for entry in spec.split(',') {
            match byte_range(entry) {
                Ok(range) => ranges.push(range),
                Err(reason) => invalid.push(InvalidByteRange {
                    entry: entry.to_string(),
                    reason,
                }),
            }
        }
        let mut allowed: crate::bytes::ByteSet = [0; 4];
        for &(start, end) in &ranges {
            for byte in start..=end {
                allowed[usize::from(byte >> 6)] |= 1 << (byte & 63);
            }
        }
        (Self { ranges, allowed }, invalid)
    }
}

/// One entry of a `@validateByteRange` list, or v3's reason for rejecting it.
fn byte_range(entry: &str) -> std::result::Result<(u8, u8), String> {
    let number = |text: &str| {
        stoi(text).ok_or_else(|| format!("Not able to convert '{text}' into a number"))
    };
    let Some((start, end)) = entry.split_once('-') else {
        let byte = number(entry)?;
        let byte = u8::try_from(byte).map_err(|_| format!("Invalid byte value: {byte}"))?;
        return Ok((byte, byte));
    };
    let (start, end) = (number(start)?, number(end)?);
    let start = u8::try_from(start).map_err(|_| format!("Invalid range start value: {start}"))?;
    let end = u8::try_from(end).map_err(|_| format!("Invalid range end value: {end}"))?;
    if start > end {
        return Err(format!("Invalid range: {start}-{end}"));
    }
    Ok((start, end))
}

/// The number `std::stoi` reads: after leading white space, an optional sign
/// and at least one decimal digit; whatever follows the digits is ignored.
/// `None` where `stoi` throws, for no digit or a value outside `int`.
pub(crate) fn stoi(text: &str) -> Option<i32> {
    let text = text.trim_start_matches([' ', '\t', '\n', '\x0b', '\x0c', '\r']);
    let digits_from = usize::from(text.starts_with(['+', '-']));
    let digits = text[digits_from..]
        .bytes()
        .take_while(u8::is_ascii_digit)
        .count();
    if digits == 0 {
        return None;
    }
    text[..digits_from + digits].parse().ok()
}

impl Operator for ValidateByteRangeOperator {
    fn execute(&self, value: &str) -> OperatorResult {
        // Check if all bytes are within the allowed ranges. A byte that was
        // not UTF-8 is judged as itself, not as its stand-in (crate::bytes).
        for &byte in crate::bytes::request_bytes(value).iter() {
            let valid = self
                .ranges
                .iter()
                .any(|(start, end)| byte >= *start && byte <= *end);
            if !valid {
                // Invalid byte found - this is a match (rule should trigger)
                return OperatorResult::matched(format!("invalid byte: {}", byte));
            }
        }
        OperatorResult::no_match()
    }

    fn rules_out_profile(&self, profile: &crate::bytes::Profile) -> bool {
        // Every byte allowed: nothing to report.
        profile.within(&self.allowed)
    }

    fn name(&self) -> &'static str {
        "validateByteRange"
    }
}

/// `@within`: whether `value` occurs anywhere in `list`, as ModSecurity v3's
/// `Within::evaluate` (`src/operators/within.cc`) finds it with
/// `std::string::find`. An empty value always matches.
fn within(list: &str, value: &str) -> OperatorResult {
    if list.contains(value) {
        OperatorResult::matched(value.to_owned())
    } else {
        OperatorResult::no_match()
    }
}

/// A dynamic `@within` whose list is already held by the transaction.
pub(crate) struct WithinList<'a> {
    list: &'a str,
}

impl<'a> WithinList<'a> {
    pub(crate) fn new(list: &'a str) -> Self {
        Self { list }
    }
}

impl Operator for WithinList<'_> {
    fn execute(&self, value: &str) -> OperatorResult {
        within(self.list, value)
    }

    fn name(&self) -> &'static str {
        "within"
    }
}

/// Within operator - checks if value occurs in a list.
pub struct WithinOperator {
    list: String,
}

impl WithinOperator {
    /// Create a new within operator.
    pub fn new(list: &str) -> Self {
        Self {
            list: list.to_owned(),
        }
    }
}

impl Operator for WithinOperator {
    fn execute(&self, value: &str) -> OperatorResult {
        within(&self.list, value)
    }

    fn name(&self) -> &'static str {
        "within"
    }
}

/// Not equal operator.
pub struct NeOperator {
    expected: String,
}

impl NeOperator {
    /// Create a new not-equal operator.
    pub fn new(expected: &str) -> Self {
        Self {
            expected: expected.to_string(),
        }
    }
}

impl Operator for NeOperator {
    fn execute(&self, value: &str) -> OperatorResult {
        // Try numeric comparison first
        if let (Ok(a), Ok(b)) = (value.parse::<i64>(), self.expected.parse::<i64>()) {
            if a != b {
                return OperatorResult::matched(value.to_string());
            }
        } else if value != self.expected {
            // String comparison
            return OperatorResult::matched(value.to_string());
        }
        OperatorResult::no_match()
    }

    fn name(&self) -> &'static str {
        "ne"
    }
}
