//! Operator trait definition.

/// Result of operator execution.
#[derive(Debug, Clone, Default)]
pub struct OperatorResult {
    /// Whether the operator matched.
    pub matched: bool,
    /// Captured groups from regex.
    pub captures: Vec<String>,
    /// The matched value.
    pub matched_value: Option<String>,
}

impl OperatorResult {
    /// Create a result indicating no match.
    pub fn no_match() -> Self {
        Self {
            matched: false,
            captures: Vec::new(),
            matched_value: None,
        }
    }

    /// Create a result indicating a match.
    pub fn matched(value: String) -> Self {
        Self {
            matched: true,
            captures: Vec::new(),
            matched_value: Some(value),
        }
    }

    /// Create a result with captures.
    pub fn matched_with_captures(value: String, captures: Vec<String>) -> Self {
        Self {
            matched: true,
            captures,
            matched_value: Some(value),
        }
    }
}

/// Trait for all operators.
pub trait Operator: Send + Sync {
    /// Execute the operator against a value.
    fn execute(&self, value: &str) -> OperatorResult;

    /// Execute within a rule. A positive result in a negated rule is
    /// discarded, so operators can omit its match text and capture groups.
    fn execute_for_rule(&self, value: &str, _negated: bool) -> OperatorResult {
        self.execute(value)
    }

    /// [`execute_for_rule`](Self::execute_for_rule) on a value whose bytes
    /// have `profile` (worked out once for a value many rules test). An
    /// operator that checks the value before its real work reads the answer
    /// from the profile; the default ignores it.
    fn execute_profiled(
        &self,
        value: &str,
        negated: bool,
        _profile: &crate::bytes::Profile,
    ) -> OperatorResult {
        self.execute_for_rule(value, negated)
    }

    /// Whether the operator cannot match a value whose bytes have
    /// `profile`, as [`execute_profiled`](Self::execute_profiled) would find
    /// first. `false` promises nothing.
    fn rules_out_profile(&self, _profile: &crate::bytes::Profile) -> bool {
        false
    }

    /// Whether the operator cannot match a value with these bytes, as it
    /// holds none of its [`required_literals`](Self::required_literals).
    /// `false` promises nothing.
    fn rules_out_bytes(&self, _bytes: &[u8]) -> bool {
        false
    }

    /// Strings, in lower case, one of which any value the operator matches
    /// holds, ASCII case ignored; `None` when there are none to name.
    fn required_literals(&self) -> Option<&[Box<[u8]>]> {
        None
    }

    /// Lower bounds on match length for three ASCII alphabets. The first allows
    /// letters, digits and `-./:_`, the second adds only dots to letters and digits,
    /// and the third allows only letters and digits.
    /// `usize::MAX` denotes an impossible match within that alphabet.
    fn minimum_match_widths(&self) -> Option<(usize, usize, usize)> {
        None
    }

    /// Get the operator name.
    fn name(&self) -> &'static str;

    /// Whether this operator supports capture groups.
    fn supports_capture(&self) -> bool {
        false
    }

    /// The operator as `@rbl`, which the engine runs with its resolver.
    fn as_rbl(&self) -> Option<&super::network::RblOperator> {
        None
    }

    /// The operator as `@restpath`, which the engine runs itself: it stores
    /// into the transaction.
    fn as_rest_path(&self) -> Option<&super::restpath::RestPathOperator> {
        None
    }
}
