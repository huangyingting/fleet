//! `@validateSchema` with a JSON Schema (Coraza's): the operand names a
//! `.json` schema file (beside the rule file, as `@pmFromFile`'s), compiled
//! when the rules load (`wafi_common::json_schema`: drafts 4 to 2020-12, the
//! last the default, `$ref`s to other files resolved then, never fetched
//! over the network). A value matches when it is not a JSON document the
//! schema accepts: not JSON, a repeated member name (backends disagree on
//! which one counts), nesting past the reader's limit, or a violation. An
//! empty value does not match (no body).
//!
//! v3's `@validateSchema` takes an XML Schema instead; that is not
//! implemented (the operator does not match, as before).

use std::path::Path;

use wafi_common::json_schema::{file_loader, Validator, Value};

use super::traits::{Operator, OperatorResult};
use crate::error::{Error, Result};

/// The `@validateSchema` operator with a JSON Schema.
pub struct JsonSchemaOperator {
    validator: Validator,
}

impl JsonSchemaOperator {
    /// Whether `operand` names a JSON Schema (a `.json` file), which this
    /// operator takes.
    pub fn takes(operand: &str) -> bool {
        Path::new(operand.trim())
            .extension()
            .is_some_and(|e| e.eq_ignore_ascii_case("json"))
    }

    /// The operator of the schema in the file `operand` (resolved beside
    /// the rule file).
    pub fn new(operand: &str) -> Result<Self> {
        let path = Path::new(operand.trim());
        let error =
            |why: String| Error::parse(format!("@validateSchema {}: {why}", path.display()), "");
        let text = std::fs::read_to_string(path).map_err(|e| error(e.to_string()))?;
        let absolute = std::path::absolute(path).map_err(|e| error(e.to_string()))?;
        // A URI: the bytes that would end or escape its path written %XX.
        let mut base = String::from("file://");
        for c in absolute.to_string_lossy().chars() {
            match c {
                '%' | ' ' | '#' | '?' => base.push_str(&format!("%{:02X}", c as u32)),
                c => base.push(c),
            }
        }
        let validator = Validator::from_text(&text, &base, &file_loader)
            .map_err(|e| error(format!("{e:#}")))?;
        Ok(Self { validator })
    }
}

impl Operator for JsonSchemaOperator {
    fn execute(&self, value: &str) -> OperatorResult {
        if value.is_empty() {
            return OperatorResult::no_match();
        }
        let bytes = crate::bytes::request_bytes(value);
        let valid = Value::parse_bytes_unique(&bytes)
            .is_ok_and(|document| self.validator.is_valid(&document));
        OperatorResult {
            matched: !valid,
            ..OperatorResult::default()
        }
    }

    fn name(&self) -> &'static str {
        "validateSchema"
    }
}
