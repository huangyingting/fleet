//! Transaction engine for ModSecurity rule processing.

pub mod body;
pub mod chain;
pub mod control;
pub mod dns;
pub mod intervention;
mod literals;
mod operand_macro;
pub mod persistent;
pub mod phase;
mod plan;
pub mod ruleset;
pub mod scoring;
pub mod transaction;
mod values;

pub use control::{CtlDirective, TransactionControls};
pub use intervention::{Intervention, RuleMessage};
pub use ruleset::{CompiledRuleset, Rules};
pub use transaction::{SetVarChange, SetVarEffect, Transaction};

use crate::error::Result;
use std::sync::Arc;

/// Main ModSecurity engine.
pub struct ModSecurity {
    /// Compiled ruleset.
    ruleset: Arc<CompiledRuleset>,
    /// Default block status code.
    default_status: u16,
    /// The persistent collections (IP, SESSION, ...), shared by every
    /// transaction of this engine.
    collections: Arc<persistent::CollectionStore>,
}

impl ModSecurity {
    /// Create a new ModSecurity instance with the given ruleset.
    pub fn new(ruleset: CompiledRuleset) -> Self {
        let collections = match ruleset.collection_timeout() {
            Some(seconds) => {
                persistent::CollectionStore::new(100_000, std::time::Duration::from_secs(seconds))
            }
            None => persistent::CollectionStore::default(),
        };
        Self {
            ruleset: Arc::new(ruleset),
            default_status: 403,
            collections: Arc::new(collections),
        }
    }

    /// The persistent collections, to hand to the engine that replaces this
    /// one when rules reload ([`ModSecurity::with_collections`]).
    pub fn collections(&self) -> &Arc<persistent::CollectionStore> {
        &self.collections
    }

    /// Answer `@rbl` with `resolver` (`engine::dns`); without one, `@rbl`
    /// matches nothing. Set once: a second resolver is ignored.
    pub fn with_dns_resolver(self, resolver: Arc<dyn dns::DnsResolver>) -> Self {
        let _ = self.ruleset.dns.set(resolver);
        self
    }

    /// Keep the persistent collections in `store` (another engine's, so a
    /// rule reload does not reset counters).
    pub fn with_collections(mut self, store: Arc<persistent::CollectionStore>) -> Self {
        self.collections = store;
        self
    }

    /// Load rules from a file.
    pub fn from_file(path: &str) -> Result<Self> {
        let ruleset = CompiledRuleset::from_file(path)?;
        Ok(Self::new(ruleset))
    }

    /// Load rules from a string.
    pub fn from_string(rules: &str) -> Result<Self> {
        let ruleset = CompiledRuleset::from_string(rules)?;
        Ok(Self::new(ruleset))
    }

    /// Set the default block status code.
    pub fn set_default_status(&mut self, status: u16) {
        self.default_status = status;
    }

    /// Create a new transaction for processing a request.
    pub fn new_transaction(&self) -> Transaction {
        let mut tx = Transaction::new(Arc::clone(&self.ruleset), self.default_status);
        tx.set_collection_store(Arc::clone(&self.collections));
        tx
    }

    /// Get the ruleset.
    pub fn ruleset(&self) -> &CompiledRuleset {
        &self.ruleset
    }

    /// Get the number of rules.
    pub fn rule_count(&self) -> usize {
        self.ruleset.rule_count()
    }
}

impl std::fmt::Debug for ModSecurity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ModSecurity")
            .field("rule_count", &self.ruleset.rule_count())
            .field("default_status", &self.default_status)
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_modsec_from_string() {
        let rules = r#"
            SecRule REQUEST_URI "@contains /admin" "id:1,phase:1,deny"
        "#;
        let modsec = ModSecurity::from_string(rules).unwrap();
        assert_eq!(modsec.rule_count(), 1);
    }

    #[test]
    fn test_new_transaction() {
        let rules = r#"
            SecRule REQUEST_URI "@contains /admin" "id:1,phase:1,deny"
        "#;
        let modsec = ModSecurity::from_string(rules).unwrap();
        let _tx = modsec.new_transaction();
    }
}
