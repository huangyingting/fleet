//! Variable system for ModSecurity.
//!
//! This module handles variable resolution and collection management.

mod budget;
mod collection;
mod json;
mod key_regex;
mod multipart;
mod request;
mod resolver;
mod response;
mod tx;
pub mod uploads;

pub use collection::{Collection, HashMapCollection, MutableCollection};
pub use key_regex::KeyRegex;
pub use multipart::{parse as parse_multipart, Multipart, MultipartFlags, Part};
pub use request::{BodyLimits, RequestData};
pub(crate) use resolver::since_epoch;
pub use resolver::{
    PersistentVars, ResolvedName, ResolvedValue, RuleContext, TransactionVars, VariableResolver,
    MODSEC_BUILD,
};
pub use response::ResponseData;
pub use tx::TxCollection;
pub(crate) use tx::CAPTURE_KEYS;
