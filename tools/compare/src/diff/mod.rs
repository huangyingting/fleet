//! The comparisons the differential tests and the differential fuzz
//! targets (fuzz/) both make: one input, ours against the replaced
//! crate, `Err` describing a difference that is not one of the
//! deliberate ones.

pub mod codec;
pub mod httpdate;
pub mod json;
pub mod unicode;
pub mod yaml;
