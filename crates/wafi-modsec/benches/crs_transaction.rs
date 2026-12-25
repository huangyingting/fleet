//! Full OWASP CRS per-transaction time and allocations for the gateway's four
//! profiling requests: see crs_transaction/workload.rs.
//!
//! ```sh
//! cargo bench -p wafi-modsec --bench crs_transaction
//! ```

#[path = "crs_transaction/common.rs"]
mod common;
#[path = "crs_transaction/workload.rs"]
mod workload;

use wafi_modsec as engine;

#[global_allocator]
static ALLOCATOR: common::Counting<std::alloc::System> = common::Counting(std::alloc::System);

fn main() {
    common::drive(&[("", &workload::Bench::new())]);
}
