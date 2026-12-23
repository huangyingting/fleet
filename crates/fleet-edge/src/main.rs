//! Fleet edge: the gateway core as a reverse proxy and WAF (sites, TLS with
//! automatic certificates, edge protection, XDP), with authentication and
//! proxy-wasm plugins; no LLM API.

// musl's allocator is slow under concurrency; static builds use mimalloc.
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

fn main() -> anyhow::Result<()> {
    fleet_core::cli::main(fleet_core::ext::Product {
        name: "fleet-edge",
        about: "Fleet edge: reverse proxy and WAF",
        modules: vec![&fleet_auth::MODULE, &fleet_wasm::MODULE],
        default_kind: fleet_core::config::SiteKind::PROXY,
        implicit_site: false,
    })
}
