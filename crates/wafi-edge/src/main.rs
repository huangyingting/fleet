//! WaFi Edge: the gateway core as a reverse proxy and WAF (sites, TLS with
//! automatic certificates, edge protection, XDP), with authentication and
//! proxy-wasm plugins; no LLM API.

// musl's allocator is slow under concurrency; static builds use mimalloc.
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

fn main() -> anyhow::Result<()> {
    wafi_core::cli::main(wafi_core::ext::Product {
        name: "wafi-edge",
        about: "WaFi Edge: reverse proxy and WAF",
        modules: vec![&wafi_auth::MODULE, &wafi_wasm::MODULE],
        default_kind: wafi_core::config::SiteKind::PROXY,
        implicit_site: false,
    })
}
