// musl's allocator is slow under concurrency; static builds use mimalloc.
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

fn main() -> anyhow::Result<()> {
    wafi_core::cli::main(wafi_gateway::product())
}
