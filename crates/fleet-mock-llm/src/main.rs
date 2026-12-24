use clap::Parser;
use fleet_mock_llm::{AppState, Args, router};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    fleet_common::util::init_logging();
    let args = Args::parse();
    let api_key = match &args.api_key_file {
        Some(path) => Some(fleet_common::util::read_secret(path)?),
        None => None,
    };
    let listen = args.listen;
    let state = AppState::new(args, api_key);
    let listener = tokio::net::TcpListener::bind(listen).await?;
    tracing::info!(%listen, "mock LLM listening");
    axum::serve(listener, router(state)).await?;
    Ok(())
}
