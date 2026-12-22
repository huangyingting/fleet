use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use clap::Parser;
use fleet_controller::actuator::ActuatorClient;
use fleet_controller::config::Config;
use fleet_controller::persist::Persisted;
use fleet_controller::runtime::ControlLoop;
use fleet_controller::{Shared, server};

#[derive(Parser)]
#[command(about = "Fleet capacity controller")]
struct Cli {
    #[arg(long, default_value = "/etc/fleet/controller.toml")]
    config: PathBuf,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    fleet_common::util::init_logging();
    let cli = Cli::parse();
    let config = Config::load(&cli.config)?;

    // A new epoch fences actuators against any older controller instance.
    let mut persisted = Persisted::load(&config.state_file)?;
    persisted.epoch += 1;
    persisted.save(&config.state_file)?;
    tracing::info!(
        epoch = persisted.epoch,
        nodes = config.nodes.len(),
        "controller starting"
    );

    let actuators = config
        .actuators
        .iter()
        .map(|a| {
            let key = fleet_common::util::read_secret(&a.key_file)?;
            Ok(Arc::new(ActuatorClient::new(
                a.name.clone(),
                a.url.clone(),
                key,
            )?))
        })
        .collect::<anyhow::Result<Vec<_>>>()?;
    let gateway_token = fleet_common::util::read_secret(&config.gateway_admin_token_file)?;
    let state_path = config.state_file.clone();
    let agent_listen = config.agent_listen;
    let admin_listen = config.admin_listen;
    let shared = Arc::new(Shared::new(config));

    let agent = tokio::net::TcpListener::bind(agent_listen).await?;
    let agent_app = server::agent_router(shared.clone());
    tokio::spawn(async move {
        if let Err(e) = axum::serve(
            agent,
            agent_app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await
        {
            tracing::error!(error = %e, "agent listener failed");
        }
    });
    let admin = tokio::net::TcpListener::bind(admin_listen).await?;
    let admin_app = server::admin_router(shared.clone());
    tokio::spawn(async move {
        if let Err(e) = axum::serve(admin, admin_app).await {
            tracing::error!(error = %e, "admin listener failed");
        }
    });
    tracing::info!(%agent_listen, %admin_listen, "controller listening");

    let control = ControlLoop::new(shared, actuators, gateway_token, state_path, persisted)?;
    control.spawn_pollers();
    tokio::select! {
        _ = control.run() => {}
        _ = tokio::signal::ctrl_c() => {}
        _ = async {
            let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).unwrap();
            term.recv().await
        } => {}
    }
    tracing::info!("controller stopped");
    Ok(())
}
