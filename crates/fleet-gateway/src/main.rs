use std::path::PathBuf;

use clap::{Parser, Subcommand};
use fleet_gateway::config::Config;
use fleet_gateway::keys::{KeyFile, KeyStore, new_key};
use fleet_gateway::{App, admin_router, public_router};

#[derive(Parser)]
#[command(about = "Fleet OpenAI-compatible gateway")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Run the gateway.
    Serve {
        #[arg(long, default_value = "/etc/fleet/gateway.toml")]
        config: PathBuf,
    },
    /// Manage API keys in the keys file (the running gateway reloads it).
    Keys {
        #[arg(long, default_value = "/var/lib/fleet/gateway/keys.json")]
        file: PathBuf,
        #[command(subcommand)]
        action: KeyAction,
    },
}

#[derive(Subcommand)]
enum KeyAction {
    /// Create a key and print its secret once.
    Create {
        #[arg(long)]
        name: String,
        #[arg(long, default_value_t = 600)]
        rpm: u32,
        #[arg(long, default_value_t = 1_000_000)]
        tpm: u64,
        #[arg(long, default_value_t = 32)]
        max_concurrency: u32,
        /// Comma-separated model allow-list; omit for all models.
        #[arg(long, value_delimiter = ',')]
        models: Option<Vec<String>>,
    },
    List,
    Revoke {
        id: String,
    },
    Enable {
        id: String,
    },
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Command::Serve { config } => serve(config).await,
        Command::Keys { file, action } => keys(file, action),
    }
}

fn keys(file: PathBuf, action: KeyAction) -> anyhow::Result<()> {
    let mut keys = KeyFile::read(&file)?;
    match action {
        KeyAction::Create {
            name,
            rpm,
            tpm,
            max_concurrency,
            models,
        } => {
            let (entry, secret) = new_key(&name, rpm, tpm, max_concurrency, models);
            println!(
                "id:     {}\nsecret: {secret}\n(the secret is not stored and cannot be shown again)",
                entry.id
            );
            keys.keys.push(entry);
        }
        KeyAction::List => {
            for k in &keys.keys {
                println!(
                    "{}\t{}\tenabled={}\trpm={}\ttpm={}\tconcurrency={}\tmodels={}",
                    k.id,
                    k.name,
                    k.enabled,
                    k.rpm,
                    k.tpm,
                    k.max_concurrency,
                    k.models
                        .as_ref()
                        .map(|m| m.join(","))
                        .unwrap_or_else(|| "*".into())
                );
            }
            return Ok(());
        }
        KeyAction::Revoke { id } | KeyAction::Enable { id }
            if !keys.keys.iter().any(|k| k.id == id) =>
        {
            anyhow::bail!("no key with id {id}");
        }
        KeyAction::Revoke { id } => keys
            .keys
            .iter_mut()
            .filter(|k| k.id == id)
            .for_each(|k| k.enabled = false),
        KeyAction::Enable { id } => keys
            .keys
            .iter_mut()
            .filter(|k| k.id == id)
            .for_each(|k| k.enabled = true),
    }
    keys.write(&file)
}

async fn serve(path: PathBuf) -> anyhow::Result<()> {
    fleet_common::util::init_logging();
    let config = Config::load(&path)?;
    let keys = KeyStore::open(config.keys_file.clone())?;
    keys.spawn_watcher();
    let admin_token = fleet_common::util::read_secret(&config.admin_token_file)?;
    let backend_key = config
        .backend_api_key_file
        .as_deref()
        .map(fleet_common::util::read_secret)
        .transpose()?;
    let app = App::new(config.clone(), keys, backend_key, admin_token)?;
    app.spawn_maintenance();

    let admin = tokio::net::TcpListener::bind(config.admin_listen).await?;
    tracing::info!(listen = %config.listen, admin = %config.admin_listen, "gateway started");
    let admin_app = admin_router(app.clone());
    let admin_task = tokio::spawn(async move {
        axum::serve(admin, admin_app.into_make_service())
            .with_graceful_shutdown(shutdown())
            .await
    });

    if let Some(redirect) = config.http_redirect_listen {
        let https_port = config.listen.port();
        tokio::spawn(async move {
            if let Err(e) = fleet_gateway::edge::serve_redirect(redirect, https_port).await {
                tracing::error!(error = %format!("{e:#}"), "HTTP redirect listener failed");
            }
        });
    }

    let handle = axum_server::Handle::new();
    let drain = handle.clone();
    tokio::spawn(async move {
        shutdown().await;
        // Let in-flight generations finish before the process exits.
        drain.graceful_shutdown(Some(std::time::Duration::from_secs(60)));
    });
    fleet_gateway::edge::serve_public(app.clone(), public_router(app), handle).await?;
    admin_task.await??;
    Ok(())
}

async fn shutdown() {
    let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        .expect("signal handler");
    tokio::select! {
        _ = term.recv() => {}
        _ = tokio::signal::ctrl_c() => {}
    }
    tracing::info!("shutting down; draining in-flight requests");
}
