use std::path::PathBuf;

use clap::{Parser, Subcommand};
use fleet_gateway::config::Config;
use fleet_gateway::keys::{KeyFile, KeyStore, new_key};
use fleet_gateway::{App, admin_router, public_router};

// musl's allocator is slow under concurrency; static builds use mimalloc.
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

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
    /// Validate a configuration (files, secrets, WAF rules) without serving.
    Check {
        #[arg(long, default_value = "/etc/fleet/gateway.toml")]
        config: PathBuf,
    },
    /// Print the version.
    Version,
    /// Manage the OWASP Core Rule Set.
    Waf {
        #[command(subcommand)]
        action: WafAction,
    },
    /// The prompt-injection model.
    Guard {
        #[command(subcommand)]
        action: GuardAction,
    },
    /// The XDP packet filter (a separate, privileged process).
    Xdp {
        #[command(subcommand)]
        action: XdpAction,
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
enum XdpAction {
    /// Attach the filter to `[xdp] interface` and keep it in step with the
    /// gateway's bans until stopped (needs CAP_BPF and CAP_NET_ADMIN).
    Run {
        #[arg(long, default_value = "/etc/fleet/gateway.toml")]
        config: PathBuf,
    },
    /// Counters of the running filter.
    Status,
}

#[derive(Subcommand)]
enum GuardAction {
    /// Download protectai/deberta-v3-base-prompt-injection-v2 (pinned
    /// revision, every file verified by SHA-256).
    FetchModel {
        #[arg(long, default_value = "/var/lib/fleet/models/prompt-injection")]
        dir: PathBuf,
    },
    /// Score text read from stdin (one text per line, or the whole input
    /// with --whole): injection probability, tokens and time.
    Score {
        #[arg(long, default_value = "/var/lib/fleet/models/prompt-injection")]
        dir: PathBuf,
        #[arg(long, default_value_t = 2)]
        threads: usize,
        /// f16, f32 or int8.
        #[arg(long, default_value = "f16")]
        precision: String,
        #[arg(long)]
        whole: bool,
    },
}

#[derive(Subcommand)]
enum WafAction {
    /// Download a CRS release, verify and test it, switch to it and reload
    /// the running gateway (rolled back if the reload fails).
    UpdateCrs {
        /// "latest" or a version such as 4.32.0.
        #[arg(long, default_value = "latest")]
        version: String,
        #[arg(long, default_value = "/usr/share/fleet/coreruleset")]
        dir: PathBuf,
        #[arg(long, default_value = "/etc/fleet/gateway.toml")]
        config: PathBuf,
        /// Expected SHA-256 of the release tarball (default: GitHub's digest).
        #[arg(long)]
        sha256: Option<String>,
        /// Install from a downloaded coreruleset-<v>-minimal.tar.gz.
        #[arg(long)]
        file: Option<PathBuf>,
        /// Install without reloading the running gateway.
        #[arg(long)]
        no_reload: bool,
    },
    /// Switch back to the CRS version used before the last update.
    Rollback {
        #[arg(long, default_value = "/usr/share/fleet/coreruleset")]
        dir: PathBuf,
        #[arg(long, default_value = "/etc/fleet/gateway.toml")]
        config: PathBuf,
        #[arg(long)]
        no_reload: bool,
    },
    /// Print the installed CRS version.
    Version {
        #[arg(long, default_value = "/usr/share/fleet/coreruleset")]
        dir: PathBuf,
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
        Command::Check { config } => check(config),
        Command::Version => {
            println!("fleet-gateway {}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        Command::Keys { file, action } => keys(file, action),
        Command::Waf { action } => waf(action).await,
        Command::Guard { action } => guard(action).await,
        Command::Xdp { action } => xdp(action).await,
    }
}

#[cfg(target_os = "linux")]
async fn xdp(action: XdpAction) -> anyhow::Result<()> {
    match action {
        XdpAction::Run { config } => {
            fleet_common::util::init_logging();
            fleet_gateway::xdp::run(&Config::load(&config)?).await
        }
        XdpAction::Status => {
            for (name, value) in fleet_gateway::xdp::status()? {
                println!("{name:12} {value}");
            }
            Ok(())
        }
    }
}

#[cfg(not(target_os = "linux"))]
async fn xdp(_action: XdpAction) -> anyhow::Result<()> {
    anyhow::bail!("XDP needs Linux")
}

async fn guard(action: GuardAction) -> anyhow::Result<()> {
    use fleet_gateway::security::llm::injection_model::fetch_model;
    match action {
        GuardAction::FetchModel { dir } => {
            fetch_model(&dir, std::env::var("FLEET_MODEL_MIRROR").ok().as_deref()).await?;
            println!("model ready in {}", dir.display());
        }
        GuardAction::Score {
            dir,
            threads,
            precision,
            whole,
        } => {
            let options = fleet_guard::Options {
                threads,
                precision: precision.parse()?,
                ..Default::default()
            };
            let classifier = fleet_guard::Classifier::load(&dir, "INJECTION", options)?;
            let texts: Vec<String> = if whole {
                vec![std::io::read_to_string(std::io::stdin())?]
            } else {
                std::io::stdin().lines().collect::<Result<_, _>>()?
            };
            for text in texts {
                let started = std::time::Instant::now();
                let score = classifier.score(&text)?;
                println!(
                    "{:.4}\t{} tokens\t{} window(s)\t{:.0} ms\t{}",
                    score.probability,
                    score.tokens,
                    score.windows,
                    started.elapsed().as_secs_f64() * 1000.0,
                    text.chars().take(60).collect::<String>().replace('\n', " ")
                );
            }
        }
    }
    Ok(())
}

async fn waf(action: WafAction) -> anyhow::Result<()> {
    use fleet_gateway::crs;
    let message = match action {
        WafAction::UpdateCrs {
            version,
            dir,
            config,
            sha256,
            file,
            no_reload,
        } => {
            crs::update(&crs::UpdateOptions {
                version,
                dir,
                config,
                sha256,
                file,
                api: std::env::var("FLEET_CRS_RELEASES_API").ok(),
                reload: !no_reload,
            })
            .await?
        }
        WafAction::Rollback {
            dir,
            config,
            no_reload,
        } => crs::rollback(&dir, &config, !no_reload).await?,
        WafAction::Version { dir } => crs::installed_version(&dir)
            .ok_or_else(|| anyhow::anyhow!("no CRS in {}", dir.display()))?,
    };
    println!("{message}");
    Ok(())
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

fn check(path: PathBuf) -> anyhow::Result<()> {
    use fleet_gateway::config::{SiteKind, Tls};
    let config = Config::load(&path)?;
    fleet_common::util::read_secret(&config.admin_token_file)?;
    if let Some(file) = &config.backend_api_key_file {
        fleet_common::util::read_secret(file)?;
    }
    let keys = KeyFile::read(&config.keys_file)?;
    fleet_gateway::routing::Router::from_config(&config)?;
    let (policy, waf) = fleet_gateway::security::Security::check(&config)?;
    if let Some(xdp) = &config.xdp {
        for name in &xdp.deny_ip_sets {
            anyhow::ensure!(
                policy.ip_sets.contains_key(name),
                "xdp.deny_ip_sets: the security policy has no ip_set {name}"
            );
        }
        println!(
            "xdp: {} ({:?}; {} SYN/s per source, burst {}; drops bans{})",
            xdp.interface,
            xdp.mode,
            xdp.syn_per_second,
            xdp.syn_burst,
            xdp.deny_ip_sets
                .iter()
                .map(|n| format!(", {n}"))
                .collect::<String>()
        );
    }
    match &config.tls {
        None => println!("tls: off (plain HTTP on {})", config.listen),
        Some(Tls::Files {
            cert_file,
            key_file,
        }) => {
            fleet_gateway::edge::check_certificate_files(cert_file, key_file)?;
            println!("tls: certificate files {}", cert_file.display());
        }
        Some(Tls::Acme {
            domains,
            directory_url,
            ..
        }) => {
            let groups = fleet_gateway::edge::acme_domain_groups(&config, domains);
            anyhow::ensure!(
                !groups.is_empty(),
                "ACME needs [tls] domains or sites with hosts"
            );
            let ca = directory_url.as_deref().unwrap_or("Let's Encrypt");
            for group in groups {
                println!("tls: automatic certificate ({ca}) for {}", group.join(", "));
            }
        }
    }
    if config.sites.is_empty() {
        println!("site: * -> LLM API");
    }
    for site in &config.sites {
        let hosts = if site.hosts.is_empty() {
            "*".to_string()
        } else {
            site.hosts.join(", ")
        };
        match site.kind {
            SiteKind::Llm => println!("site: {hosts} -> LLM API"),
            SiteKind::Proxy => {
                let routes = site.routes.len() + usize::from(!site.upstreams.is_empty());
                println!("site: {hosts} -> reverse proxy ({routes} route(s))");
            }
        }
    }
    match &waf {
        Some(w) => {
            let version = config
                .waf
                .iter()
                .flat_map(|c| &c.rules)
                .filter_map(|p| p.parent()?.parent())
                .find_map(fleet_gateway::crs::installed_version)
                .unwrap_or_else(|| "unknown version".into());
            println!("waf: {} (OWASP CRS {version})", w.mode.as_str())
        }
        None => println!("waf: off"),
    }
    if let Some(path) = &config.security.policy_file {
        println!(
            "security policy: {} ({} rule(s){}{})",
            path.display(),
            policy.rules.len(),
            if policy.uses_geo() { ", geo" } else { "" },
            if policy.auto_ban.is_some() {
                ", auto-ban"
            } else {
                ""
            }
        );
    }
    if let Some(redis) = &config.security.redis {
        if let Some(file) = &redis.password_file {
            fleet_common::util::read_secret(file)?;
        }
        println!(
            "shared state: {} (rate limits and bans shared between instances)",
            redis.url.split('@').next_back().unwrap_or(&redis.url)
        );
    }
    if let Some(model) = policy.llm.as_ref().and_then(|l| l.injection_model()) {
        println!(
            "prompt-injection model: {} ({}, threshold {}, {}, {} thread(s), batches of up to {}{})",
            model.config.model_dir.display(),
            model.config.action.as_str(),
            model.config.threshold,
            model.config.precision,
            model.config.threads,
            model.config.max_batch,
            if model.config.latin_only {
                ", Latin-script texts"
            } else {
                ""
            }
        );
    }
    if !config.edge.trusted_proxies.is_empty() {
        println!(
            "trusted proxies: {} (client address from {})",
            config.edge.trusted_proxies.join(", "),
            config.edge.client_ip_header
        );
    }
    if let Some(entra) = &config.entra {
        println!(
            "entra: tenants {}; audiences {}",
            entra.tenants.join(", "),
            entra.audiences.join(", ")
        );
    }
    for o in &config.oauth {
        let tokens = match (&o.issuer, &o.introspection) {
            (Some(issuer), Some(i)) => format!("JWTs from {issuer}, opaque tokens via {}", i.url),
            (Some(issuer), None) => format!("JWTs from {issuer}"),
            (None, Some(i)) => format!("opaque tokens via {}", i.url),
            (None, None) => String::new(),
        };
        println!(
            "oauth {}: {tokens}; audiences {}",
            o.name,
            o.audiences.join(", ")
        );
    }
    for route in &config.models {
        println!(
            "model: {} ({} target(s), {:?})",
            route.name,
            route.targets.len(),
            route.strategy
        );
    }
    println!(
        "api keys: {} enabled",
        keys.keys.iter().filter(|k| k.enabled).count()
    );
    println!("configuration OK");
    Ok(())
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

    // SIGHUP: reload the security policy and WAF rules.
    let reload_app = app.clone();
    tokio::spawn(async move {
        let Ok(mut hup) = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup())
        else {
            return;
        };
        while hup.recv().await.is_some() {
            tracing::info!("SIGHUP: reloading the security policy and WAF rules");
            let _ = reload_app.security.reload(true).await;
        }
    });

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
