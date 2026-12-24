//! The command line every product shares: `serve`, `check`, `reload`,
//! `waf`, `xdp`, `version`, plus the commands of its modules (`keys`,
//! `guard`, ...).

use std::path::PathBuf;

use clap::{CommandFactory, FromArgMatches, Parser, Subcommand};

use crate::config::{Config, Tls};
use crate::ext::{self, Gateway, Product};
use crate::{App, admin_router, public_router};

#[derive(Parser)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Run the gateway.
    Serve {
        #[arg(long, default_value = "/etc/wafi/gateway.toml")]
        config: PathBuf,
    },
    /// Validate a configuration (files, secrets, WAF rules) without serving.
    Check {
        #[arg(long, default_value = "/etc/wafi/gateway.toml")]
        config: PathBuf,
    },
    /// Check the configuration, then have the running gateway (`--pid`)
    /// hand over to a new process with it, without dropping connections.
    Reload {
        #[arg(long, default_value = "/etc/wafi/gateway.toml")]
        config: PathBuf,
        #[arg(long)]
        pid: i32,
    },
    /// Print the version and the modules included.
    Version,
    /// Manage the OWASP Core Rule Set.
    Waf {
        #[command(subcommand)]
        action: WafAction,
    },
    /// The XDP packet filter (a separate, privileged process).
    Xdp {
        #[command(subcommand)]
        action: XdpAction,
    },
    /// Proof of origin (`origin_auth`): check a header value as an origin
    /// would, or make one.
    Origin {
        #[command(subcommand)]
        action: OriginAction,
    },
}

#[derive(Subcommand)]
enum OriginAction {
    /// Check an `X-WaFi-Origin` value; exit status 1 when it does not
    /// prove the request came through WaFi.
    Verify {
        #[arg(long)]
        secret_file: PathBuf,
        /// The secret before a rotation (accepted too).
        #[arg(long)]
        previous_secret_file: Option<PathBuf>,
        /// The header's value (`t=...,sig=...`).
        #[arg(long)]
        value: String,
        #[arg(long, default_value = "GET")]
        method: String,
        /// The Host the origin received.
        #[arg(long)]
        host: String,
        /// The path and query the origin received.
        #[arg(long)]
        path: String,
        #[arg(long, default_value_t = 300)]
        max_age: u64,
    },
    /// Make a value (to test an origin's check).
    Sign {
        #[arg(long)]
        secret_file: PathBuf,
        #[arg(long, default_value = "GET")]
        method: String,
        #[arg(long)]
        host: String,
        #[arg(long)]
        path: String,
        /// Unix seconds (default: now).
        #[arg(long)]
        time: Option<u64>,
    },
}

#[derive(Subcommand)]
enum XdpAction {
    /// Attach the filter to `[xdp] interface` and keep it in step with the
    /// gateway's bans until stopped (needs CAP_BPF and CAP_NET_ADMIN).
    Run {
        #[arg(long, default_value = "/etc/wafi/gateway.toml")]
        config: PathBuf,
    },
    /// Counters of the running filter.
    Status,
}

#[derive(Subcommand)]
enum WafAction {
    /// Download a CRS release, verify and test it, switch to it and reload
    /// the running gateway (rolled back if the reload fails).
    UpdateCrs {
        /// "latest" or a version such as 4.32.0.
        #[arg(long, default_value = "latest")]
        version: String,
        #[arg(long, default_value = "/usr/share/wafi/coreruleset")]
        dir: PathBuf,
        #[arg(long, default_value = "/etc/wafi/gateway.toml")]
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
        #[arg(long, default_value = "/usr/share/wafi/coreruleset")]
        dir: PathBuf,
        #[arg(long, default_value = "/etc/wafi/gateway.toml")]
        config: PathBuf,
        #[arg(long)]
        no_reload: bool,
    },
    /// Print the installed CRS version.
    Version {
        #[arg(long, default_value = "/usr/share/wafi/coreruleset")]
        dir: PathBuf,
    },
}

fn origin(action: OriginAction) -> anyhow::Result<()> {
    let now = wafi_common::util::unix_now() as u64;
    match action {
        OriginAction::Verify {
            secret_file,
            previous_secret_file,
            value,
            method,
            host,
            path,
            max_age,
        } => {
            let mut secrets = vec![wafi_common::util::read_secret(&secret_file)?];
            if let Some(file) = previous_secret_file {
                secrets.push(wafi_common::util::read_secret(&file)?);
            }
            let secrets: Vec<&str> = secrets.iter().map(String::as_str).collect();
            if crate::origin::verify(&secrets, &value, &method, &host, &path, now, max_age) {
                println!("ok: the request came through WaFi");
                Ok(())
            } else {
                eprintln!("refused: not signed by WaFi, or too old");
                std::process::exit(1);
            }
        }
        OriginAction::Sign {
            secret_file,
            method,
            host,
            path,
            time,
        } => {
            let secret = wafi_common::util::read_secret(&secret_file)?;
            let t = time.unwrap_or(now);
            println!(
                "t={t},sig={}",
                crate::origin::signature(&secret, t, &method, &host, &path)
            );
            Ok(())
        }
    }
}

/// Run a product's command line.
pub fn main(product: Product) -> anyhow::Result<()> {
    ext::install(product);
    let product = ext::product();
    let mut command = Cli::command().name(product.name).about(product.about);
    for module in ext::modules() {
        if let Some(sub) = module.command() {
            command = command.subcommand(sub);
        }
    }
    let matches = command.get_matches();
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    if let Some((name, sub)) = matches.subcommand()
        && let Some(module) = ext::modules()
            .iter()
            .find(|m| m.command().is_some_and(|c| c.get_name() == name))
    {
        return runtime.block_on(module.run_command(sub));
    }
    let cli = Cli::from_arg_matches(&matches)?;
    runtime.block_on(async move {
        match cli.command {
            Command::Serve { config } => serve(config).await,
            Command::Check { config } => check(config),
            Command::Reload { config, pid } => {
                check(config)?;
                let outcome = crate::handoff::request_reload(pid)?;
                println!("{outcome}");
                Ok(())
            }
            Command::Version => {
                let modules: Vec<&str> = ext::modules().iter().map(|m| m.name()).collect();
                println!(
                    "{} {} (core{})",
                    product.name,
                    env!("CARGO_PKG_VERSION"),
                    modules.iter().map(|m| format!(", {m}")).collect::<String>()
                );
                Ok(())
            }
            Command::Waf { action } => waf(action).await,
            Command::Xdp { action } => xdp(action).await,
            Command::Origin { action } => origin(action),
        }
    })
}

#[cfg(target_os = "linux")]
async fn xdp(action: XdpAction) -> anyhow::Result<()> {
    match action {
        XdpAction::Run { config } => {
            wafi_common::util::init_logging();
            crate::xdp::run(&config).await
        }
        XdpAction::Status => {
            for (name, value) in crate::xdp::status()? {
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

async fn waf(action: WafAction) -> anyhow::Result<()> {
    use crate::crs;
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
                api: std::env::var("WAFI_CRS_RELEASES_API").ok(),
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

/// `check`: load everything a gateway would and describe it.
pub fn check(path: PathBuf) -> anyhow::Result<()> {
    let config = Config::load(&path)?;
    wafi_common::util::read_secret(&config.admin_token_file)?;
    let (policy, waf) = crate::security::Security::check(&config)?;
    // Upstream credentials and TLS files.
    crate::sites::Sites::from_config(&config)?;
    for tcp in &config.tcp {
        if let Some(tls) = tcp.upstream_tls.settings() {
            crate::upstream_tls::TlsClients::new(tls, std::time::Duration::from_secs(1))
                .map_err(|e| e.context(format!("tcp {}", tcp.name)))?;
        }
    }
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
            crate::edge::check_certificate_files(cert_file, key_file)?;
            println!("tls: certificate files {}", cert_file.display());
        }
        Some(Tls::Acme {
            domains,
            directory_url,
            challenge,
            dns,
            on_demand,
            ..
        }) => {
            let groups = crate::acme::domain_groups(&config, domains);
            anyhow::ensure!(
                !groups.is_empty() || on_demand.is_some(),
                "ACME needs [tls] domains, sites with hosts, or on_demand"
            );
            let ca = directory_url.as_deref().unwrap_or("Let's Encrypt");
            let via = match challenge {
                crate::config::AcmeChallenge::TlsAlpn01 => "tls-alpn-01".to_string(),
                crate::config::AcmeChallenge::Http01 => "http-01".to_string(),
                crate::config::AcmeChallenge::Dns01 => format!(
                    "dns-01 via {}",
                    match dns.as_deref() {
                        Some(crate::config::DnsProvider::Azure { zone, .. }) =>
                            format!("Azure DNS zone {zone}"),
                        Some(crate::config::DnsProvider::Cloudflare { .. }) => "Cloudflare".into(),
                        Some(crate::config::DnsProvider::Exec { command }) => command.join(" "),
                        None => "?".into(),
                    }
                ),
            };
            for group in groups {
                println!(
                    "tls: automatic certificate ({ca}, {via}) for {}",
                    group.join(", ")
                );
            }
            if let Some(od) = on_demand {
                println!(
                    "tls: on-demand certificates for {}{} (at most {}/min)",
                    if od.allow.is_empty() {
                        "-".into()
                    } else {
                        od.allow.join(", ")
                    },
                    od.ask
                        .as_deref()
                        .map(|a| format!(", or as {a} approves"))
                        .unwrap_or_default(),
                    od.per_minute
                );
            }
        }
    }
    let product = ext::product();
    if config.sites.is_empty() {
        if product.implicit_site {
            println!("site: * -> {}", product.default_kind);
        } else {
            println!("sites: none (every request gets 421)");
        }
    }
    for site in &config.sites {
        let hosts = if site.hosts.is_empty() {
            "*".to_string()
        } else {
            site.hosts.join(", ")
        };
        let extras: String = [
            (site.health_check.is_some(), ", health checks"),
            (site.compress, ", compressed"),
            (site.forward_auth.is_some(), ", forward auth"),
        ]
        .iter()
        .filter(|(on, _)| *on)
        .map(|(_, text)| *text)
        .chain(site.ext.keys().map(|k| match k.as_str() {
            "auth" => ", authentication",
            "plugins" => ", plugins",
            _ => "",
        }))
        .collect();
        match site.kind.as_str() {
            crate::config::SiteKind::PROXY => {
                let routes = site.routes.len() + usize::from(!site.upstreams.is_empty());
                println!("site: {hosts} -> reverse proxy ({routes} route(s){extras})");
            }
            crate::config::SiteKind::STATIC => println!(
                "site: {hosts} -> files in {}{}{extras}",
                site.root
                    .as_ref()
                    .map_or("?".into(), |r| r.display().to_string()),
                if site.spa { " (single-page app)" } else { "" },
            ),
            kind => println!("site: {hosts} -> {kind}{extras}"),
        }
    }
    for tcp in &config.tcp {
        let tls = match tcp.tls {
            crate::config::TcpTls::None => String::new(),
            crate::config::TcpTls::Terminate => ", TLS terminated".into(),
            crate::config::TcpTls::Passthrough => {
                format!(
                    ", TLS passed through ({} route(s) by name)",
                    tcp.routes.len()
                )
            }
        };
        println!(
            "tcp {}: {} -> {}{tls}{}{}",
            tcp.name,
            tcp.listen,
            tcp.upstreams.join(", "),
            if tcp.proxy_protocol {
                ", PROXY protocol"
            } else {
                ""
            },
            if tcp.plugins.is_empty() {
                String::new()
            } else {
                format!(", plugins {}", tcp.plugins.join(", "))
            }
        );
    }
    match &waf {
        Some(w) => {
            let version = config
                .waf
                .iter()
                .flat_map(|c| &c.rules)
                .filter_map(|p| p.parent()?.parent())
                .find_map(crate::crs::installed_version)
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
            wafi_common::util::read_secret(file)?;
        }
        println!(
            "shared state: {} (rate limits and bans shared between instances)",
            redis.url.split('@').next_back().unwrap_or(&redis.url)
        );
    }
    if !config.edge.trusted_proxies.is_empty() {
        println!(
            "trusted proxies: {} (client address from {})",
            config.edge.trusted_proxies.join(", "),
            config.edge.client_ip_header
        );
    }
    for module in ext::modules() {
        for line in module
            .check(&config, &policy)
            .map_err(|e| e.context(module.name()))?
        {
            println!("{line}");
        }
    }
    println!("configuration OK");
    Ok(())
}

async fn serve(path: PathBuf) -> anyhow::Result<()> {
    use crate::handoff;
    wafi_common::util::init_logging();
    let config = Config::load(&path)?;
    let admin_token = wafi_common::util::read_secret(&config.admin_token_file)?;
    let app = App::new(config.clone(), admin_token)?;
    let gw = Gateway::start(app.clone())?;
    gw.spawn_tasks();

    // Listening sockets: taken over from a predecessor when there is one.
    // Copies of their descriptors stay here for a successor.
    let public = handoff::listener("public", config.listen)?;
    let admin = handoff::listener("admin", config.admin_listen)?;
    let redirect = config
        .http_redirect_listen
        .map(|addr| handoff::listener("redirect", addr))
        .transpose()?;
    let http3 = config
        .http3
        .then(|| handoff::udp_socket("http3", config.listen))
        .transpose()?;
    // Socket names for a successor (once per process).
    let tcp_names: Vec<&'static str> = config
        .tcp
        .iter()
        .map(|t| &*Box::leak(format!("tcp:{}", t.name).into_boxed_str()))
        .collect();
    let mut tcp_listeners = Vec::new();
    for (tcp, name) in config.tcp.iter().zip(&tcp_names) {
        tcp_listeners.push((tcp.clone(), handoff::listener(name, tcp.listen)?));
    }
    let mut sockets: Vec<(&str, std::os::fd::OwnedFd)> = vec![
        ("public", public.try_clone()?.into()),
        ("admin", admin.try_clone()?.into()),
    ];
    if let Some(r) = &redirect {
        sockets.push(("redirect", r.try_clone()?.into()));
    }
    if let Some(u) = &http3 {
        sockets.push(("http3", u.try_clone()?.into()));
    }
    for ((_, listener), name) in tcp_listeners.iter().zip(&tcp_names) {
        sockets.push((name, listener.try_clone()?.into()));
    }

    // Stopping: SIGTERM, or a successor having taken over.
    let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
    let public_stop = stop_rx.clone();
    let stopped = move || {
        let mut rx = stop_rx.clone();
        async move {
            let _ = rx.wait_for(|stop| *stop).await;
        }
    };

    tracing::info!(listen = %config.listen, admin = %config.admin_listen, "gateway started");
    let admin_task = tokio::spawn(
        axum::serve(
            tokio::net::TcpListener::from_std(admin)?,
            admin_router(gw.clone()).into_make_service(),
        )
        .with_graceful_shutdown(stopped())
        .into_future(),
    );
    let tls = crate::edge::tls_config(&app)?;
    if let Some(redirect) = redirect {
        let https_port = config.listen.port();
        let stop = stopped();
        let acme = tls.as_ref().and_then(|t| t.acme.clone());
        tokio::spawn(async move {
            if let Err(e) = crate::edge::serve_redirect(redirect, https_port, acme, stop).await {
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

    // SIGUSR2: hand over to a successor (new configuration or binary).
    {
        let (app, stop_tx) = (app.clone(), stop_tx.clone());
        tokio::spawn(async move {
            let Ok(mut usr2) =
                tokio::signal::unix::signal(tokio::signal::unix::SignalKind::user_defined2())
            else {
                return;
            };
            while usr2.recv().await.is_some() {
                tracing::info!("SIGUSR2: starting a successor process");
                handoff::notify("RELOADING=1");
                // The successor starts from the latest bans.
                app.security.state.persist().await;
                let fds: Vec<(String, std::os::fd::RawFd)> = sockets
                    .iter()
                    .map(|(name, l)| (name.to_string(), std::os::fd::AsRawFd::as_raw_fd(l)))
                    .collect();
                let started = tokio::task::spawn_blocking(move || {
                    let fds: Vec<(&str, std::os::fd::RawFd)> =
                        fds.iter().map(|(n, f)| (n.as_str(), *f)).collect();
                    handoff::start_successor(&fds)
                })
                .await;
                match started {
                    Ok(Ok(pid)) => {
                        tracing::info!(
                            successor = pid,
                            "successor serving; draining and handing over"
                        );
                        handoff::notify(&format!("MAINPID={pid}"));
                        handoff::record(&format!("ok: process {pid} took over"));
                        app.security.state.retire();
                        // Stop accepting and drain (serve_public).
                        let _ = stop_tx.send(true);
                        break;
                    }
                    outcome => {
                        let reason = match outcome {
                            Ok(Err(e)) => format!("{e:#}"),
                            Err(e) => e.to_string(),
                            Ok(Ok(_)) => unreachable!(),
                        };
                        tracing::error!(%reason, "reload failed; this process keeps serving");
                        handoff::record(&format!("failed: {reason}"));
                        handoff::notify("READY=1");
                    }
                }
            }
        });
    }

    {
        let stop_tx = stop_tx.clone();
        tokio::spawn(async move {
            shutdown().await;
            // In-flight requests get 60 s to finish (serve_public).
            let _ = stop_tx.send(true);
        });
    }
    if let (Some(socket), Some(tls)) = (http3, tls.clone()) {
        let (app, gw, stop) = (app.clone(), gw.clone(), public_stop.clone());
        tokio::spawn(async move {
            if let Err(e) =
                crate::http3::serve(app, public_router(gw), socket, tls.config, stop).await
            {
                tracing::error!(error = %format!("{e:#}"), "HTTP/3 listener failed");
            }
        });
    }
    // The process lives until these have drained too.
    let mut tcp_tasks = Vec::new();
    for (tcp, listener) in tcp_listeners {
        let (gw, stop) = (gw.clone(), public_stop.clone());
        // Client certificates: the configuration that asks for them.
        let tls = tls
            .as_ref()
            .map(|t| match (&t.client_auth, tcp.require_client_cert) {
                (Some(auth), true) => auth.config.clone(),
                _ => t.config.clone(),
            });
        tcp_tasks.push(tokio::spawn(async move {
            let name = tcp.name.clone();
            if let Err(e) = crate::tcp::serve(gw, tcp, listener, tls, stop).await {
                tracing::error!(tcp = %name, error = %format!("{e:#}"), "TCP listener failed");
            }
        }));
    }
    for udp in app.config.udp.clone() {
        let (gw, stop) = (gw.clone(), public_stop.clone());
        let socket = tokio::net::UdpSocket::bind(udp.listen)
            .await
            .map_err(|e| anyhow::anyhow!("udp {}: binding {}: {e}", udp.name, udp.listen))?;
        tcp_tasks.push(tokio::spawn(async move {
            let name = udp.name.clone();
            if let Err(e) = crate::udp::serve(gw, udp, socket, stop).await {
                tracing::error!(udp = %name, error = %format!("{e:#}"), "UDP listener failed");
            }
        }));
    }
    handoff::announce_ready();
    crate::edge::serve_public(app, crate::public_service(gw), public, tls, public_stop).await?;
    admin_task.await??;
    for task in tcp_tasks {
        let _ = task.await;
    }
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
