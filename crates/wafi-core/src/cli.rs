//! The command line every product shares: `serve`, `check`, `reload`,
//! `waf`, `xdp`, `version`, plus the commands of its modules (`keys`,
//! `guard`, ...).

use std::path::PathBuf;

use wafi_common::cli::{Arg, Command, Matches};

use crate::config::{Config, Tls};
use crate::ext::{self, Gateway, Product};
use crate::{App, admin_router, public_router};

const CONFIG: &str = "/etc/wafi/gateway.toml";
const CRS_DIR: &str = "/usr/share/wafi/coreruleset";

fn config_arg() -> Arg {
    Arg::option("config").default(CONFIG)
}

fn crs_dir_arg() -> Arg {
    Arg::option("dir").default(CRS_DIR)
}

/// The core's commands and the modules'.
fn command(product: &Product) -> Command {
    let mut command = Command::new(product.name)
        .about(product.about)
        .subcommand(
            Command::new("serve")
                .about("Run the gateway")
                .arg(config_arg()),
        )
        .subcommand(
            Command::new("check")
                .about("Validate a configuration (files, secrets, WAF rules) without serving")
                .arg(config_arg()),
        )
        .subcommand(
            Command::new("reload")
                .about(
                    "Check the configuration, then have the running gateway (`--pid`) \
                     hand over to a new process with it, without dropping connections",
                )
                .arg(config_arg())
                .arg(Arg::option("pid").required()),
        )
        .subcommand(Command::new("version").about("Print the version and the modules included"))
        .subcommand(
            Command::new("waf")
                .about("Manage the OWASP Core Rule Set")
                .subcommand(
                    Command::new("update-crs")
                        .about(
                            "Download a CRS release, verify and test it, switch to it and \
                             reload the running gateway (rolled back if the reload fails)",
                        )
                        .arg(
                            Arg::option("version")
                                .default("latest")
                                .help("\"latest\" or a version such as 4.32.0"),
                        )
                        .arg(crs_dir_arg())
                        .arg(config_arg())
                        .arg(Arg::option("sha256").help(
                            "Expected SHA-256 of the release tarball (default: GitHub's digest)",
                        ))
                        .arg(
                            Arg::option("file")
                                .help("Install from a downloaded coreruleset-<v>-minimal.tar.gz"),
                        )
                        .arg(
                            Arg::flag("no-reload")
                                .help("Install without reloading the running gateway"),
                        ),
                )
                .subcommand(
                    Command::new("rollback")
                        .about("Switch back to the CRS version used before the last update")
                        .arg(crs_dir_arg())
                        .arg(config_arg())
                        .arg(Arg::flag("no-reload")),
                )
                .subcommand(
                    Command::new("version")
                        .about("Print the installed CRS version")
                        .arg(crs_dir_arg()),
                ),
        )
        .subcommand(
            Command::new("xdp")
                .about("The XDP packet filter (a separate, privileged process)")
                .subcommand(
                    Command::new("run")
                        .about(
                            "Attach the filter to `[xdp] interface` and keep it in step with \
                             the gateway's bans until stopped (needs CAP_BPF and CAP_NET_ADMIN)",
                        )
                        .arg(config_arg()),
                )
                .subcommand(Command::new("status").about("Counters of the running filter")),
        )
        .subcommand(
            Command::new("origin")
                .about(
                    "Proof of origin (`origin_auth`): check a header value as an origin \
                     would, or make one",
                )
                .subcommand(
                    Command::new("verify")
                        .about(
                            "Check an `X-WaFi-Origin` value; exit status 1 when it does not \
                             prove the request came through WaFi",
                        )
                        .arg(Arg::option("secret-file").required())
                        .arg(
                            Arg::option("previous-secret-file")
                                .help("The secret before a rotation (accepted too)"),
                        )
                        .arg(
                            Arg::option("value")
                                .required()
                                .help("The header's value (`t=...,sig=...`)"),
                        )
                        .arg(Arg::option("method").default("GET"))
                        .arg(
                            Arg::option("host")
                                .required()
                                .help("The Host the origin received"),
                        )
                        .arg(
                            Arg::option("path")
                                .required()
                                .help("The path and query the origin received"),
                        )
                        .arg(Arg::option("max-age").default("300")),
                )
                .subcommand(
                    Command::new("sign")
                        .about("Make a value (to test an origin's check)")
                        .arg(Arg::option("secret-file").required())
                        .arg(Arg::option("method").default("GET"))
                        .arg(Arg::option("host").required())
                        .arg(Arg::option("path").required())
                        .arg(Arg::option("time").help("Unix seconds (default: now)")),
                ),
        );
    for module in &product.modules {
        if let Some(sub) = module.command() {
            command = command.subcommand(sub);
        }
    }
    command
}

/// The subcommand a command requires.
fn action(matches: &Matches) -> (&str, &Matches) {
    matches.subcommand().expect("a subcommand is required")
}

fn origin(matches: &Matches) -> anyhow::Result<()> {
    let now = wafi_common::util::unix_now() as u64;
    let (action, m) = action(matches);
    let secret_file: PathBuf = m.required("secret-file");
    let (method, host, path): (String, String, String) =
        (m.required("method"), m.required("host"), m.required("path"));
    match action {
        "verify" => {
            let (previous, value, max_age): (Option<PathBuf>, String, u64) = (
                m.get("previous-secret-file"),
                m.required("value"),
                m.required("max-age"),
            );
            let mut secrets = vec![wafi_common::util::read_secret(&secret_file)?];
            if let Some(file) = previous {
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
        _ => {
            let time: Option<u64> = m.get("time");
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
    let matches = command(product).parse();
    let (name, m) = action(&matches);
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    if let Some(module) = ext::modules()
        .iter()
        .find(|module| module.command().is_some_and(|c| c.name() == name))
    {
        return runtime.block_on(module.run_command(m));
    }
    runtime.block_on(async move {
        match name {
            "serve" => serve(m.required("config")).await,
            "check" => check(m.required("config")),
            "reload" => {
                let pid: i32 = m.required("pid");
                check(m.required("config"))?;
                let outcome = crate::handoff::request_reload(pid)?;
                println!("{outcome}");
                Ok(())
            }
            "version" => {
                let modules: Vec<&str> = ext::modules().iter().map(|m| m.name()).collect();
                println!(
                    "{} {} (core{})",
                    product.name,
                    env!("CARGO_PKG_VERSION"),
                    modules.iter().map(|m| format!(", {m}")).collect::<String>()
                );
                Ok(())
            }
            "waf" => waf(m).await,
            "xdp" => xdp(m).await,
            _ => origin(m),
        }
    })
}

#[cfg(target_os = "linux")]
async fn xdp(matches: &Matches) -> anyhow::Result<()> {
    match action(matches) {
        ("run", m) => {
            let config: PathBuf = m.required("config");
            wafi_common::util::init_logging();
            crate::xdp::run(&config).await
        }
        _ => {
            for (name, value) in crate::xdp::status()? {
                println!("{name:12} {value}");
            }
            Ok(())
        }
    }
}

#[cfg(not(target_os = "linux"))]
async fn xdp(_matches: &Matches) -> anyhow::Result<()> {
    anyhow::bail!("XDP needs Linux")
}

async fn waf(matches: &Matches) -> anyhow::Result<()> {
    use crate::crs;
    let (action, m) = action(matches);
    let dir: PathBuf = m.required("dir");
    let message = match action {
        "update-crs" => {
            crs::update(&crs::UpdateOptions {
                version: m.required("version"),
                dir,
                config: m.required("config"),
                sha256: m.get("sha256"),
                file: m.get("file"),
                api: std::env::var("WAFI_CRS_RELEASES_API").ok(),
                reload: !m.flag("no-reload"),
            })
            .await?
        }
        "rollback" => {
            crs::rollback(&dir, &m.required::<PathBuf>("config"), !m.flag("no-reload")).await?
        }
        _ => crs::installed_version(&dir)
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
    let admin_listener = tokio::net::TcpListener::from_std(admin)?;
    let admin_app = admin_router(gw.clone());
    let admin_stop = stopped();
    let admin_task = tokio::spawn(async move {
        wafi_http::router::serve_with_graceful_shutdown(admin_listener, admin_app, admin_stop).await
    });
    let tls = crate::edge::tls_config(&app)?;
    if let Some(redirect) = redirect {
        let https_port = config.listen.port();
        let stop = stopped();
        let acme = tls.as_ref().and_then(|t| t.acme.clone());
        let redirect_app = app.clone();
        tokio::spawn(async move {
            if let Err(e) = crate::edge::serve_redirect_with_app(
                redirect_app,
                redirect,
                https_port,
                acme,
                stop,
            )
            .await
            {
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
