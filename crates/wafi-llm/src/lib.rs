//! The LLM API for the WaFi Gateway core: OpenAI and Azure OpenAI
//! compatible endpoints (`kind = "llm"` sites), model routing over WaFi
//! nodes, static pools and external providers, per-caller quotas, and
//! prompt and output protection (the `[llm]` section of the security
//! policy). Callers are authenticated by the auth module.

pub mod config;
pub mod error;
pub mod guard;
pub mod limits;
pub mod metrics;
pub mod nodes;
pub mod proxy;
pub mod routing;
pub mod sse;
pub mod validate;

use std::path::PathBuf;
use std::sync::{Arc, Weak};

use axum::Json;
use axum::extract::{Request, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use futures_util::future::BoxFuture;
use serde_json::json;
use wafi_common::cli::{Arg, Command, Matches};
use wafi_common::gateway::NodeTable;
use wafi_core::App;
use wafi_core::config::Config;
use wafi_core::ext::{ErrorInfo, Extension, Module, PolicyPart, SiteHandler};
use wafi_core::reqlog::RequestRecord;
use wafi_core::security::policy::Policy;
use wafi_core::sites::Site;

use crate::config::{CONFIG_KEYS, LlmConfig};
use crate::limits::Limiter;
use crate::metrics::LlmMetrics;
use crate::nodes::{NodeRegistry, UpdateError};
use crate::routing::Router as ModelRouter;

/// The site kind this module serves.
pub const KIND: &str = "llm";

/// The module, for a product's list.
pub static MODULE: LlmModule = LlmModule;

pub struct LlmModule;

impl Module for LlmModule {
    fn name(&self) -> &'static str {
        "llm"
    }

    fn config_keys(&self) -> &'static [&'static str] {
        CONFIG_KEYS
    }

    fn site_kinds(&self) -> &'static [&'static str] {
        &[KIND]
    }

    fn policy_sections(&self) -> &'static [&'static str] {
        &["llm"]
    }

    fn compile_policy(&self, _section: &str, value: toml::Value) -> anyhow::Result<PolicyPart> {
        let config: guard::LlmConfig = value.try_into()?;
        Ok(Arc::new(guard::LlmGuard::compile(&config)?))
    }

    fn validate(&self, config: &Config) -> anyhow::Result<()> {
        let llm: LlmConfig = config.section(CONFIG_KEYS)?;
        llm.validate()?;
        ModelRouter::from_config(&llm)?;
        Ok(())
    }

    fn check(&self, config: &Config, policy: &Policy) -> anyhow::Result<Vec<String>> {
        let llm: LlmConfig = config.section(CONFIG_KEYS)?;
        if let Some(file) = &llm.backend_api_key_file {
            wafi_common::util::read_secret(file)?;
        }
        let mut lines = Vec::new();
        if let Some(model) = policy
            .part::<guard::LlmGuard>("llm")
            .as_ref()
            .and_then(|l| l.injection_model().map(|m| m.config.clone()))
        {
            lines.push(format!(
                "prompt-injection model: {} ({}, threshold {}, {}, {} thread(s), batches of up to {}{})",
                model.model_dir.display(),
                model.action.as_str(),
                model.threshold,
                model.precision,
                model.threads,
                model.max_batch,
                if model.latin_only {
                    ", Latin-script texts"
                } else {
                    ""
                }
            ));
        }
        for route in &llm.models {
            lines.push(format!(
                "model: {} ({} target(s), {:?})",
                route.name,
                route.targets.len(),
                route.strategy
            ));
        }
        Ok(lines)
    }

    fn start(&self, app: &Arc<App>) -> anyhow::Result<Arc<dyn Extension>> {
        let config: LlmConfig = app.config.section(CONFIG_KEYS)?;
        let backend_key = config
            .backend_api_key_file
            .as_deref()
            .map(wafi_common::util::read_secret)
            .transpose()?;
        Ok(Llm::new(app.clone(), config, backend_key)?)
    }

    fn command(&self) -> Option<Command> {
        let dir = || Arg::option("dir").default("/var/lib/wafi/models/prompt-injection");
        Some(
            Command::new("guard")
                .about("The prompt-injection model")
                .subcommand(
                    Command::new("fetch-model")
                        .about(
                            "Download protectai/deberta-v3-base-prompt-injection-v2 (pinned \
                             revision, every file verified by SHA-256)",
                        )
                        .arg(dir()),
                )
                .subcommand(
                    Command::new("score")
                        .about(
                            "Score text read from stdin (one text per line, or the whole input \
                             with --whole): injection probability, tokens and time",
                        )
                        .arg(dir())
                        .arg(Arg::option("threads").default("2"))
                        .arg(
                            Arg::option("precision")
                                .default("f16")
                                .help("f16, f32 or int8"),
                        )
                        .arg(Arg::flag("whole")),
                ),
        )
    }

    fn run_command<'a>(&'a self, matches: &'a Matches) -> BoxFuture<'a, anyhow::Result<()>> {
        Box::pin(guard_command(matches))
    }
}

/// The running extension.
pub struct Llm {
    pub app: Arc<App>,
    pub config: LlmConfig,
    pub router: ModelRouter,
    pub nodes: NodeRegistry,
    pub limiter: Limiter,
    pub metrics: LlmMetrics,
    pub backend_key: Option<String>,
    api: axum::Router,
    me: Weak<Llm>,
}

impl Llm {
    pub fn new(
        app: Arc<App>,
        config: LlmConfig,
        backend_key: Option<String>,
    ) -> anyhow::Result<Arc<Self>> {
        app.reqlog.set_defaults(proxy::llm_defaults());
        let llm = Arc::new_cyclic(|me: &Weak<Llm>| {
            let api = api_router(me.clone());
            Self {
                router: ModelRouter::from_config(&config).expect("validated"),
                nodes: NodeRegistry::with_static(
                    config
                        .pools
                        .iter()
                        .map(|p| (p.name.clone(), p.backends.clone()))
                        .collect(),
                ),
                limiter: Limiter::new(config.max_concurrent_requests),
                metrics: LlmMetrics::register(&app.metrics.registry, &app.metrics.shared),
                app,
                config,
                backend_key,
                api,
                me: me.clone(),
            }
        });
        llm.restore_node_table();
        Ok(llm)
    }

    /// Load the node table saved by the previous process, if any.
    fn restore_node_table(&self) {
        let Some(path) = &self.config.node_table_file else {
            return;
        };
        let table = match std::fs::read(path) {
            Ok(raw) => serde_json::from_slice::<NodeTable>(&raw),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return,
            Err(e) => {
                tracing::warn!(error = %e, "could not read the saved node table");
                return;
            }
        };
        match table {
            Ok(table) => {
                let (version, count) = (table.version, table.nodes.len());
                if self.nodes.update(table).is_ok() {
                    tracing::info!(version, nodes = count, "restored the saved node table");
                }
            }
            Err(e) => tracing::warn!(error = %e, "ignoring a corrupt saved node table"),
        }
    }
}

/// The API's routes. Built inside [`Llm::new`], before the `Arc` exists;
/// the state is a weak handle (the extension owns its router).
fn api_router(llm: Weak<Llm>) -> axum::Router {
    axum::Router::new()
        .route("/healthz", get(|| async { "ok" }))
        .route("/v1/models", get(proxy::list_models))
        .route("/v1/chat/completions", post(proxy::completions))
        .route("/v1/completions", post(proxy::completions))
        // Azure OpenAI URL styles, so Azure OpenAI SDKs work unchanged.
        .route("/openai/v1/models", get(proxy::list_models))
        .route("/openai/v1/chat/completions", post(proxy::completions))
        .route("/openai/v1/completions", post(proxy::completions))
        .route(
            "/openai/deployments/{deployment}/chat/completions",
            post(proxy::completions),
        )
        .route(
            "/openai/deployments/{deployment}/completions",
            post(proxy::completions),
        )
        .fallback(not_found)
        .layer(axum::middleware::map_response(api_headers))
        .with_state(Handle(llm))
}

async fn not_found() -> Response {
    error::openai_error(
        StatusCode::NOT_FOUND,
        "invalid_request_error",
        "not_found",
        "unknown endpoint",
    )
}

/// The JSON API is never rendered or framed by browsers.
async fn api_headers(mut response: Response) -> Response {
    use axum::http::{HeaderValue, header};
    let headers = response.headers_mut();
    headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static("default-src 'none'; frame-ancestors 'none'"),
    );
    response
}

/// Router state: the extension, resolved when a request comes.
#[derive(Clone)]
pub struct Handle(Weak<Llm>);

impl axum::extract::FromRef<Handle> for Arc<Llm> {
    fn from_ref(state: &Handle) -> Self {
        state.0.upgrade().expect("held by the gateway")
    }
}

impl Extension for Llm {
    fn name(&self) -> &'static str {
        "llm"
    }

    fn site_handler(&self, kind: &str) -> Option<Arc<dyn SiteHandler>> {
        (kind == KIND).then(|| {
            Arc::new(LlmSite {
                api: self.api.clone(),
                requests: self.metrics.requests.clone(),
            }) as Arc<dyn SiteHandler>
        })
    }

    fn admin_routes(&self) -> Option<axum::Router> {
        Some(
            axum::Router::new()
                .route(
                    "/admin/v1/nodes",
                    axum::routing::put(put_nodes).get(get_nodes),
                )
                .with_state(Handle(self.me.clone())),
        )
    }

    fn before_metrics(&self) {
        self.metrics.refresh_nodes(&self.nodes);
    }
}

/// Serves `kind = "llm"` sites.
struct LlmSite {
    api: axum::Router,
    requests: wafi_common::metrics::IntCounterVec,
}

impl SiteHandler for LlmSite {
    fn handle(&self, _site: Arc<Site>, req: Request) -> BoxFuture<'static, Response> {
        use tower::ServiceExt;
        let api = self.api.clone();
        Box::pin(async move {
            match api.oneshot(req).await {
                Ok(response) => response,
                Err(never) => match never {},
            }
        })
    }

    fn requires_auth(&self) -> bool {
        true
    }

    fn public_paths(&self) -> &[&str] {
        &["/healthz"]
    }

    fn error_response(&self, error: &ErrorInfo<'_>) -> Response {
        error::openai_error(
            error.status,
            error::openai_kind(error.category),
            error.code,
            error.message,
        )
    }

    fn refused(&self, record: &RequestRecord) {
        let outcome = record.outcome.split(':').next().unwrap_or("unknown");
        self.requests
            .with_label_values(&["unknown", &record.status.to_string(), outcome])
            .inc();
    }
}

async fn put_nodes(State(llm): State<Arc<Llm>>, Json(table): Json<NodeTable>) -> Response {
    let version = table.version;
    let count = table.nodes.len();
    let snapshot = llm
        .config
        .node_table_file
        .as_ref()
        .map(|path| (path.clone(), serde_json::to_vec(&table)));
    match llm.nodes.update(table) {
        Ok(()) => {
            tracing::debug!(version, nodes = count, "node table updated");
            if let Some((path, Ok(bytes))) = snapshot {
                // Best effort: a failed write only costs warm restarts.
                let written = tokio::task::spawn_blocking(move || {
                    wafi_common::util::atomic_write(&path, &bytes, 0o640)
                })
                .await;
                if !matches!(written, Ok(Ok(()))) {
                    tracing::warn!("could not persist the node table");
                }
            }
            Json(json!({"version": version})).into_response()
        }
        Err(UpdateError::Stale { current }) => (
            StatusCode::CONFLICT,
            Json(json!({"error": "stale_version", "current": current})),
        )
            .into_response(),
    }
}

async fn get_nodes(State(llm): State<Arc<Llm>>) -> Response {
    let nodes: Vec<_> = llm
        .nodes
        .nodes()
        .iter()
        .map(|n| {
            json!({
                "id": n.id, "region": n.region, "model": n.model, "base_url": n.base_url,
                "ready": n.is_ready(), "inflight": n.inflight(), "circuit_open": n.circuit_open(),
            })
        })
        .collect();
    Json(json!({"version": llm.nodes.version(), "nodes": nodes})).into_response()
}

async fn guard_command(matches: &Matches) -> anyhow::Result<()> {
    use crate::guard::injection_model::fetch_model;
    let (action, m) = matches.subcommand().expect("a subcommand is required");
    let dir: PathBuf = m.required("dir");
    match action {
        "fetch-model" => {
            fetch_model(&dir, std::env::var("WAFI_MODEL_MIRROR").ok().as_deref()).await?;
            println!("model ready in {}", dir.display());
        }
        _ => {
            let (threads, precision, whole): (usize, String, bool) = (
                m.required("threads"),
                m.required("precision"),
                m.flag("whole"),
            );
            let options = wafi_guard::Options {
                threads,
                precision: precision.parse()?,
                ..Default::default()
            };
            let classifier = wafi_guard::Classifier::load(&dir, "INJECTION", options)?;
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
