//! OpenAI-compatible simulator standing in for vLLM until GPU nodes serve
//! real models. It reproduces the behaviours the gateway depends on: SSE
//! streaming, `stream_options.include_usage`, backend API keys, vLLM queue
//! metrics, and aborting generation when the client disconnects.

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use axum::body::Body;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use bytes::Bytes;
use serde_json::{Value, json};
use tokio::sync::Semaphore;
use wafi_common::cli::{Arg, Command, Matches};

#[derive(Debug, Clone)]
pub struct Args {
    pub listen: SocketAddr,
    /// Served model name (vLLM `--served-model-name`).
    pub model: String,
    /// File containing the API key callers must present (vLLM `--api-key`).
    pub api_key_file: Option<std::path::PathBuf>,
    /// Delay before the first token.
    pub ttft_ms: u64,
    /// Generation speed.
    pub tokens_per_second: u64,
    /// Output length when the request sets no `max_tokens`.
    pub default_max_tokens: u64,
    /// Requests generated concurrently; the rest wait (vLLM's waiting queue).
    pub max_running: usize,
    /// Identifier included in responses so tests can see which node answered.
    pub node_id: String,
}

impl Args {
    /// The command line; every option can be set by a `MOCK_*` variable.
    pub fn command() -> Command {
        Command::new("wafi-mock-llm")
            .about("OpenAI-compatible LLM simulator")
            .arg(
                Arg::option("listen")
                    .env("MOCK_LISTEN")
                    .default("127.0.0.1:8000"),
            )
            .arg(
                Arg::option("model")
                    .env("MOCK_MODEL")
                    .default("mock-small")
                    .help("Served model name (vLLM `--served-model-name`)"),
            )
            .arg(
                Arg::option("api-key-file")
                    .env("MOCK_API_KEY_FILE")
                    .help("File containing the API key callers must present (vLLM `--api-key`)"),
            )
            .arg(
                Arg::option("ttft-ms")
                    .env("MOCK_TTFT_MS")
                    .default("150")
                    .help("Delay before the first token"),
            )
            .arg(
                Arg::option("tokens-per-second")
                    .env("MOCK_TOKENS_PER_SECOND")
                    .default("50")
                    .help("Generation speed"),
            )
            .arg(
                Arg::option("default-max-tokens")
                    .env("MOCK_DEFAULT_MAX_TOKENS")
                    .default("32")
                    .help("Output length when the request sets no `max_tokens`"),
            )
            .arg(
                Arg::option("max-running")
                    .env("MOCK_MAX_RUNNING")
                    .default("32")
                    .help("Requests generated concurrently; the rest wait (vLLM's waiting queue)"),
            )
            .arg(
                Arg::option("node-id")
                    .env("MOCK_NODE_ID")
                    .default("local")
                    .help("Identifier included in responses so tests can see which node answered"),
            )
    }

    pub fn from_matches(m: &Matches) -> Self {
        Self {
            listen: m.required("listen"),
            model: m.required("model"),
            api_key_file: m.get("api-key-file"),
            ttft_ms: m.required("ttft-ms"),
            tokens_per_second: m.required("tokens-per-second"),
            default_max_tokens: m.required("default-max-tokens"),
            max_running: m.required("max-running"),
            node_id: m.required("node-id"),
        }
    }

    /// The process's command line (exits on a usage error or help).
    pub fn parse() -> Self {
        Self::from_matches(&Self::command().parse())
    }
}

#[derive(Default)]
struct Counters {
    running: AtomicU64,
    waiting: AtomicU64,
    completed: AtomicU64,
    aborted: AtomicU64,
}

pub struct AppState {
    args: Args,
    api_key: Option<String>,
    slots: Arc<Semaphore>,
    counters: Counters,
}

pub type Shared = Arc<AppState>;

impl AppState {
    pub fn new(args: Args, api_key: Option<String>) -> Shared {
        Arc::new(AppState {
            slots: Arc::new(Semaphore::new(args.max_running)),
            args,
            api_key,
            counters: Counters::default(),
        })
    }

    pub fn aborted(&self) -> u64 {
        self.counters.aborted.load(Ordering::Relaxed)
    }

    pub fn completed(&self) -> u64 {
        self.counters.completed.load(Ordering::Relaxed)
    }
}

pub fn router(state: Shared) -> Router {
    Router::new()
        .route("/health", get(|| async { StatusCode::OK }))
        .route("/metrics", get(metrics))
        .route("/v1/models", get(models))
        .route("/v1/chat/completions", post(chat_completions))
        .route("/v1/completions", post(completions))
        .with_state(state)
}

fn authorized(state: &AppState, headers: &HeaderMap) -> bool {
    match &state.api_key {
        None => true,
        Some(key) => wafi_common::util::bearer_matches(
            headers
                .get(header::AUTHORIZATION)
                .and_then(|v| v.to_str().ok()),
            key,
        ),
    }
}

fn error(status: StatusCode, message: &str) -> Response {
    (
        status,
        Json(json!({"error": {"message": message, "type": "invalid_request_error"}})),
    )
        .into_response()
}

async fn models(State(state): State<Shared>, headers: HeaderMap) -> Response {
    if !authorized(&state, &headers) {
        return error(StatusCode::UNAUTHORIZED, "invalid API key");
    }
    Json(json!({
        "object": "list",
        "data": [{"id": state.args.model, "object": "model", "owned_by": "wafi-mock"}]
    }))
    .into_response()
}

async fn metrics(State(state): State<Shared>) -> String {
    let c = &state.counters;
    let model = &state.args.model;
    format!(
        "vllm:num_requests_running{{model_name=\"{model}\"}} {}\n\
         vllm:num_requests_waiting{{model_name=\"{model}\"}} {}\n\
         wafi_mock_completed_total {}\n\
         wafi_mock_aborted_total {}\n",
        c.running.load(Ordering::Relaxed),
        c.waiting.load(Ordering::Relaxed),
        c.completed.load(Ordering::Relaxed),
        c.aborted.load(Ordering::Relaxed),
    )
}

#[derive(Clone, Copy, PartialEq)]
enum Kind {
    Chat,
    Text,
}

async fn chat_completions(
    State(state): State<Shared>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Response {
    generate(state, headers, body, Kind::Chat).await
}

async fn completions(
    State(state): State<Shared>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Response {
    generate(state, headers, body, Kind::Text).await
}

/// Approximate token count: whitespace-separated words of all prompt text.
fn prompt_tokens(body: &Value, kind: Kind) -> u64 {
    fn words(v: &Value) -> u64 {
        match v {
            Value::String(s) => s.split_whitespace().count() as u64,
            Value::Array(items) => items.iter().map(words).sum(),
            Value::Object(map) => map
                .get("content")
                .or(map.get("text"))
                .map(words)
                .unwrap_or(0),
            _ => 0,
        }
    }
    match kind {
        Kind::Chat => body.get("messages").map(words).unwrap_or(0),
        Kind::Text => body.get("prompt").map(words).unwrap_or(0),
    }
}

/// Decrements `running` and counts the request as aborted unless it finished.
struct Generation {
    state: Shared,
    finished: bool,
}

impl Drop for Generation {
    fn drop(&mut self) {
        let c = &self.state.counters;
        c.running.fetch_sub(1, Ordering::Relaxed);
        if self.finished {
            c.completed.fetch_add(1, Ordering::Relaxed);
        } else {
            c.aborted.fetch_add(1, Ordering::Relaxed);
            tracing::info!("client disconnected; generation aborted");
        }
    }
}

async fn generate(state: Shared, headers: HeaderMap, body: Value, kind: Kind) -> Response {
    if !authorized(&state, &headers) {
        return error(StatusCode::UNAUTHORIZED, "invalid API key");
    }
    let model = body
        .get("model")
        .and_then(Value::as_str)
        .unwrap_or_default();
    if model != state.args.model {
        return error(
            StatusCode::NOT_FOUND,
            &format!("model '{model}' does not exist"),
        );
    }
    let stream = body.get("stream").and_then(Value::as_bool).unwrap_or(false);
    let include_usage = body
        .pointer("/stream_options/include_usage")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let max_tokens = body
        .get("max_completion_tokens")
        .or(body.get("max_tokens"))
        .and_then(Value::as_u64)
        .unwrap_or(state.args.default_max_tokens)
        .clamp(1, 4096);
    let prompt_tokens = prompt_tokens(&body, kind);

    state.counters.waiting.fetch_add(1, Ordering::Relaxed);
    let permit = state.slots.clone().acquire_owned().await;
    state.counters.waiting.fetch_sub(1, Ordering::Relaxed);
    let Ok(permit) = permit else {
        return error(StatusCode::SERVICE_UNAVAILABLE, "shutting down");
    };
    state.counters.running.fetch_add(1, Ordering::Relaxed);

    let id = format!(
        "cmpl-{}-{}",
        state.args.node_id,
        wafi_common::util::unix_now()
    );
    let created = wafi_common::util::unix_now() as u64;
    let usage = json!({
        "prompt_tokens": prompt_tokens,
        "completion_tokens": max_tokens,
        "total_tokens": prompt_tokens + max_tokens,
    });
    let ttft = Duration::from_millis(state.args.ttft_ms);
    let per_token = Duration::from_micros(1_000_000 / state.args.tokens_per_second.max(1));
    let node = state.args.node_id.clone();
    let model = model.to_string();
    let object = if kind == Kind::Chat {
        "chat.completion"
    } else {
        "text_completion"
    };

    if !stream {
        let mut guard = Generation {
            state: state.clone(),
            finished: false,
        };
        tokio::time::sleep(ttft + per_token * max_tokens as u32).await;
        guard.finished = true;
        drop(permit);
        let text = (0..max_tokens).map(|i| token(&node, i)).collect::<String>();
        let choice = if kind == Kind::Chat {
            json!({"index": 0, "message": {"role": "assistant", "content": text}, "finish_reason": "length"})
        } else {
            json!({"index": 0, "text": text, "finish_reason": "length"})
        };
        return Json(json!({
            "id": id, "object": object, "created": created, "model": model,
            "choices": [choice], "usage": usage,
        }))
        .into_response();
    }

    let chunk_object = if kind == Kind::Chat {
        "chat.completion.chunk"
    } else {
        "text_completion"
    };
    let events = async_stream(move |tx| async move {
        let mut guard = Generation {
            state,
            finished: false,
        };
        let _permit = permit;
        tokio::time::sleep(ttft).await;
        for i in 0..max_tokens {
            let piece = token(&node, i);
            let choice = if kind == Kind::Chat {
                let mut delta = json!({"content": piece});
                if i == 0 {
                    delta["role"] = json!("assistant");
                }
                json!({"index": 0, "delta": delta, "finish_reason": if i + 1 == max_tokens { json!("length") } else { Value::Null }})
            } else {
                json!({"index": 0, "text": piece, "finish_reason": if i + 1 == max_tokens { json!("length") } else { Value::Null }})
            };
            let chunk = json!({"id": id, "object": chunk_object, "created": created, "model": model, "choices": [choice]});
            if tx.send(sse(&chunk)).await.is_err() {
                return;
            }
            if i + 1 < max_tokens {
                tokio::time::sleep(per_token).await;
            }
        }
        if include_usage {
            let chunk = json!({"id": id, "object": chunk_object, "created": created, "model": model, "choices": [], "usage": usage});
            if tx.send(sse(&chunk)).await.is_err() {
                return;
            }
        }
        if tx
            .send(Bytes::from_static(b"data: [DONE]\n\n"))
            .await
            .is_err()
        {
            return;
        }
        guard.finished = true;
    });
    Response::builder()
        .header(header::CONTENT_TYPE, "text/event-stream")
        .header(header::CACHE_CONTROL, "no-cache")
        .body(Body::from_stream(events))
        .unwrap()
}

fn token(node: &str, i: u64) -> String {
    format!("{node}-t{i} ")
}

fn sse(value: &Value) -> Bytes {
    Bytes::from(format!("data: {value}\n\n"))
}

/// Run `producer` in a task and expose what it sends as a body stream. When
/// the client disconnects the receiver is dropped, `send` fails, and the
/// producer stops — the same abort behaviour vLLM implements.
fn async_stream<F, Fut>(
    producer: F,
) -> impl futures_util::Stream<Item = Result<Bytes, std::convert::Infallible>>
where
    F: FnOnce(tokio::sync::mpsc::Sender<Bytes>) -> Fut,
    Fut: std::future::Future<Output = ()> + Send + 'static,
{
    let (tx, rx) = tokio::sync::mpsc::channel::<Bytes>(1);
    tokio::spawn(producer(tx));
    futures_util::StreamExt::map(tokio_stream::wrappers::ReceiverStream::new(rx), Ok)
}
