//! Model routing, external providers, Azure OpenAI URL style, static pools
//! and Entra ID tokens, through real sockets.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use aws_lc_rs::rsa::KeySize;
use aws_lc_rs::signature::{KeyPair, RsaKeyPair};
use wafi_http::router::Json;
use http::{HeaderMap, StatusCode};
use wafi_http::router::IntoResponse;
use serde_json::{Value, json};
use wafi_auth::config::{AuthConfig, Entra, OAuth};
use wafi_auth::keys::{KeyStore, new_key};
use wafi_core::public_router;
use wafi_gateway::{Settings, build};
use wafi_llm::config::{
    LlmConfig, ModelRoute, Provider, ProviderAuth, StaticPool, Strategy, Target,
};
use wafi_mock_llm::{AppState as MockState, Args as MockArgs};

/// What these tests configure: routing and authentication.
#[derive(Default)]
struct Config {
    providers: Vec<Provider>,
    models: Vec<ModelRoute>,
    pools: Vec<StaticPool>,
    entra: Option<Entra>,
    oauth: Vec<OAuth>,
}

const TENANT: &str = "11111111-1111-1111-1111-111111111111";
const AUDIENCE: &str = "https://cognitiveservices.azure.com";

async fn serve(router: wafi_http::router::Router) -> SocketAddr {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        wafi_http::router::serve(
            listener,
            router,
        )
        .await
        .unwrap()
    });
    addr
}

/// A WaFi-style backend serving `model`.
async fn mock_backend(model: &str, node: &str) -> SocketAddr {
    let args = MockArgs {
        listen: "127.0.0.1:0".parse().unwrap(),
        model: model.into(),
        api_key_file: None,
        ttft_ms: 5,
        tokens_per_second: 1000,
        default_max_tokens: 3,
        max_running: 16,
        node_id: node.into(),
    };
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let router = wafi_mock_llm::router(MockState::new(args, None));
    tokio::spawn(async move { wafi_http::router::serve(listener, router).await.unwrap() });
    addr
}

/// An external OpenAI-compatible provider. Requires `api-key: pk`; answers
/// with the model it received; model "busy" returns 429.
#[derive(Default)]
struct ProviderLog {
    models: Vec<String>,
}

async fn mock_provider(log: Arc<Mutex<ProviderLog>>) -> SocketAddr {
    let handler = move |headers: HeaderMap, Json(body): Json<Value>| {
        let log = log.clone();
        async move {
            if headers.get("api-key").and_then(|v| v.to_str().ok()) != Some("pk") {
                return (StatusCode::UNAUTHORIZED, "bad key").into_response();
            }
            let model = body["model"].as_str().unwrap_or_default().to_string();
            log.lock().unwrap().models.push(model.clone());
            if model == "busy" {
                return (StatusCode::TOO_MANY_REQUESTS, "slow down").into_response();
            }
            Json(json!({
                "id": "x", "object": "chat.completion", "model": model,
                "choices": [{"index": 0, "message": {"role": "assistant", "content": format!("provider:{model}")}, "finish_reason": "stop"}],
                "usage": {"prompt_tokens": 2, "completion_tokens": 3, "total_tokens": 5},
            }))
            .into_response()
        }
    };
    serve(wafi_http::router::Router::new().route("/v1/chat/completions", wafi_http::router::post(handler))).await
}

struct Issuer {
    key: RsaKeyPair,
}

impl Issuer {
    fn new() -> Self {
        Self {
            key: RsaKeyPair::generate(KeySize::Rsa2048).unwrap(),
        }
    }

    async fn jwks_url(&self) -> String {
        let jwks = self.jwks();
        let addr = serve(wafi_http::router::Router::new().route(
            "/keys",
            wafi_http::router::get(move || async move { Json(jwks) }),
        ))
        .await;
        format!("http://{addr}/keys")
    }

    fn token(&self, aud: &str, oid: &str) -> String {
        let now = wafi_common::util::unix_now() as i64;
        self.sign(
            &json!({"aud": aud, "iss": format!("https://sts.windows.net/{TENANT}/"), "tid": TENANT,
            "oid": oid, "upn": "dev@example.com", "nbf": now - 5, "exp": now + 600}),
        )
    }

    fn jwks(&self) -> Value {
        let public = aws_lc_rs::rsa::PublicKeyComponents::<Vec<u8>>::from(self.key.public_key());
        json!({"keys": [{"kty": "RSA", "kid": "k1",
            "n": wafi_common::base64::encode_url(&public.n), "e": wafi_common::base64::encode_url(&public.e)}]})
    }

    fn sign(&self, claims: &Value) -> String {
        let input = format!(
            "{}.{}",
            wafi_common::base64::encode_url(
                json!({"alg": "RS256", "kid": "k1", "typ": "JWT"}).to_string()
            ),
            wafi_common::base64::encode_url(claims.to_string())
        );
        let mut sig = vec![0; self.key.public_modulus_len()];
        self.key
            .sign(
                &aws_lc_rs::signature::RSA_PKCS1_SHA256,
                &aws_lc_rs::rand::SystemRandom::new(),
                input.as_bytes(),
                &mut sig,
            )
            .unwrap();
        format!("{input}.{}", wafi_common::base64::encode_url(sig))
    }
}

struct Gateway {
    url: String,
    secret: String,
    http: reqwest::Client,
}

async fn gateway(mut config: Config) -> Gateway {
    let dir = std::env::temp_dir().join(format!(
        "wafi-routing-{}-{}",
        std::process::id(),
        fastrand_id()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    for provider in &mut config.providers {
        if let ProviderAuth::ApiKey { key_file, .. } = &mut provider.auth {
            *key_file = dir.join("provider.key");
            std::fs::write(&*key_file, "pk\n").unwrap();
        }
    }
    let (entry, secret) = new_key("test", 10_000, 10_000_000, 32, None);
    let gw = build(Settings {
        auth: AuthConfig {
            entra: config.entra,
            oauth: config.oauth,
            ..Default::default()
        },
        llm: LlmConfig {
            providers: config.providers,
            models: config.models,
            pools: config.pools,
            ..Default::default()
        },
        ..Settings::new(Default::default(), KeyStore::from_entries(vec![entry]))
    })
    .unwrap();
    let addr = serve(public_router(gw)).await;
    Gateway {
        url: format!("http://{addr}"),
        secret,
        http: reqwest::Client::new(),
    }
}

fn fastrand_id() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos() as u64
}

fn provider(base: SocketAddr) -> Provider {
    Provider {
        name: "aoai".into(),
        base_url: format!("http://{base}/v1"),
        auth: ProviderAuth::ApiKey {
            key_file: "set-by-test".into(),
            header: "api-key".into(),
        },
        headers: Default::default(),
    }
}

fn target_pool(pool: &str) -> Target {
    Target {
        pool: Some(pool.into()),
        provider: None,
        model: None,
        weight: 1,
    }
}

fn target_provider(model: &str) -> Target {
    Target {
        pool: None,
        provider: Some("aoai".into()),
        model: Some(model.into()),
        weight: 1,
    }
}

impl Gateway {
    async fn chat(&self, model: &str) -> (StatusCode, Value) {
        let resp = self
            .http
            .post(format!("{}/v1/chat/completions", self.url))
            .bearer_auth(&self.secret)
            .json(&json!({"model": model, "messages": [{"role": "user", "content": "hi"}]}))
            .send()
            .await
            .unwrap();
        let status = StatusCode::from_u16(resp.status().as_u16()).unwrap();
        (status, resp.json().await.unwrap_or(Value::Null))
    }
}

fn content(body: &Value) -> &str {
    body["choices"][0]["message"]["content"]
        .as_str()
        .unwrap_or_default()
}

#[tokio::test]
async fn falls_back_to_provider_and_rewrites_model() {
    let log = Arc::new(Mutex::new(ProviderLog::default()));
    let p = mock_provider(log.clone()).await;
    let gw = gateway(Config {
        providers: vec![provider(p)],
        models: vec![ModelRoute {
            name: "chat".into(),
            strategy: Strategy::Priority,
            targets: vec![target_pool("llama"), target_provider("gpt-4o-mini")],
        }],
        ..Config::default()
    })
    .await;
    let (status, body) = gw.chat("chat").await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(content(&body), "provider:gpt-4o-mini");
    assert_eq!(log.lock().unwrap().models, ["gpt-4o-mini"]);
}

#[tokio::test]
async fn prefers_pool_when_it_has_capacity() {
    let log = Arc::new(Mutex::new(ProviderLog::default()));
    let p = mock_provider(log.clone()).await;
    let backend = mock_backend("llama", "static-a").await;
    let gw = gateway(Config {
        providers: vec![provider(p)],
        pools: vec![StaticPool {
            name: "llama".into(),
            backends: vec![format!("http://{backend}")],
        }],
        models: vec![ModelRoute {
            name: "chat".into(),
            strategy: Strategy::Priority,
            targets: vec![target_pool("llama"), target_provider("gpt-4o-mini")],
        }],
        ..Config::default()
    })
    .await;
    let (status, body) = gw.chat("chat").await;
    assert_eq!(status, 200, "{body}");
    assert!(content(&body).starts_with("static-a-t0"), "{body}");
    assert!(
        log.lock().unwrap().models.is_empty(),
        "provider must not be used"
    );
}

#[tokio::test]
async fn rate_limited_target_fails_over() {
    let log = Arc::new(Mutex::new(ProviderLog::default()));
    let p = mock_provider(log.clone()).await;
    let backend = mock_backend("llama", "static-a").await;
    let gw = gateway(Config {
        providers: vec![provider(p)],
        pools: vec![StaticPool {
            name: "llama".into(),
            backends: vec![format!("http://{backend}")],
        }],
        models: vec![ModelRoute {
            name: "chat".into(),
            strategy: Strategy::Priority,
            targets: vec![target_provider("busy"), target_pool("llama")],
        }],
        ..Config::default()
    })
    .await;
    let (status, body) = gw.chat("chat").await;
    assert_eq!(status, 200, "{body}");
    assert!(content(&body).starts_with("static-a"), "{body}");
    assert_eq!(log.lock().unwrap().models, ["busy"]);

    // Only a rate-limited target: the client sees 429, not a gateway error.
    let gw = gateway(Config {
        providers: vec![provider(p)],
        models: vec![ModelRoute {
            name: "only".into(),
            strategy: Strategy::Priority,
            targets: vec![target_provider("busy")],
        }],
        ..Config::default()
    })
    .await;
    let (status, body) = gw.chat("only").await;
    assert_eq!(status, 429, "{body}");
}

#[tokio::test]
async fn publishes_only_configured_model_names() {
    let backend = mock_backend("llama", "a").await;
    let gw = gateway(Config {
        pools: vec![StaticPool {
            name: "llama".into(),
            backends: vec![format!("http://{backend}")],
        }],
        models: vec![ModelRoute {
            name: "chat".into(),
            strategy: Strategy::Priority,
            targets: vec![target_pool("llama")],
        }],
        ..Config::default()
    })
    .await;
    assert_eq!(
        gw.chat("llama").await.0,
        404,
        "pool names are internal once models are configured"
    );
    assert_eq!(gw.chat("chat").await.0, 200);
    let models: Value = gw
        .http
        .get(format!("{}/v1/models", gw.url))
        .bearer_auth(&gw.secret)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(models["data"].as_array().unwrap().len(), 1);
    assert_eq!(models["data"][0]["id"], "chat");
}

#[tokio::test]
async fn azure_openai_url_style_and_api_key_header() {
    let backend = mock_backend("llama", "a").await;
    let gw = gateway(Config {
        pools: vec![StaticPool {
            name: "llama".into(),
            backends: vec![format!("http://{backend}")],
        }],
        ..Config::default()
    })
    .await;
    let url = format!(
        "{}/openai/deployments/llama/chat/completions?api-version=2024-10-21",
        gw.url
    );
    let resp = gw
        .http
        .post(&url)
        .header("api-key", &gw.secret)
        .json(&json!({"messages": [{"role": "user", "content": "hi"}]}))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    // Other query parameters stay rejected, as does api-version on /v1 paths.
    let bad = format!(
        "{}/openai/deployments/llama/chat/completions?debug=1",
        gw.url
    );
    let resp = gw
        .http
        .post(&bad)
        .header("api-key", &gw.secret)
        .json(&json!({"messages": [{"role": "user", "content": "hi"}]}))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 400);
    let resp = gw
        .http
        .post(format!("{}/v1/chat/completions?api-version=1", gw.url))
        .header("api-key", &gw.secret)
        .json(&json!({"model": "llama", "messages": [{"role": "user", "content": "hi"}]}))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 400);
    // The v1 Azure path works with the model in the body.
    let resp = gw
        .http
        .post(format!("{}/openai/v1/chat/completions", gw.url))
        .header("api-key", &gw.secret)
        .json(&json!({"model": "llama", "messages": [{"role": "user", "content": "hi"}]}))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
}

#[tokio::test]
async fn entra_tokens_authenticate_like_azure_openai() {
    let backend = mock_backend("llama", "a").await;
    let issuer = Issuer::new();
    let gw = gateway(Config {
        pools: vec![StaticPool {
            name: "llama".into(),
            backends: vec![format!("http://{backend}")],
        }],
        entra: Some(Entra {
            tenants: vec![TENANT.into()],
            audiences: vec![AUDIENCE.into()],
            required_roles: vec![],
            allowed_object_ids: vec![],
            models: Some(vec!["llama".into()]),
            rpm: 2,
            tpm: 1_000_000,
            max_concurrency: 4,
            jwks_url: issuer.jwks_url().await,
        }),
        ..Config::default()
    })
    .await;
    let chat = |token: String| {
        gw.http
            .post(format!(
                "{}/openai/deployments/llama/chat/completions?api-version=2024-10-21",
                gw.url
            ))
            .bearer_auth(token)
            .json(&json!({"messages": [{"role": "user", "content": "hi"}]}))
            .send()
    };
    let good = issuer.token(AUDIENCE, "oid-1");
    assert_eq!(chat(good.clone()).await.unwrap().status(), 200);
    // Per-principal limits apply (rpm = 2).
    assert_eq!(chat(good.clone()).await.unwrap().status(), 200);
    assert_eq!(chat(good).await.unwrap().status(), 429);
    // Wrong audience and forged tokens are rejected as invalid tokens.
    let resp = chat(issuer.token("api://other", "oid-2")).await.unwrap();
    assert_eq!(resp.status(), 401);
    let body: Value = resp.json().await.unwrap();
    assert_eq!(body["error"]["code"], "invalid_token");
    let forged = Issuer::new().token(AUDIENCE, "oid-3");
    assert_eq!(chat(forged).await.unwrap().status(), 401);
    // WaFi keys keep working next to Entra.
    assert_eq!(gw.chat("llama").await.0, 200);
}

#[tokio::test]
async fn managed_identity_tokens_are_fetched_once_and_sent() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    // Fake instance metadata service: counts token requests.
    let imds_calls = Arc::new(AtomicUsize::new(0));
    let calls = imds_calls.clone();
    let imds = serve(wafi_http::router::Router::new().route(
        "/token",
        wafi_http::router::get(move |headers: HeaderMap| {
            let calls = calls.clone();
            async move {
                assert_eq!(headers.get("metadata").unwrap(), "true");
                calls.fetch_add(1, Ordering::SeqCst);
                tokio::time::sleep(std::time::Duration::from_millis(200)).await;
                Json(json!({"access_token": "mi-token", "expires_in": "3600"}))
            }
        }),
    ))
    .await;
    // SAFETY: set before any gateway in this test binary reads it.
    unsafe { std::env::set_var("WAFI_IMDS_ENDPOINT", format!("http://{imds}/token")) };
    // Provider that only accepts the managed identity token.
    let seen = Arc::new(Mutex::new(Vec::<String>::new()));
    let seen2 = seen.clone();
    let provider_addr = serve(wafi_http::router::Router::new().route(
        "/v1/chat/completions",
        wafi_http::router::post(move |headers: HeaderMap| {
            let seen = seen2.clone();
            async move {
                let auth = headers.get("authorization").and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
                seen.lock().unwrap().push(auth.clone());
                if auth != "Bearer mi-token" {
                    return (StatusCode::UNAUTHORIZED, "no").into_response();
                }
                Json(json!({"choices": [{"index": 0, "message": {"role": "assistant", "content": "ok"}}],
                    "usage": {"prompt_tokens": 1, "completion_tokens": 1}})).into_response()
            }
        }),
    ))
    .await;
    let gw = gateway(Config {
        providers: vec![Provider {
            name: "aoai".into(),
            base_url: format!("http://{provider_addr}/v1"),
            auth: ProviderAuth::ManagedIdentity {
                resource: AUDIENCE.into(),
                client_id: None,
            },
            headers: Default::default(),
        }],
        models: vec![ModelRoute {
            name: "chat".into(),
            strategy: Strategy::Priority,
            targets: vec![target_provider("gpt")],
        }],
        ..Config::default()
    })
    .await;
    let results = futures_util::future::join_all((0..20).map(|_| gw.chat("chat"))).await;
    assert!(
        results.iter().all(|(status, _)| *status == 200),
        "{results:?}"
    );
    assert_eq!(
        imds_calls.load(Ordering::SeqCst),
        1,
        "concurrent requests share one token fetch"
    );
    assert!(seen.lock().unwrap().iter().all(|a| a == "Bearer mi-token"));
}

#[tokio::test]
async fn any_oauth_provider_authenticates_by_jwt_or_introspection() {
    let backend = mock_backend("llama", "a").await;
    let other_backend = mock_backend("other", "b").await;
    let issuer = Issuer::new();
    // An identity provider: OpenID discovery, keys, introspection (only
    // `opaque-good` is active).
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let (discovery, jwks) = (
        json!({"issuer": base, "jwks_uri": format!("{base}/keys")}),
        issuer.jwks(),
    );
    let idp = wafi_http::router::Router::new()
        .route(
            "/.well-known/openid-configuration",
            wafi_http::router::get(move || async move { Json(discovery) }),
        )
        .route(
            "/keys",
            wafi_http::router::get(move || async move { Json(jwks) }),
        )
        .route(
            "/introspect",
            wafi_http::router::post(|body: String| async move {
                Json(if body.contains("token=opaque-good") {
                    json!({"active": true, "sub": "svc-7", "aud": "api://wafi"})
                } else {
                    json!({"active": false})
                })
            }),
        );
    tokio::spawn(async move { wafi_http::router::serve(listener, idp).await.unwrap() });
    let secret = std::env::temp_dir().join(format!("wafi-oauth-secret-{}", fastrand_id()));
    std::fs::write(&secret, "s3cret").unwrap();
    let oauth = |text: String| -> OAuth { toml::from_str(&text).unwrap() };
    let gw = gateway(Config {
        pools: vec![
            StaticPool {
                name: "llama".into(),
                backends: vec![format!("http://{backend}")],
            },
            StaticPool {
                name: "other".into(),
                backends: vec![format!("http://{other_backend}")],
            },
        ],
        oauth: vec![
            oauth(format!(
                "name = \"okta\"\nissuer = \"{base}\"\naudiences = [\"api://wafi\"]\nmodels = [\"llama\"]\n"
            )),
            oauth(format!(
                "name = \"corp\"\naudiences = [\"api://wafi\"]\n\
                 introspection = {{ url = \"{base}/introspect\", client_id = \"gw\", client_secret_file = \"{}\" }}\n",
                secret.display()
            )),
        ],
        ..Config::default()
    })
    .await;
    let chat = |token: String, model: &'static str| {
        gw.http
            .post(format!("{}/v1/chat/completions", gw.url))
            .bearer_auth(token)
            .json(&json!({"model": model, "messages": [{"role": "user", "content": "hi"}]}))
            .send()
    };
    let now = wafi_common::util::unix_now() as i64;
    let jwt =
        issuer.sign(&json!({"iss": base, "aud": "api://wafi", "sub": "user-1", "exp": now + 600}));
    assert_eq!(chat(jwt.clone(), "llama").await.unwrap().status(), 200);
    // The provider's model list applies to its callers (other models are
    // not found, as for API keys).
    assert_eq!(chat(jwt, "other").await.unwrap().status(), 404);
    let wrong_aud =
        issuer.sign(&json!({"iss": base, "aud": "api://else", "sub": "user-1", "exp": now + 600}));
    let resp = chat(wrong_aud, "llama").await.unwrap();
    assert_eq!(resp.status(), 401);
    assert_eq!(
        resp.json::<Value>().await.unwrap()["error"]["code"],
        "invalid_token"
    );
    assert_eq!(
        chat("opaque-good".into(), "other").await.unwrap().status(),
        200
    );
    assert_eq!(
        chat("opaque-revoked".into(), "llama")
            .await
            .unwrap()
            .status(),
        401
    );
    // WaFi keys keep working next to OAuth.
    assert_eq!(gw.chat("llama").await.0, 200);
    std::fs::remove_file(secret).unwrap();
}

#[tokio::test]
async fn unreachable_introspection_is_503_not_a_lockout() {
    let backend = mock_backend("llama", "a").await;
    let secret = std::env::temp_dir().join(format!("wafi-oauth-secret-{}", fastrand_id()));
    std::fs::write(&secret, "s3cret").unwrap();
    let gw = gateway(Config {
        pools: vec![StaticPool {
            name: "llama".into(),
            backends: vec![format!("http://{backend}")],
        }],
        oauth: vec![toml::from_str(&format!(
            "name = \"corp\"\naudiences = [\"api://wafi\"]\n\
             introspection = {{ url = \"http://127.0.0.1:1/introspect\", client_id = \"gw\", client_secret_file = \"{}\" }}\n",
            secret.display()
        ))
        .unwrap()],
        ..Config::default()
    })
    .await;
    for _ in 0..12 {
        let resp = gw
            .http
            .post(format!("{}/v1/chat/completions", gw.url))
            .bearer_auth("opaque-token")
            .json(&json!({"model": "llama", "messages": [{"role": "user", "content": "hi"}]}))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 503);
        assert_eq!(
            resp.json::<Value>().await.unwrap()["error"]["code"],
            "auth_unavailable"
        );
    }
    // The client was not locked out for the provider's outage.
    assert_eq!(gw.chat("llama").await.0, 200);
    std::fs::remove_file(secret).unwrap();
}
