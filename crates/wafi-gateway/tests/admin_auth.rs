//! Operators of the admin API: roles from an identity provider's tokens,
//! the console's sign-in (authorization code with PKCE) and sessions,
//! CSRF protection of cookie writes, and the audit of every write.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair};
use serde_json::{Value, json};
use sha2::Digest;
use wafi_auth::keys::KeyStore;
use wafi_core::config::{Config, SecurityConfig};
use wafi_core::{admin_router, public_router};
use wafi_gateway::{Settings, build};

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

const CLIENT: &str = "wafi-admin-app";

/// A fake OpenID Connect provider: discovery, keys, and a token endpoint
/// that answers the code `good` with an ID token for `roles` (checking the
/// PKCE verifier against the challenge the authorization step saw).
struct Idp {
    issuer: String,
    key: Arc<EcdsaKeyPair>,
    challenge: Arc<Mutex<Option<String>>>,
    roles: Arc<Mutex<Vec<String>>>,
}

impl Idp {
    async fn start() -> Self {
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
        let key = Arc::new(
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref()).unwrap(),
        );
        let public = key.public_key().as_ref().to_vec();
        let jwk = json!({"kty": "EC", "crv": "P-256", "kid": "k1", "alg": "ES256", "use": "sig",
            "x": wafi_common::base64::encode_url(&public[1..33]), "y": wafi_common::base64::encode_url(&public[33..65])});
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let issuer = format!("http://{}", listener.local_addr().unwrap());
        let challenge: Arc<Mutex<Option<String>>> = Arc::default();
        let roles: Arc<Mutex<Vec<String>>> = Arc::default();
        let idp = Self {
            issuer: issuer.clone(),
            key: key.clone(),
            challenge: challenge.clone(),
            roles: roles.clone(),
        };
        let signer = idp.signer();
        let discovery = json!({
            "issuer": issuer,
            "jwks_uri": format!("{issuer}/keys"),
            "authorization_endpoint": format!("{issuer}/authorize"),
            "token_endpoint": format!("{issuer}/token"),
        });
        let app = wafi_http::router::Router::new()
            .route(
                "/.well-known/openid-configuration",
                wafi_http::router::get(move || async move { wafi_http::router::Json(discovery) }),
            )
            .route(
                "/keys",
                wafi_http::router::get(move || async move { wafi_http::router::Json(json!({"keys": [jwk]})) }),
            )
            .route(
                "/token",
                wafi_http::router::post(move |body: String| {
                    let (challenge, roles, signer) = (challenge.clone(), roles.clone(), signer.clone());
                    async move {
                        let form: Vec<(String, String)> = serde_urlencoded::from_str(&body).unwrap();
                        let get = |k: &str| form.iter().find(|(n, _)| n == k).map(|(_, v)| v.clone());
                        assert_eq!(get("grant_type").as_deref(), Some("authorization_code"));
                        assert_eq!(get("client_id").as_deref(), Some(CLIENT));
                        let verifier = get("code_verifier").unwrap();
                        let expected = challenge.lock().unwrap().clone().unwrap();
                        let computed = wafi_common::base64::encode_url(sha2::Sha256::digest(verifier.as_bytes()));
                        if get("code").as_deref() != Some("good") || computed != expected {
                            return (http::StatusCode::BAD_REQUEST, wafi_http::router::Json(json!({"error": "invalid_grant"})));
                        }
                        let roles = roles.lock().unwrap().clone();
                        let token = signer(json!({"aud": CLIENT, "sub": "u-7", "preferred_username": "ann@example.com", "roles": roles}));
                        (http::StatusCode::OK, wafi_http::router::Json(json!({"id_token": token, "access_token": "opaque"})))
                    }
                }),
            );
        tokio::spawn(async move { wafi_http::router::serve(listener, app).await.unwrap() });
        idp
    }

    /// Signs claims (issuer, times added) as ES256.
    fn signer(&self) -> Arc<dyn Fn(Value) -> String + Send + Sync> {
        let (key, issuer) = (self.key.clone(), self.issuer.clone());
        Arc::new(move |mut claims: Value| {
            let now = wafi_common::util::unix_now() as i64;
            let obj = claims.as_object_mut().unwrap();
            obj.entry("iss").or_insert(json!(issuer));
            obj.entry("exp").or_insert(json!(now + 600));
            obj.entry("iat").or_insert(json!(now));
            let header = wafi_common::base64::encode_url(
                json!({"alg": "ES256", "kid": "k1", "typ": "JWT"}).to_string(),
            );
            let payload = wafi_common::base64::encode_url(claims.to_string());
            let input = format!("{header}.{payload}");
            let sig = key.sign(&SystemRandom::new(), input.as_bytes()).unwrap();
            format!("{input}.{}", wafi_common::base64::encode_url(sig.as_ref()))
        })
    }

    fn token(&self, roles: &[&str]) -> String {
        (self.signer())(
            json!({"aud": CLIENT, "sub": format!("user-{}", roles.join("+")), "preferred_username": "bob@example.com", "roles": roles}),
        )
    }
}

struct Admin {
    base: String,
    dir: std::path::PathBuf,
    http: reqwest::Client,
}

async fn start(idp: &Idp) -> Admin {
    let dir = std::env::temp_dir().join(format!("wafi-admin-{}", wafi_common::rand::u64(..)));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("policy.toml"), "").unwrap();
    let config = Config {
        security: SecurityConfig {
            policy_file: Some(dir.join("policy.toml")),
            audit_log: Some(dir.join("audit.jsonl")),
            state_dir: Some(dir.join("state")),
            redis: None,
            exporters: vec![],
            policy_channel: Default::default(),
        },
        ..Config::default()
    };
    let mut settings = Settings::new(config, KeyStore::from_entries(vec![]));
    settings.admin_token = "the-admin-token".into();
    settings.auth.admin_auth = Some(
        toml::from_str(&format!(
            "issuer = \"{}\"\nclient_id = \"{CLIENT}\"\nredirect_url = \"http://localhost/admin/ui/callback\"\n",
            idp.issuer
        ))
        .unwrap(),
    );
    let gw = build(settings).unwrap();
    gw.spawn_tasks();
    let _ = serve(public_router(gw.clone())).await;
    Admin {
        base: format!("http://{}", serve(admin_router(gw)).await),
        dir,
        http: reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap(),
    }
}

impl Admin {
    async fn call(&self, method: reqwest::Method, path: &str, bearer: Option<&str>) -> u16 {
        let mut req = self
            .http
            .request(method, format!("{}{path}", self.base))
            .json(&json!({"secs": 60}));
        if let Some(token) = bearer {
            req = req.bearer_auth(token);
        }
        req.send().await.unwrap().status().as_u16()
    }

    async fn audit(&self) -> Vec<Value> {
        for _ in 0..50 {
            let text = std::fs::read_to_string(self.dir.join("audit.jsonl")).unwrap_or_default();
            let events: Vec<Value> = text
                .lines()
                .filter_map(|l| serde_json::from_str(l).ok())
                .collect();
            if events.iter().any(|e| e["operator"].is_string()) {
                return events;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        vec![]
    }
}

#[tokio::test]
async fn roles_decide_what_operators_may_do() {
    let idp = Idp::start().await;
    let admin = start(&idp).await;
    let reader = idp.token(&["WaFi.Reader"]);
    let operator = idp.token(&["WaFi.Operator"]);
    let security = idp.token(&["WaFi.Reader", "WaFi.SecurityAdmin"]);
    let nobody = idp.token(&["Something.Else"]);
    use reqwest::Method;
    let ban = "/admin/v1/security/bans/198.51.100.9";
    let reset = "/admin/v1/security/reputation/198.51.100.9";

    assert_eq!(
        admin
            .call(Method::GET, "/admin/v1/security/bans", Some(&reader))
            .await,
        200
    );
    assert_eq!(admin.call(Method::PUT, ban, Some(&reader)).await, 403);
    assert_eq!(admin.call(Method::PUT, ban, Some(&operator)).await, 200);
    assert_eq!(
        admin.call(Method::DELETE, reset, Some(&operator)).await,
        403
    );
    assert_eq!(
        admin.call(Method::DELETE, reset, Some(&security)).await,
        204
    );
    // No role, no token, a forged one: nothing.
    assert_eq!(
        admin
            .call(Method::GET, "/admin/v1/security/bans", Some(&nobody))
            .await,
        401
    );
    assert_eq!(
        admin
            .call(Method::GET, "/admin/v1/security/bans", None)
            .await,
        401
    );
    let forged = format!("{}x", &operator[..operator.len() - 1]);
    assert_eq!(
        admin
            .call(Method::GET, "/admin/v1/security/bans", Some(&forged))
            .await,
        401
    );
    let expired = (idp.signer())(
        json!({"aud": CLIENT, "sub": "u", "roles": ["WaFi.SecurityAdmin"], "exp": 1}),
    );
    assert_eq!(
        admin
            .call(Method::GET, "/admin/v1/security/bans", Some(&expired))
            .await,
        401
    );
    let other_app =
        (idp.signer())(json!({"aud": "another-app", "sub": "u", "roles": ["WaFi.SecurityAdmin"]}));
    assert_eq!(
        admin
            .call(Method::GET, "/admin/v1/security/bans", Some(&other_app))
            .await,
        401
    );
    // The admin token can do everything.
    assert_eq!(
        admin
            .call(Method::DELETE, reset, Some("the-admin-token"))
            .await,
        204
    );

    let who: Value = admin
        .http
        .get(format!("{}/admin/v1/whoami", admin.base))
        .bearer_auth(&operator)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(who["role"], "operator");
    assert_eq!(who["name"], "bob@example.com");

    // Every write is audited with who made it.
    let events = admin.audit().await;
    let writes: Vec<&Value> = events.iter().filter(|e| e["action"] == "admin").collect();
    assert!(writes.iter().any(|e| {
        e["path"] == ban
            && e["method"] == "PUT"
            && e["status"] == 200
            && e["operator"]
                .as_str()
                .unwrap()
                .starts_with("bob@example.com (oidc:")
    }));
    assert!(
        writes
            .iter()
            .any(|e| e["operator"] == "admin token (token)")
    );
}

#[tokio::test]
async fn the_console_signs_operators_in() {
    let idp = Idp::start().await;
    let admin = start(&idp).await;
    *idp.roles.lock().unwrap() = vec!["WaFi.Operator".into()];

    // 1. Off to the provider, with a state and a PKCE challenge.
    let login = admin
        .http
        .get(format!("{}/admin/ui/login", admin.base))
        .send()
        .await
        .unwrap();
    assert_eq!(login.status(), 302);
    let location = login.headers()["location"].to_str().unwrap().to_string();
    assert!(
        location.starts_with(&format!("{}/authorize?", idp.issuer)),
        "{location}"
    );
    let url = reqwest::Url::parse(&location).unwrap();
    let param = |k: &str| {
        url.query_pairs()
            .find(|(n, _)| n == k)
            .map(|(_, v)| v.into_owned())
    };
    assert_eq!(param("client_id").as_deref(), Some(CLIENT));
    assert_eq!(param("code_challenge_method").as_deref(), Some("S256"));
    *idp.challenge.lock().unwrap() = param("code_challenge");
    let state = param("state").unwrap();
    let pending = login.headers()["set-cookie"].to_str().unwrap();
    assert!(pending.contains("HttpOnly") && pending.contains("SameSite=Lax"));
    let pending = pending.split(';').next().unwrap().to_string();

    // 2. Back with a code: a session.
    let back = |code: &str, state: &str, cookie: &str| {
        admin
            .http
            .get(format!(
                "{}/admin/ui/callback?code={code}&state={state}",
                admin.base
            ))
            .header("cookie", cookie)
            .send()
    };
    assert_eq!(
        back("good", "forged-state", &pending)
            .await
            .unwrap()
            .status(),
        403
    );
    assert_eq!(back("good", &state, "").await.unwrap().status(), 403);
    let signed_in = back("good", &state, &pending).await.unwrap();
    assert_eq!(signed_in.status(), 302);
    assert_eq!(signed_in.headers()["location"], "/admin/ui/");
    let session = signed_in
        .headers()
        .get_all("set-cookie")
        .iter()
        .map(|v| v.to_str().unwrap())
        .find(|c| c.starts_with("wafi_admin="))
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_string();

    // 3. The session works; writes need the CSRF header.
    let who: Value = admin
        .http
        .get(format!("{}/admin/v1/whoami", admin.base))
        .header("cookie", &session)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(who["name"], "ann@example.com");
    assert_eq!(who["role"], "operator");
    let ban = format!("{}/admin/v1/security/bans/198.51.100.10", admin.base);
    let without = admin
        .http
        .put(&ban)
        .header("cookie", &session)
        .send()
        .await
        .unwrap();
    assert_eq!(without.status(), 403);
    let with = admin
        .http
        .put(&ban)
        .header("cookie", &session)
        .header("x-wafi-csrf", "1")
        .send()
        .await
        .unwrap();
    assert_eq!(with.status(), 200);
    // Beyond its role: refused.
    let reset = admin
        .http
        .delete(format!(
            "{}/admin/v1/security/reputation/198.51.100.10",
            admin.base
        ))
        .header("cookie", &session)
        .header("x-wafi-csrf", "1")
        .send()
        .await
        .unwrap();
    assert_eq!(reset.status(), 403);

    // 4. Signing out clears it, and revokes it: a copy of the cookie no
    // longer works either.
    let out = admin
        .http
        .post(format!("{}/admin/ui/logout", admin.base))
        .header("cookie", &session)
        .send()
        .await
        .unwrap();
    assert!(
        out.headers()["set-cookie"]
            .to_str()
            .unwrap()
            .contains("Max-Age=0")
    );
    let replayed = admin
        .http
        .get(format!("{}/admin/v1/whoami", admin.base))
        .header("cookie", &session)
        .send()
        .await
        .unwrap();
    assert_eq!(replayed.status(), 401);
    let events = admin.audit().await;
    assert!(
        events
            .iter()
            .any(|e| e["action"] == "sign_in" && e["detail"] == "operator")
    );
}

#[tokio::test]
async fn the_console_is_served_with_a_strict_policy() {
    let idp = Idp::start().await;
    let admin = start(&idp).await;
    let page = admin
        .http
        .get(format!("{}/admin/ui/", admin.base))
        .send()
        .await
        .unwrap();
    assert_eq!(page.status(), 200);
    let csp = page.headers()["content-security-policy"]
        .to_str()
        .unwrap()
        .to_string();
    assert!(
        csp.contains("script-src 'self'") && csp.contains("frame-ancestors 'none'"),
        "{csp}"
    );
    assert_eq!(page.headers()["x-frame-options"], "DENY");
    assert!(page.text().await.unwrap().contains("/admin/ui/app.js"));
    for (path, kind) in [
        ("/admin/ui/app.js", "text/javascript"),
        ("/admin/ui/app.css", "text/css"),
    ] {
        let file = admin
            .http
            .get(format!("{}{path}", admin.base))
            .send()
            .await
            .unwrap();
        assert_eq!(file.status(), 200);
        assert!(
            file.headers()["content-type"]
                .to_str()
                .unwrap()
                .starts_with(kind)
        );
    }
    let bare = admin
        .http
        .get(format!("{}/admin/ui", admin.base))
        .send()
        .await
        .unwrap();
    assert_eq!(bare.headers()["location"], "/admin/ui/");
    // The data behind it is not open.
    let data = admin
        .http
        .get(format!("{}/admin/v1/security/overview", admin.base))
        .send()
        .await
        .unwrap();
    assert_eq!(data.status(), 401);
}
