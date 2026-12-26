//! `[admin_auth]`: operators sign in to the admin API and console with an
//! identity provider — Microsoft Entra ID (`entra_tenant`) or any OpenID
//! Connect provider (`issuer`). Their role comes from a claim of their
//! token (Entra: app roles, `roles`): `WaFi.Reader`, `WaFi.Operator`,
//! `WaFi.SecurityAdmin` by default.
//!
//! - API calls: a bearer access token for this application.
//! - The console: `/admin/ui/login` starts an authorization-code sign-in with
//!   PKCE; `/admin/ui/callback` exchanges the code, checks the ID token and
//!   keeps the operator in a signed session cookie.

use std::path::PathBuf;
use std::sync::Arc;

use futures_util::future::BoxFuture;
use http::{HeaderMap, HeaderValue, StatusCode, header};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use wafi_core::App;
use wafi_core::admin_auth::{AdminAuthenticator, COOKIE, Operator, Role};
use wafi_http::router::{IntoResponse, Query, Response, Router, State, get, post};

use crate::oauth::{Provider, Validator};

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdminAuthConfig {
    /// Microsoft Entra ID: the tenant (its sign-in endpoints and keys).
    pub entra_tenant: Option<String>,
    /// Any OpenID Connect provider: its issuer (endpoints discovered under
    /// it unless given).
    pub issuer: Option<String>,
    pub authorization_endpoint: Option<String>,
    pub token_endpoint: Option<String>,
    pub jwks_url: Option<String>,
    /// The application registered for the gateway's administration.
    pub client_id: String,
    /// Its secret (a confidential client); PKCE alone without one.
    pub client_secret_file: Option<PathBuf>,
    /// Where the provider sends operators back: the admin listener's
    /// `/admin/ui/callback`, as registered (needed for the console).
    pub redirect_url: Option<String>,
    /// Token audiences accepted (default: the client ID and
    /// `api://<client ID>`).
    #[serde(default)]
    pub audiences: Vec<String>,
    #[serde(default = "default_roles_claim")]
    pub roles_claim: String,
    #[serde(default)]
    pub roles: RoleNames,
    #[serde(default = "default_session_hours")]
    pub session_hours: u64,
}

/// Claim values granting each role.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RoleNames {
    #[serde(default = "default_reader")]
    pub reader: Vec<String>,
    #[serde(default = "default_operator")]
    pub operator: Vec<String>,
    #[serde(default = "default_security_admin")]
    pub security_admin: Vec<String>,
}

impl Default for RoleNames {
    fn default() -> Self {
        Self {
            reader: default_reader(),
            operator: default_operator(),
            security_admin: default_security_admin(),
        }
    }
}

fn default_roles_claim() -> String {
    "roles".into()
}
fn default_session_hours() -> u64 {
    8
}
fn default_reader() -> Vec<String> {
    vec!["WaFi.Reader".into()]
}
fn default_operator() -> Vec<String> {
    vec!["WaFi.Operator".into()]
}
fn default_security_admin() -> Vec<String> {
    vec!["WaFi.SecurityAdmin".into()]
}

impl AdminAuthConfig {
    fn cookie_secure(&self) -> &'static str {
        let is_http_loopback = self
            .redirect_url
            .as_deref()
            .and_then(|u| wafi_http::url::Url::parse(u).ok())
            .is_some_and(|p| p.scheme() == "http");
        if is_http_loopback { "" } else { "; Secure" }
    }

    pub fn validate(&self) -> anyhow::Result<()> {
        anyhow::ensure!(
            self.entra_tenant.is_some() != self.issuer.is_some(),
            "admin_auth: entra_tenant or issuer, one of them"
        );
        if let Some(tenant) = &self.entra_tenant {
            anyhow::ensure!(
                !tenant.is_empty()
                    && tenant
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_')),
                "admin_auth.entra_tenant has invalid characters"
            );
        }
        anyhow::ensure!(!self.client_id.is_empty(), "admin_auth.client_id is empty");
        anyhow::ensure!(
            (1..=24 * 7).contains(&self.session_hours),
            "admin_auth.session_hours must be 1-168"
        );
        if let Some(url) = &self.issuer {
            crate::config::validate_auth_url(url, "admin_auth.issuer")?;
        }
        if let Some(url) = &self.authorization_endpoint {
            crate::config::validate_auth_url(url, "admin_auth.authorization_endpoint")?;
        }
        if let Some(url) = &self.token_endpoint {
            crate::config::validate_auth_url(url, "admin_auth.token_endpoint")?;
        }
        if let Some(url) = &self.jwks_url {
            crate::config::validate_auth_url(url, "admin_auth.jwks_url")?;
        }
        if let Some(url) = &self.redirect_url {
            crate::config::validate_auth_url(url, "admin_auth.redirect_url")?;
        }
        Ok(())
    }

    fn entra_base(&self) -> Option<String> {
        self.entra_tenant
            .as_ref()
            .map(|t| format!("https://login.microsoftonline.com/{t}"))
    }

    /// The provider as the token validator applies it.
    fn provider(&self) -> Provider {
        let (issuers, jwks_url, subject) = match self.entra_base() {
            Some(base) => (
                vec![
                    format!("{base}/v2.0"),
                    format!(
                        "https://sts.windows.net/{}/",
                        self.entra_tenant.as_deref().unwrap_or_default()
                    ),
                ],
                Some(format!("{base}/discovery/v2.0/keys")),
                "oid",
            ),
            None => (
                self.issuer.iter().cloned().collect(),
                self.jwks_url.clone(),
                "sub",
            ),
        };
        let audiences = if self.audiences.is_empty() {
            vec![self.client_id.clone(), format!("api://{}", self.client_id)]
        } else {
            self.audiences.clone()
        };
        Provider {
            name: if self.entra_tenant.is_some() {
                "entra"
            } else {
                "oidc"
            }
            .into(),
            issuers,
            jwks_url,
            introspection: None,
            audiences,
            subject_claim: subject.into(),
            name_claims: ["preferred_username", "upn", "email", "name", "unique_name"]
                .map(String::from)
                .to_vec(),
            required_scopes: vec![],
            required_roles: vec![],
            roles_claim: self.roles_claim.clone(),
            allowed_subjects: vec![],
            required_claims: Default::default(),
            models: None,
            rpm: 0,
            tpm: 0,
            max_concurrency: 0,
        }
    }
}

/// The running sign-in.
pub struct AdminAuth {
    config: AdminAuthConfig,
    validator: Arc<Validator>,
    secret: Option<String>,
    app: Arc<App>,
}

impl AdminAuth {
    pub fn new(app: Arc<App>, config: AdminAuthConfig) -> anyhow::Result<Arc<Self>> {
        config.validate()?;
        let secret = config
            .client_secret_file
            .as_deref()
            .map(wafi_common::util::read_secret)
            .transpose()?;
        let validator = Validator::new(vec![config.provider()], app.client.clone())?;
        Ok(Arc::new(Self {
            config,
            validator,
            secret,
            app,
        }))
    }

    pub fn spawn_tasks(&self) {
        self.validator.spawn_refresher();
    }

    /// The highest role a token's role claim grants.
    fn role(&self, roles: &[String]) -> Option<Role> {
        let names = &self.config.roles;
        let has = |list: &[String]| list.iter().any(|r| roles.contains(r));
        if has(&names.security_admin) {
            Some(Role::SecurityAdmin)
        } else if has(&names.operator) {
            Some(Role::Operator)
        } else if has(&names.reader) {
            Some(Role::Reader)
        } else {
            None
        }
    }

    /// The operator a token is (any valid token of the provider with a role).
    pub async fn operator(&self, token: &str) -> Option<Operator> {
        let principal = self.validator.validate(token).await.ok()?;
        let role = self.role(&principal.roles)?;
        Some(Operator {
            id: principal.id,
            name: principal.name,
            role,
        })
    }

    /// The provider's endpoints (from discovery for a generic issuer).
    async fn endpoints(&self) -> anyhow::Result<(String, String)> {
        if let Some(base) = self.config.entra_base() {
            return Ok((
                format!("{base}/oauth2/v2.0/authorize"),
                format!("{base}/oauth2/v2.0/token"),
            ));
        }
        if let (Some(a), Some(t)) = (
            &self.config.authorization_endpoint,
            &self.config.token_endpoint,
        ) {
            return Ok((a.clone(), t.clone()));
        }
        let issuer = self.config.issuer.as_deref().unwrap_or_default();
        let doc: serde_json::Value = self
            .app
            .client
            .get(format!(
                "{}/.well-known/openid-configuration",
                issuer.trim_end_matches('/')
            ))
            .timeout(std::time::Duration::from_secs(10))
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?;
        anyhow::ensure!(
            doc.get("issuer").and_then(serde_json::Value::as_str) == Some(issuer),
            "{issuer}: discovery document issuer {:?} does not match configured issuer",
            doc.get("issuer")
        );
        let field = |name: &str| -> anyhow::Result<String> {
            let value = doc[name]
                .as_str()
                .ok_or_else(|| anyhow::anyhow!("{issuer}: no {name}"))?;
            crate::config::validate_auth_url(value, &format!("discovered {name}"))?;
            Ok(value.to_string())
        };
        Ok((
            self.config
                .authorization_endpoint
                .clone()
                .map_or_else(|| field("authorization_endpoint"), Ok)?,
            self.config
                .token_endpoint
                .clone()
                .map_or_else(|| field("token_endpoint"), Ok)?,
        ))
    }

    fn secure(&self) -> &'static str {
        self.config.cookie_secure()
    }
}

struct Authenticator(Arc<AdminAuth>);

impl AdminAuthenticator for Authenticator {
    fn bearer<'a>(&'a self, token: &'a str) -> BoxFuture<'a, Option<Operator>> {
        Box::pin(self.0.operator(token))
    }

    fn login_routes(&self) -> Option<Router> {
        self.0.config.redirect_url.as_ref()?;
        Some(
            Router::new()
                .route("/admin/ui/login", get(login))
                .route("/admin/ui/callback", get(callback))
                .route("/admin/ui/logout", post(logout))
                .with_state(self.0.clone()),
        )
    }
}

pub fn authenticator(auth: &Arc<AdminAuth>) -> Arc<dyn AdminAuthenticator> {
    Arc::new(Authenticator(auth.clone()))
}

/// What the sign-in keeps between its two steps (signed cookie).
#[derive(Serialize, Deserialize)]
struct Pending {
    state: String,
    verifier: String,
    exp: u64,
}

const LOGIN_COOKIE: &str = "wafi_login";

fn random(bytes: usize) -> String {
    let mut buf = vec![0u8; bytes];
    getrandom::fill(&mut buf).expect("random bytes");
    wafi_common::base64::encode_url(buf)
}

fn redirect(to: &str) -> Response {
    let mut response = StatusCode::FOUND.into_response();
    if let Ok(v) = HeaderValue::from_str(to) {
        response.headers_mut().insert(header::LOCATION, v);
    }
    response
}

/// `GET /admin/ui/login`: off to the provider, with a state and a PKCE
/// challenge.
async fn login(State(auth): State<Arc<AdminAuth>>) -> Response {
    let (authorize, _) = match auth.endpoints().await {
        Ok(endpoints) => endpoints,
        Err(e) => {
            tracing::warn!(error = %format!("{e:#}"), "admin sign-in: provider unavailable");
            return (StatusCode::BAD_GATEWAY, "identity provider unavailable").into_response();
        }
    };
    let pending = Pending {
        state: random(16),
        verifier: random(32),
        exp: wafi_common::util::unix_now() as u64 + 600,
    };
    let challenge = wafi_common::base64::encode_url(Sha256::digest(pending.verifier.as_bytes()));
    let query = wafi_common::form::to_string([
        ("client_id", auth.config.client_id.as_str()),
        ("response_type", "code"),
        (
            "redirect_uri",
            auth.config.redirect_url.as_deref().unwrap_or_default(),
        ),
        ("response_mode", "query"),
        ("scope", "openid profile email"),
        ("state", pending.state.as_str()),
        ("code_challenge", challenge.as_str()),
        ("code_challenge_method", "S256"),
    ])
    .unwrap_or_default();
    let signed = auth.app.admin_sessions.sign(
        "login",
        &serde_json::to_string(&pending).unwrap_or_default(),
    );
    let mut response = redirect(&format!("{authorize}?{query}"));
    // Lax: the provider sends the browser back with a top-level navigation.
    if let Ok(v) = HeaderValue::from_str(&format!(
        "{LOGIN_COOKIE}={signed}; Path=/admin/ui; HttpOnly; SameSite=Lax; Max-Age=600{}",
        auth.secure()
    )) {
        response.headers_mut().insert(header::SET_COOKIE, v);
    }
    response
}

#[derive(Deserialize)]
struct Callback {
    code: Option<String>,
    state: Option<String>,
    error: Option<String>,
}

/// `GET /admin/ui/callback`: the code for tokens, the ID token for an
/// operator, a session.
async fn callback(
    State(auth): State<Arc<AdminAuth>>,
    headers: HeaderMap,
    Query(back): Query<Callback>,
) -> Response {
    let refuse =
        |why: &str| (StatusCode::FORBIDDEN, format!("sign-in failed: {why}")).into_response();
    if let Some(error) = back.error {
        return refuse(&error);
    }
    let pending: Option<Pending> = wafi_core::admin_auth::cookie(&headers, LOGIN_COOKIE)
        .and_then(|c| auth.app.admin_sessions.open_signed("login", c))
        .and_then(|v| serde_json::from_str(&v).ok());
    let Some(pending) = pending.filter(|p| p.exp > wafi_common::util::unix_now() as u64) else {
        return refuse("no sign-in in progress (cookies off, or too slow)");
    };
    let (Some(code), Some(state)) = (back.code, back.state) else {
        return refuse("no code");
    };
    if !aws_lc_rs::constant_time::verify_slices_are_equal(
        state.as_bytes(),
        pending.state.as_bytes(),
    )
    .is_ok()
    {
        return refuse("state mismatch");
    }
    let token_endpoint = match auth.endpoints().await {
        Ok((_, token)) => token,
        Err(_) => {
            return (StatusCode::BAD_GATEWAY, "identity provider unavailable").into_response();
        }
    };
    let mut form = vec![
        ("grant_type", "authorization_code".to_string()),
        ("code", code),
        (
            "redirect_uri",
            auth.config.redirect_url.clone().unwrap_or_default(),
        ),
        ("client_id", auth.config.client_id.clone()),
        ("code_verifier", pending.verifier),
    ];
    if let Some(secret) = &auth.secret {
        form.push(("client_secret", secret.clone()));
    }
    let body = wafi_common::form::to_string(&form).unwrap_or_default();
    let tokens: Result<serde_json::Value, _> = async {
        auth.app
            .client
            .post(&token_endpoint)
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(body)
            .timeout(std::time::Duration::from_secs(15))
            .send()
            .await?
            .error_for_status()?
            .json()
            .await
    }
    .await;
    let Some(id_token) = tokens
        .ok()
        .and_then(|t| t["id_token"].as_str().map(str::to_string))
    else {
        return refuse("the provider returned no ID token");
    };
    let Some(operator) = auth.operator(&id_token).await else {
        return refuse("no valid token with a WaFi role");
    };
    tracing::info!(operator = %operator.name, role = operator.role.as_str(), "operator signed in");
    auth.app
        .security
        .audit
        .record(wafi_core::security::audit::SecurityEvent {
            ts: wafi_common::util::unix_now(),
            action: "sign_in".into(),
            source: "admin".into(),
            operator: Some(format!("{} ({})", operator.name, operator.id)),
            detail: Some(operator.role.as_str().into()),
            ..Default::default()
        });
    let session = auth
        .app
        .admin_sessions
        .issue(&operator, auth.config.session_hours * 3600);
    let mut response = redirect("/admin/ui/");
    let headers = response.headers_mut();
    for cookie in [
        format!(
            "{COOKIE}={session}; Path=/admin; HttpOnly; SameSite=Lax; Max-Age={}{}",
            auth.config.session_hours * 3600,
            auth.secure()
        ),
        format!("{LOGIN_COOKIE}=; Path=/admin/ui; Max-Age=0"),
    ] {
        if let Ok(v) = HeaderValue::from_str(&cookie) {
            headers.append(header::SET_COOKIE, v);
        }
    }
    response
}

/// `POST /admin/ui/logout`: the session is revoked, not just forgotten by
/// this browser.
async fn logout(State(auth): State<Arc<AdminAuth>>, headers: HeaderMap) -> Response {
    if let Some(operator) = wafi_core::admin_auth::cookie(&headers, COOKIE)
        .and_then(|c| auth.app.admin_sessions.revoke(c))
    {
        auth.app
            .security
            .audit
            .record(wafi_core::security::audit::SecurityEvent {
                ts: wafi_common::util::unix_now(),
                action: "sign_out".into(),
                source: "admin".into(),
                operator: Some(format!("{} ({})", operator.name, operator.id)),
                detail: Some(operator.role.as_str().into()),
                ..Default::default()
            });
    }
    let mut response = StatusCode::NO_CONTENT.into_response();
    if let Ok(v) = HeaderValue::from_str(&format!(
        "{COOKIE}=; Path=/admin; HttpOnly; SameSite=Lax; Max-Age=0{}",
        auth.secure()
    )) {
        response.headers_mut().insert(header::SET_COOKIE, v);
    }
    response
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config(toml: &str) -> AdminAuthConfig {
        toml::from_str(toml).unwrap()
    }

    #[test]
    fn configurations_are_checked() {
        assert!(
            config("entra_tenant = \"t\"\nclient_id = \"c\"")
                .validate()
                .is_ok()
        );
        assert!(
            config("issuer = \"https://idp\"\nclient_id = \"c\"")
                .validate()
                .is_ok()
        );
        assert!(config("client_id = \"c\"").validate().is_err());
        assert!(
            config("entra_tenant = \"t\"\nissuer = \"https://idp\"\nclient_id = \"c\"")
                .validate()
                .is_err()
        );
        assert!(
            config("entra_tenant = \"t\"\nclient_id = \"c\"\nredirect_url = \"http://admin.example.com/cb\"")
                .validate()
                .is_err()
        );
        assert!(
            config("entra_tenant = \"t\"\nclient_id = \"c\"\nredirect_url = \"http://localhost.evil.com/cb\"")
                .validate()
                .is_err()
        );
        assert!(
            config("entra_tenant = \"bad/tenant\"\nclient_id = \"c\"")
                .validate()
                .is_err()
        );
        assert!(
            config("issuer = \"https://169.254.169.254\"\nclient_id = \"c\"")
                .validate()
                .is_err()
        );
        let entra = config("entra_tenant = \"t1\"\nclient_id = \"c1\"").provider();
        assert_eq!(
            entra.issuers[0],
            "https://login.microsoftonline.com/t1/v2.0"
        );
        assert_eq!(entra.subject_claim, "oid");
        assert_eq!(entra.audiences, ["c1", "api://c1"]);

        // Cookie defaults to `; Secure` when redirect_url is unset or https.
        assert_eq!(
            config("entra_tenant = \"t1\"\nclient_id = \"c1\"").cookie_secure(),
            "; Secure"
        );
        assert_eq!(
            config("entra_tenant = \"t1\"\nclient_id = \"c1\"\nredirect_url = \"http://127.0.0.1:8080/cb\"")
                .cookie_secure(),
            ""
        );
    }
}
