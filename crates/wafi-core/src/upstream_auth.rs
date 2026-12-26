//! Credentials the gateway presents to a proxy route's upstreams
//! (`upstream_auth`): a key from a file, an OAuth 2.0 client-credentials
//! token, or a token of the VM's managed identity. They replace whatever
//! the client sent in their header.
//!
//! * Secret and key files are re-read when they change (checked every
//!   2 s), so they rotate without a reload.
//! * Tokens are cached and renewed before they expire, in the background
//!   while the current one is valid (requests do not wait), one fetch at a
//!   time. When renewal fails the current token is used while it lasts,
//!   and the issuer is not asked again for 5 s.
//! * An upstream answering 401 has the cached token dropped (at most every
//!   10 s), so a token revoked early is replaced.
//! * OAuth clients authenticate with a secret (`client_secret_basic`,
//!   `client_secret_post`) or a signed JWT (`private_key_jwt`, RFC 7523).
//! * DPoP (RFC 9449): tokens bound to a key of the gateway; every request
//!   carries a proof for its method and URL; nonces of the token endpoint
//!   and of upstreams are honoured.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};

use anyhow::{Context, bail, ensure};
use aws_lc_rs::digest;
use http::{HeaderMap, HeaderName, HeaderValue, StatusCode, header};
use serde_json::{Value, json};

use crate::App;
use crate::config::{ClientAuth, UpstreamAuth};
use crate::jws::{SigningKey, b64, jti};

/// How often secret files are looked at.
const SECRET_CHECK: Duration = Duration::from_secs(2);
/// After a failed token request, the issuer is left alone this long.
const RETRY_AFTER: Duration = Duration::from_secs(5);
/// A 401 drops the cached token at most this often.
const INVALIDATE_EVERY: Duration = Duration::from_secs(10);
/// Token lifetime when the endpoint does not say (`expires_in`).
const DEFAULT_LIFETIME: Duration = Duration::from_secs(300);
const TOKEN_TIMEOUT: Duration = Duration::from_secs(10);
/// Lifetime of a client assertion.
const ASSERTION_LIFETIME: u64 = 300;
const DPOP: HeaderName = HeaderName::from_static("dpop");
const DPOP_NONCE: HeaderName = HeaderName::from_static("dpop-nonce");

pub struct Credentials {
    header: HeaderName,
    source: Source,
    invalidated: Mutex<Option<Instant>>,
}

enum Source {
    Key {
        file: SecretFile,
        /// Put before the key with a space.
        scheme: Option<String>,
    },
    Tokens(Arc<Tokens>),
}

impl Credentials {
    pub fn new(auth: &UpstreamAuth) -> anyhow::Result<Self> {
        let (header, source) = match auth {
            UpstreamAuth::ApiKey {
                key_file,
                header,
                scheme,
            } => {
                let name = HeaderName::from_bytes(header.to_ascii_lowercase().as_bytes())
                    .with_context(|| format!("upstream_auth.header {header}"))?;
                let scheme = match scheme {
                    Some(s) if s.is_empty() => None,
                    Some(s) => Some(s.clone()),
                    None if name == header::AUTHORIZATION => Some("Bearer".into()),
                    None => None,
                };
                let file = SecretFile::open(key_file)?;
                (name, Source::Key { file, scheme })
            }
            UpstreamAuth::Oauth {
                token_url,
                client_id,
                client_secret_file,
                scope,
                params,
                client_auth,
                private_key_file,
                certificate_file,
                key_id,
                signing_alg,
                assertion_audience,
                dpop,
            } => {
                let secret = || {
                    SecretFile::open(
                        client_secret_file
                            .as_deref()
                            .context("upstream_auth: client_secret_file")?,
                    )
                };
                let credential = match client_auth {
                    ClientAuth::ClientSecretBasic => ClientCredential::Basic(secret()?),
                    ClientAuth::ClientSecretPost => ClientCredential::Post(secret()?),
                    ClientAuth::PrivateKeyJwt => {
                        let assertion = Assertion {
                            key: SecretFile::open(
                                private_key_file
                                    .as_deref()
                                    .context("upstream_auth: private_key_file")?,
                            )?,
                            certificate: certificate_file
                                .as_deref()
                                .map(SecretFile::open)
                                .transpose()?,
                            key_id: key_id.clone(),
                            alg: signing_alg.clone(),
                            audience: assertion_audience
                                .clone()
                                .unwrap_or_else(|| token_url.clone()),
                        };
                        // A key or certificate that cannot sign is a
                        // configuration error.
                        assertion.sign(client_id)?;
                        ClientCredential::Jwt(Box::new(assertion))
                    }
                };
                let issuer = Issuer::OAuth(OAuth {
                    token_url: token_url.clone(),
                    client_id: client_id.clone(),
                    credential,
                    scope: scope.clone(),
                    params: params.iter().map(|(k, v)| (k.clone(), v.clone())).collect(),
                });
                let dpop = dpop.then(Dpop::new).transpose()?;
                (
                    header::AUTHORIZATION,
                    Source::Tokens(Tokens::new(issuer, dpop)),
                )
            }
            UpstreamAuth::ManagedIdentity {
                resource,
                client_id,
            } => (
                header::AUTHORIZATION,
                Source::Tokens(Tokens::new(
                    Issuer::ManagedIdentity {
                        resource: resource.clone(),
                        client_id: client_id.clone(),
                    },
                    None,
                )),
            ),
        };
        let credentials = Self {
            header,
            source,
            invalidated: Mutex::new(None),
        };
        if let Source::Key { .. } = credentials.source {
            // A key a header cannot carry is a configuration error.
            credentials.key_value()?;
        }
        Ok(credentials)
    }

    /// The headers for one upstream request (`method` to `url`), values
    /// marked sensitive (never indexed by HTTP/2 header compression).
    pub async fn headers(
        &self,
        app: &App,
        method: &str,
        url: &str,
    ) -> anyhow::Result<Vec<(HeaderName, HeaderValue)>> {
        let mut out = match &self.source {
            Source::Key { .. } => vec![(self.header.clone(), self.key_value()?)],
            Source::Tokens(tokens) => {
                let token = tokens.get(app).await?;
                match (&tokens.dpop, token.dpop) {
                    (Some(dpop), true) => vec![
                        (
                            header::AUTHORIZATION,
                            value(&format!("DPoP {}", token.value))?,
                        ),
                        (DPOP, value(&dpop.proof(method, url, Some(&token.value))?)?),
                    ],
                    _ => vec![(
                        header::AUTHORIZATION,
                        value(&format!("Bearer {}", token.value))?,
                    )],
                }
            }
        };
        for (_, v) in &mut out {
            v.set_sensitive(true);
        }
        Ok(out)
    }

    fn key_value(&self) -> anyhow::Result<HeaderValue> {
        let Source::Key { file, scheme } = &self.source else {
            unreachable!("a key")
        };
        let key = file.get();
        let text = match scheme {
            Some(scheme) => format!("{scheme} {key}"),
            None => key,
        };
        HeaderValue::from_str(&text).with_context(|| {
            format!(
                "{}: the key holds characters a header cannot carry",
                file.path.display()
            )
        })
    }

    /// The upstream's answer to a request to `url`. True: send it again (a
    /// DPoP nonce was asked for, and is now known).
    pub fn answered(&self, url: &str, status: StatusCode, headers: &HeaderMap) -> bool {
        let Source::Tokens(tokens) = &self.source else {
            return false;
        };
        if let Some(dpop) = &tokens.dpop {
            if let Some(nonce) = headers.get(DPOP_NONCE).and_then(|v| v.to_str().ok()) {
                dpop.set_nonce(url, nonce);
            }
            let wants_nonce = headers
                .get_all(header::WWW_AUTHENTICATE)
                .iter()
                .filter_map(|v| v.to_str().ok())
                .any(|v| v.contains("use_dpop_nonce"));
            if status == StatusCode::UNAUTHORIZED && wants_nonce {
                return headers.contains_key(DPOP_NONCE);
            }
        }
        if status == StatusCode::UNAUTHORIZED {
            self.rejected(tokens);
        }
        false
    }

    /// The upstream refused the token: drop it, so the next request gets a
    /// new one.
    fn rejected(&self, tokens: &Tokens) {
        {
            let mut last = lock(&self.invalidated);
            if last.is_some_and(|t| t.elapsed() < INVALIDATE_EVERY) {
                return;
            }
            *last = Some(Instant::now());
        }
        lock(&tokens.cache).token = None;
        tracing::info!("upstream refused the gateway's token; a new one will be fetched");
    }
}

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|e| e.into_inner())
}

fn value(text: &str) -> anyhow::Result<HeaderValue> {
    HeaderValue::from_str(text).context("a credential holds characters a header cannot carry")
}

/// A secret in a file, re-read when the file changes.
struct SecretFile {
    path: PathBuf,
    state: Mutex<SecretState>,
}

struct SecretState {
    value: String,
    modified: Option<SystemTime>,
    checked: Instant,
}

impl SecretFile {
    fn open(path: &Path) -> anyhow::Result<Self> {
        let modified = std::fs::metadata(path).and_then(|m| m.modified()).ok();
        let value = wafi_common::util::read_secret(path)?;
        Ok(Self {
            path: path.to_path_buf(),
            state: Mutex::new(SecretState {
                value,
                modified,
                checked: Instant::now(),
            }),
        })
    }

    fn get(&self) -> String {
        let mut state = lock(&self.state);
        if state.checked.elapsed() >= SECRET_CHECK {
            state.checked = Instant::now();
            let modified = std::fs::metadata(&self.path)
                .and_then(|m| m.modified())
                .ok();
            if modified.is_some() && modified != state.modified {
                match wafi_common::util::read_secret(&self.path) {
                    Ok(value) => {
                        state.value = value;
                        state.modified = modified;
                        tracing::info!(file = %self.path.display(), "upstream secret reloaded");
                    }
                    // Mid-rotation, say: keep the one that worked.
                    Err(e) => {
                        tracing::warn!(error = %format!("{e:#}"), "upstream secret unreadable; keeping the previous one");
                    }
                }
            }
        }
        state.value.clone()
    }
}

/// Where tokens come from.
enum Issuer {
    OAuth(OAuth),
    ManagedIdentity {
        resource: String,
        client_id: Option<String>,
    },
}

/// OAuth 2.0 client credentials grant (RFC 6749 §4.4).
struct OAuth {
    token_url: String,
    client_id: String,
    credential: ClientCredential,
    scope: Option<String>,
    params: Vec<(String, String)>,
}

enum ClientCredential {
    Basic(SecretFile),
    Post(SecretFile),
    Jwt(Box<Assertion>),
}

/// `private_key_jwt`: a JWT signed by the client (RFC 7523 §2.2).
struct Assertion {
    key: SecretFile,
    certificate: Option<SecretFile>,
    key_id: Option<String>,
    alg: Option<String>,
    audience: String,
}

impl Assertion {
    fn sign(&self, client_id: &str) -> anyhow::Result<String> {
        let key = SigningKey::from_pem(&self.key.get())
            .with_context(|| format!("upstream_auth: {}", self.key.path.display()))?;
        let alg = self.alg.as_deref().unwrap_or(key.default_alg());
        let mut header = json!({"typ": "JWT"});
        if let Some(kid) = &self.key_id {
            header["kid"] = Value::from(kid.as_str());
        }
        if let Some(certificate) = &self.certificate {
            use rustls::pki_types::CertificateDer;
            use rustls::pki_types::pem::PemObject;
            let der = CertificateDer::from_pem_slice(certificate.get().as_bytes())
                .with_context(|| format!("upstream_auth: {}", certificate.path.display()))?;
            // Thumbprints (RFC 7515 §4.1.7-8); Entra ID matches x5t.
            header["x5t"] =
                Value::from(b64(digest::digest(&digest::SHA1_FOR_LEGACY_USE_ONLY, &der)));
            header["x5t#S256"] = Value::from(b64(digest::digest(&digest::SHA256, &der)));
        }
        let now = unix_now();
        let claims = json!({
            "iss": client_id,
            "sub": client_id,
            "aud": self.audience,
            "jti": jti(),
            "iat": now,
            "nbf": now,
            "exp": now + ASSERTION_LIFETIME,
        });
        key.sign(alg, header, &claims)
    }
}

fn unix_now() -> u64 {
    wafi_common::util::unix_now() as u64
}

/// DPoP (RFC 9449): the gateway's key, and the nonces servers asked for.
struct Dpop {
    key: SigningKey,
    jwk: Value,
    /// By origin.
    nonces: Mutex<HashMap<String, String>>,
}

impl Dpop {
    fn new() -> anyhow::Result<Self> {
        // One key per process: tokens are bound to it and live in memory.
        let key = SigningKey::generate_p256()?;
        let jwk = key.public_jwk().expect("an EC key");
        Ok(Self {
            key,
            jwk,
            nonces: Mutex::default(),
        })
    }

    /// The URL without query and fragment (`htu`), and its origin.
    fn target(url: &str) -> anyhow::Result<(String, String)> {
        let url = url.split('#').next().unwrap_or_default();
        let uri: http::Uri = url.parse().context("DPoP target")?;
        let scheme = uri
            .scheme_str()
            .context("DPoP target without a scheme")?
            .to_ascii_lowercase();
        let host = uri
            .host()
            .filter(|h| !h.is_empty())
            .context("DPoP target without a host")?
            .to_ascii_lowercase();
        // As the WHATWG URL serialization writes it: no default port, and
        // "/" for an empty path.
        let port = match (scheme.as_str(), uri.port_u16()) {
            ("https", Some(443)) | ("http", Some(80)) | (_, None) => String::new(),
            (_, Some(port)) => format!(":{port}"),
        };
        let origin = format!("{scheme}://{host}{port}");
        let path = match uri.path() {
            "" => "/",
            path => path,
        };
        Ok((format!("{origin}{path}"), origin))
    }

    fn set_nonce(&self, url: &str, nonce: &str) {
        if let Ok((_, origin)) = Self::target(url) {
            lock(&self.nonces).insert(origin, nonce.to_string());
        }
    }

    /// A proof for `method` to `url`, bound to `token` when there is one.
    fn proof(&self, method: &str, url: &str, token: Option<&str>) -> anyhow::Result<String> {
        let (htu, origin) = Self::target(url)?;
        let mut claims = json!({
            "jti": jti(),
            "htm": method,
            "htu": htu,
            "iat": unix_now(),
        });
        if let Some(token) = token {
            claims["ath"] = Value::from(b64(digest::digest(&digest::SHA256, token.as_bytes())));
        }
        if let Some(nonce) = lock(&self.nonces).get(&origin) {
            claims["nonce"] = Value::from(nonce.as_str());
        }
        self.key.sign(
            "ES256",
            json!({"typ": "dpop+jwt", "jwk": self.jwk}),
            &claims,
        )
    }
}

/// Tokens of one issuer: cached, renewed ahead of expiry.
struct Tokens {
    issuer: Issuer,
    dpop: Option<Dpop>,
    cache: Mutex<TokenCache>,
    /// Held by whoever fetches a token.
    fetching: Arc<tokio::sync::Mutex<()>>,
}

#[derive(Default)]
struct TokenCache {
    token: Option<Token>,
    /// After a failed request: not before then, and why.
    retry_at: Option<Instant>,
    failure: String,
}

#[derive(Clone)]
struct Token {
    value: String,
    /// A DPoP-bound token (else a bearer token).
    dpop: bool,
    expires: Instant,
    /// Renewed from then on.
    renew_at: Instant,
}

impl Token {
    /// Renewed well before the end: at most 5 minutes, at least half the
    /// lifetime, ahead (counted from when it was asked for).
    fn new(value: String, dpop: bool, asked: Instant, lifetime: Duration) -> Self {
        let expires = asked + lifetime;
        Self {
            value,
            dpop,
            expires,
            renew_at: expires - (lifetime / 2).min(Duration::from_secs(300)),
        }
    }
}

/// The clients a fetch uses (owned: renewals run in the background).
#[derive(Clone)]
struct Http {
    client: wafi_http::client::Client,
    imds: wafi_http::client::Client,
}

impl Tokens {
    fn new(issuer: Issuer, dpop: Option<Dpop>) -> Arc<Self> {
        Arc::new(Self {
            issuer,
            dpop,
            cache: Mutex::default(),
            fetching: Arc::default(),
        })
    }

    async fn get(self: &Arc<Self>, app: &App) -> anyhow::Result<Token> {
        let now = Instant::now();
        let (current, may_renew) = {
            let cache = lock(&self.cache);
            let may_renew = cache.retry_at.is_none_or(|at| now >= at);
            match &cache.token {
                Some(t) if now < t.renew_at => return Ok(t.clone()),
                Some(t) if now < t.expires => (Some(t.clone()), may_renew),
                _ => (None, may_renew),
            }
        };
        let http = Http {
            client: app.proxy_client.clone(),
            imds: app.imds.clone(),
        };
        if let Some(token) = current {
            // Still valid: renewed in the background, once.
            if may_renew && let Ok(guard) = self.fetching.clone().try_lock_owned() {
                let tokens = self.clone();
                tokio::spawn(async move {
                    let _fetching = guard;
                    let _ = tokens.renew(&http).await;
                });
            }
            return Ok(token);
        }
        // None valid: one request fetches, the others wait for its token.
        let _fetching = self.fetching.lock().await;
        {
            let cache = lock(&self.cache);
            let now = Instant::now();
            if let Some(t) = &cache.token
                && now < t.expires
            {
                return Ok(t.clone());
            }
            if cache.retry_at.is_some_and(|at| now < at) {
                bail!("the token issuer failed moments ago: {}", cache.failure);
            }
        }
        self.renew(&http).await
    }

    /// Fetch a token into the cache (the caller holds `fetching`).
    async fn renew(&self, http: &Http) -> anyhow::Result<Token> {
        let fetched = match &self.issuer {
            Issuer::OAuth(oauth) => oauth.fetch(&http.client, self.dpop.as_ref()).await,
            Issuer::ManagedIdentity {
                resource,
                client_id,
            } => {
                let asked = Instant::now();
                crate::azure::imds_token(&http.imds, resource, client_id.as_deref())
                    .await
                    .context("managed identity token")
                    .map(|(value, lifetime)| Token::new(value, false, asked, lifetime))
            }
        };
        let mut cache = lock(&self.cache);
        match fetched {
            Ok(token) => {
                cache.token = Some(token.clone());
                cache.retry_at = None;
                Ok(token)
            }
            Err(e) => {
                let failure = format!("{e:#}");
                tracing::warn!(error = %failure, "token request failed");
                cache.retry_at = Some(Instant::now() + RETRY_AFTER);
                cache.failure = failure;
                Err(e)
            }
        }
    }
}

impl OAuth {
    async fn fetch(
        &self,
        client: &wafi_http::client::Client,
        dpop: Option<&Dpop>,
    ) -> anyhow::Result<Token> {
        // A DPoP nonce asked for by the token endpoint: once more with it.
        let mut nonce_retry = dpop.is_some();
        loop {
            let asked = Instant::now();
            let response = self
                .request(client, dpop)?
                .send()
                .await
                .with_context(|| format!("token endpoint {}", self.token_url))?;
            let status = response.status();
            let headers = response.headers().clone();
            if let (Some(dpop), Some(nonce)) = (dpop, headers.get(DPOP_NONCE)) {
                dpop.set_nonce(&self.token_url, nonce.to_str().unwrap_or_default());
            }
            let body = response.bytes().await.unwrap_or_default();
            let json: Value = serde_json::from_slice(&body).unwrap_or_default();
            if !status.is_success() {
                // RFC 6749 §5.2: error and error_description; never the secret.
                let error = json["error"].as_str().unwrap_or("no error code");
                if error == "use_dpop_nonce" && nonce_retry && headers.contains_key(DPOP_NONCE) {
                    nonce_retry = false;
                    continue;
                }
                let description: String = json["error_description"]
                    .as_str()
                    .unwrap_or("")
                    .chars()
                    .take(200)
                    .collect();
                bail!(
                    "token endpoint {} answered {status}: {error} {description}",
                    self.token_url
                );
            }
            let value = json["access_token"]
                .as_str()
                .filter(|t| !t.is_empty())
                .context("the token endpoint sent no access_token")?;
            // Bearer tokens (RFC 6750); DPoP-bound ones when asked for.
            let kind = json["token_type"].as_str().unwrap_or("Bearer");
            let bound = if kind.eq_ignore_ascii_case("dpop") {
                ensure!(dpop.is_some(), "a DPoP token, but dpop is off");
                true
            } else {
                ensure!(
                    kind.eq_ignore_ascii_case("bearer"),
                    "token_type {kind} is not Bearer"
                );
                false
            };
            let lifetime = json["expires_in"]
                .as_u64()
                .or_else(|| json["expires_in"].as_str().and_then(|s| s.parse().ok()))
                .map_or(DEFAULT_LIFETIME, Duration::from_secs);
            return Ok(Token::new(value.to_string(), bound, asked, lifetime));
        }
    }

    fn request(
        &self,
        client: &wafi_http::client::Client,
        dpop: Option<&Dpop>,
    ) -> anyhow::Result<wafi_http::client::RequestBuilder> {
        let mut form: Vec<(&str, String)> = vec![("grant_type", "client_credentials".into())];
        if let Some(scope) = &self.scope {
            form.push(("scope", scope.clone()));
        }
        for (k, v) in &self.params {
            form.push((k, v.clone()));
        }
        let mut request = client
            .post(&self.token_url)
            .header(header::ACCEPT, "application/json")
            .timeout(TOKEN_TIMEOUT);
        match &self.credential {
            // RFC 6749 §2.3.1: both form-encoded, then HTTP Basic.
            ClientCredential::Basic(secret) => {
                let encode = |s: &str| wafi_common::percent::form_value(s.as_bytes());
                request = request.basic_auth(encode(&self.client_id), Some(encode(&secret.get())));
            }
            ClientCredential::Post(secret) => {
                form.push(("client_id", self.client_id.clone()));
                form.push(("client_secret", secret.get()));
            }
            // RFC 7521 §4.2, RFC 7523 §2.2.
            ClientCredential::Jwt(assertion) => {
                form.push(("client_id", self.client_id.clone()));
                form.push((
                    "client_assertion_type",
                    "urn:ietf:params:oauth:client-assertion-type:jwt-bearer".into(),
                ));
                form.push(("client_assertion", assertion.sign(&self.client_id)?));
            }
        }
        if let Some(dpop) = dpop {
            request = request.header(DPOP, dpop.proof("POST", &self.token_url, None)?);
        }
        Ok(request
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(wafi_common::form::to_string(&form)?))
    }
}
