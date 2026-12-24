//! Credentials the gateway presents to a proxy route's upstreams
//! (`upstream_auth`): a key from a file, an OAuth 2.0 client-credentials
//! token, or a token of the VM's managed identity. They go in one header,
//! replacing whatever the client sent there.
//!
//! * Secret files are re-read when they change (checked every 2 s), so
//!   keys rotate without a reload.
//! * Tokens are cached and renewed before they expire, in the background
//!   while the current one is valid (requests do not wait), one fetch at a
//!   time. When renewal fails the current token is used while it lasts,
//!   and the endpoint is not asked again for 5 s.
//! * An upstream answering 401 has the cached token dropped (at most every
//!   10 s), so a token revoked early is replaced.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};

use anyhow::{Context, bail, ensure};
use axum::http::{HeaderName, HeaderValue, header};

use crate::App;
use crate::config::{ClientAuth, UpstreamAuth};

/// How often secret files are looked at.
const SECRET_CHECK: Duration = Duration::from_secs(2);
/// After a failed token request, the endpoint is left alone this long.
const RETRY_AFTER: Duration = Duration::from_secs(5);
/// A 401 drops the cached token at most this often.
const INVALIDATE_EVERY: Duration = Duration::from_secs(10);
/// Token lifetime when the endpoint does not say (`expires_in`).
const DEFAULT_LIFETIME: Duration = Duration::from_secs(300);
const TOKEN_TIMEOUT: Duration = Duration::from_secs(10);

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
    OAuth(Arc<OAuth>),
    ManagedIdentity {
        resource: String,
        client_id: Option<String>,
        cache: tokio::sync::Mutex<Option<(String, Instant)>>,
    },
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
            } => (
                header::AUTHORIZATION,
                Source::OAuth(Arc::new(OAuth {
                    token_url: token_url.clone(),
                    client_id: client_id.clone(),
                    secret: SecretFile::open(client_secret_file)?,
                    scope: scope.clone(),
                    params: params.iter().map(|(k, v)| (k.clone(), v.clone())).collect(),
                    client_auth: *client_auth,
                    cache: Mutex::default(),
                    fetching: Arc::default(),
                })),
            ),
            UpstreamAuth::ManagedIdentity {
                resource,
                client_id,
            } => (
                header::AUTHORIZATION,
                Source::ManagedIdentity {
                    resource: resource.clone(),
                    client_id: client_id.clone(),
                    cache: tokio::sync::Mutex::default(),
                },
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

    /// The header to send (its value marked sensitive: never indexed by
    /// HTTP/2 header compression).
    pub async fn header(&self, app: &App) -> anyhow::Result<(HeaderName, HeaderValue)> {
        let mut value = match &self.source {
            Source::Key { .. } => self.key_value()?,
            Source::OAuth(oauth) => bearer(&oauth.token(&app.proxy_client).await?)?,
            Source::ManagedIdentity {
                resource,
                client_id,
                cache,
            } => {
                let token = crate::azure::managed_identity_token(
                    &app.imds,
                    resource,
                    client_id.as_deref(),
                    cache,
                )
                .await
                .context("managed identity token")?;
                bearer(&token)?
            }
        };
        value.set_sensitive(true);
        Ok((self.header.clone(), value))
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

    /// The upstream refused the credentials (401): drop the cached token,
    /// so the next request gets a new one.
    pub async fn rejected(&self) {
        {
            let mut last = self.invalidated.lock().unwrap_or_else(|e| e.into_inner());
            if last.is_some_and(|t| t.elapsed() < INVALIDATE_EVERY) {
                return;
            }
            *last = Some(Instant::now());
        }
        match &self.source {
            Source::Key { .. } => return,
            Source::OAuth(oauth) => oauth.cache().token = None,
            Source::ManagedIdentity { cache, .. } => *cache.lock().await = None,
        }
        tracing::info!("upstream refused the gateway's token; a new one will be fetched");
    }
}

fn bearer(token: &str) -> anyhow::Result<HeaderValue> {
    HeaderValue::from_str(&format!("Bearer {token}"))
        .context("the token holds characters a header cannot carry")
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
        let value = fleet_common::util::read_secret(path)?;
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
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if state.checked.elapsed() >= SECRET_CHECK {
            state.checked = Instant::now();
            let modified = std::fs::metadata(&self.path)
                .and_then(|m| m.modified())
                .ok();
            if modified.is_some() && modified != state.modified {
                match fleet_common::util::read_secret(&self.path) {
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

/// OAuth 2.0 client credentials grant (RFC 6749 §4.4).
struct OAuth {
    token_url: String,
    client_id: String,
    secret: SecretFile,
    scope: Option<String>,
    params: Vec<(String, String)>,
    client_auth: ClientAuth,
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

struct Token {
    value: String,
    expires: Instant,
    /// Renewed from then on.
    renew_at: Instant,
}

impl OAuth {
    fn cache(&self) -> std::sync::MutexGuard<'_, TokenCache> {
        self.cache.lock().unwrap_or_else(|e| e.into_inner())
    }

    async fn token(self: &Arc<Self>, client: &reqwest::Client) -> anyhow::Result<String> {
        let now = Instant::now();
        let (current, may_renew) = {
            let cache = self.cache();
            let may_renew = cache.retry_at.is_none_or(|at| now >= at);
            match &cache.token {
                Some(t) if now < t.renew_at => return Ok(t.value.clone()),
                Some(t) if now < t.expires => (Some(t.value.clone()), may_renew),
                _ => (None, may_renew),
            }
        };
        if let Some(value) = current {
            // Still valid: renewed in the background, once.
            if may_renew && let Ok(guard) = self.fetching.clone().try_lock_owned() {
                let (oauth, client) = (self.clone(), client.clone());
                tokio::spawn(async move {
                    let _fetching = guard;
                    let _ = oauth.renew(&client).await;
                });
            }
            return Ok(value);
        }
        // None valid: one request fetches, the others wait for its token.
        let _fetching = self.fetching.lock().await;
        {
            let cache = self.cache();
            let now = Instant::now();
            if let Some(t) = &cache.token
                && now < t.expires
            {
                return Ok(t.value.clone());
            }
            if cache.retry_at.is_some_and(|at| now < at) {
                bail!("the token endpoint failed moments ago: {}", cache.failure);
            }
        }
        self.renew(client).await
    }

    /// Fetch a token into the cache (the caller holds `fetching`).
    async fn renew(&self, client: &reqwest::Client) -> anyhow::Result<String> {
        match self.fetch(client).await {
            Ok(token) => {
                let value = token.value.clone();
                let mut cache = self.cache();
                cache.token = Some(token);
                cache.retry_at = None;
                Ok(value)
            }
            Err(e) => {
                let failure = format!("{e:#}");
                tracing::warn!(url = %self.token_url, error = %failure, "token request failed");
                let mut cache = self.cache();
                cache.retry_at = Some(Instant::now() + RETRY_AFTER);
                cache.failure = failure;
                Err(e)
            }
        }
    }

    async fn fetch(&self, client: &reqwest::Client) -> anyhow::Result<Token> {
        let secret = self.secret.get();
        let mut form: Vec<(&str, &str)> = vec![("grant_type", "client_credentials")];
        if let Some(scope) = &self.scope {
            form.push(("scope", scope));
        }
        for (k, v) in &self.params {
            form.push((k, v));
        }
        let mut request = client
            .post(&self.token_url)
            .header(header::ACCEPT, "application/json")
            .timeout(TOKEN_TIMEOUT);
        match self.client_auth {
            // RFC 6749 §2.3.1: both form-encoded, then HTTP Basic.
            ClientAuth::ClientSecretBasic => {
                let encode =
                    |s: &str| form_urlencoded::byte_serialize(s.as_bytes()).collect::<String>();
                request = request.basic_auth(encode(&self.client_id), Some(encode(&secret)));
            }
            ClientAuth::ClientSecretPost => {
                form.push(("client_id", &self.client_id));
                form.push(("client_secret", &secret));
            }
        }
        let started = Instant::now();
        let response = request
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(serde_urlencoded::to_string(&form)?)
            .send()
            .await
            .with_context(|| format!("token endpoint {}", self.token_url))?;
        let status = response.status();
        let body = response.bytes().await.unwrap_or_default();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap_or_default();
        if !status.is_success() {
            // RFC 6749 §5.2: error and error_description; never the secret.
            let error = json["error"].as_str().unwrap_or("no error code");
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
        // Only bearer tokens can be sent as they are (RFC 6750).
        let kind = json["token_type"].as_str().unwrap_or("Bearer");
        ensure!(
            kind.eq_ignore_ascii_case("bearer"),
            "token_type {kind} is not Bearer"
        );
        let lifetime = json["expires_in"]
            .as_u64()
            .or_else(|| json["expires_in"].as_str().and_then(|s| s.parse().ok()))
            .map_or(DEFAULT_LIFETIME, Duration::from_secs);
        // Counted from the request, and renewed well before the end: at
        // most 5 minutes, at least half the lifetime, ahead.
        let expires = started + lifetime;
        Ok(Token {
            value: value.to_string(),
            expires,
            renew_at: expires - (lifetime / 2).min(Duration::from_secs(300)),
        })
    }
}
