//! Authentication for the WaFi Gateway core: WaFi API keys and OAuth 2.0
//! / OpenID Connect bearer tokens (JWTs verified against the provider's
//! keys, opaque tokens by introspection, the Entra ID preset), with lockout
//! of addresses that keep failing.
//!
//! It authenticates every request to a site whose kind requires it (the LLM
//! API) and to proxy or static sites with `[sites.auth]`, before the WAF
//! sees them. The principal goes to the site as a request extension
//! ([`wafi_core::ext::Principal`], its data an [`keys::KeyEntry`] with the
//! caller's quotas), and to upstreams of web sites in `X-WaFi-Principal`.

pub mod admin;
pub mod authenticate;
pub mod config;
pub mod keys;
pub mod lockout;
pub mod oauth;

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;

use anyhow::{Context, ensure};
use axum::extract::{Request, State};
use axum::http::{HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use futures_util::future::BoxFuture;
use wafi_common::cli::{Arg, Command, Matches};
use wafi_core::App;
use wafi_core::config::Config;
use wafi_core::ext::{
    AuthDenial, AuthOutcome, Authenticator, Category, Extension, Module, PRINCIPAL_HEADER,
    PRINCIPAL_NAME_HEADER, Principal,
};
use wafi_core::security::RequestContext;
use wafi_core::security::policy::Policy;
use wafi_core::sites::Site;

use crate::authenticate::{AuthError, Methods};
use crate::config::{AuthConfig, CONFIG_KEYS, SiteAuth};
use crate::keys::{KeyEntry, KeyFile, KeyStore, new_key};
use crate::lockout::AuthLockoutTracker;

/// The module, for a product's list.
pub static MODULE: AuthModule = AuthModule;

pub struct AuthModule;

impl Module for AuthModule {
    fn name(&self) -> &'static str {
        "auth"
    }

    fn config_keys(&self) -> &'static [&'static str] {
        CONFIG_KEYS
    }

    fn site_keys(&self) -> &'static [&'static str] {
        &["auth"]
    }

    fn validate(&self, config: &Config) -> anyhow::Result<()> {
        let auth: AuthConfig = config.section(CONFIG_KEYS)?;
        auth.validate()?;
        for site in &config.sites {
            if let Some(site_auth) = config.site_section::<SiteAuth>(site, "auth")? {
                ensure!(
                    site.kind.is_web(),
                    "site {:?}: [sites.auth] is for proxy and static sites ({} sites always authenticate)",
                    site.hosts,
                    site.kind
                );
                site_auth.validate(&auth, &site_name(site))?;
            }
        }
        Ok(())
    }

    fn check(&self, config: &Config, _policy: &Policy) -> anyhow::Result<Vec<String>> {
        let auth: AuthConfig = config.section(CONFIG_KEYS)?;
        let mut lines = Vec::new();
        if let Some(entra) = &auth.entra {
            lines.push(format!(
                "entra: tenants {}; audiences {}",
                entra.tenants.join(", "),
                entra.audiences.join(", ")
            ));
        }
        for o in &auth.oauth {
            let tokens = match (&o.issuer, &o.introspection) {
                (Some(issuer), Some(i)) => {
                    format!("JWTs from {issuer}, opaque tokens via {}", i.url)
                }
                (Some(issuer), None) => format!("JWTs from {issuer}"),
                (None, Some(i)) => format!("opaque tokens via {}", i.url),
                (None, None) => String::new(),
            };
            lines.push(format!(
                "oauth {}: {tokens}; audiences {}",
                o.name,
                o.audiences.join(", ")
            ));
        }
        if let Some(file) = &auth.keys_file {
            let keys = KeyFile::read(file)?;
            lines.push(format!(
                "api keys: {} enabled",
                keys.keys.iter().filter(|k| k.enabled).count()
            ));
        }
        Ok(lines)
    }

    fn start(&self, app: &Arc<App>) -> anyhow::Result<Arc<dyn Extension>> {
        let config: AuthConfig = app.config.section(CONFIG_KEYS)?;
        let keys = match &config.keys_file {
            Some(path) => KeyStore::open(path.clone())?,
            None => KeyStore::from_entries(Vec::new()),
        };
        let mut sites = HashMap::new();
        for site in &app.config.sites {
            if let Some(site_auth) = app.config.site_section::<SiteAuth>(site, "auth")? {
                sites.insert(site_name(site), site_auth);
            }
        }
        Ok(Auth::new(app.clone(), config, keys, sites)?)
    }

    fn command(&self) -> Option<Command> {
        let id = || Arg::positional("id").required();
        Some(
            Command::new("keys")
                .about("Manage API keys in the keys file (the running gateway reloads it)")
                .arg(Arg::option("file").default("/var/lib/wafi/gateway/keys.json"))
                .subcommand(
                    Command::new("create")
                        .about("Create a key and print its secret once")
                        .arg(Arg::option("name").required())
                        .arg(Arg::option("rpm").default("600"))
                        .arg(Arg::option("tpm").default("1000000"))
                        .arg(Arg::option("max-concurrency").default("32"))
                        .arg(
                            Arg::option("models")
                                .delimiter(',')
                                .help("Comma-separated model allow-list; omit for all models"),
                        ),
                )
                .subcommand(Command::new("list"))
                .subcommand(Command::new("revoke").arg(id()))
                .subcommand(Command::new("enable").arg(id())),
        )
    }

    fn run_command<'a>(&'a self, matches: &'a Matches) -> BoxFuture<'a, anyhow::Result<()>> {
        Box::pin(async move { keys_command(matches) })
    }
}

/// The name the core gives a site (its first host, or `default`).
fn site_name(site: &wafi_core::config::Site) -> String {
    site.hosts
        .first()
        .cloned()
        .unwrap_or_else(|| "default".into())
}

/// The running extension.
pub struct Auth {
    pub config: AuthConfig,
    pub keys: Arc<KeyStore>,
    /// OAuth providers (including the Entra preset), when any.
    pub oauth: Option<Arc<oauth::Validator>>,
    /// Quota identities of OAuth principals, by principal ID.
    pub principals: dashmap::DashMap<String, Arc<KeyEntry>>,
    pub lockout: AuthLockoutTracker,
    /// `[sites.auth]` by site name.
    sites: HashMap<String, SiteAuth>,
    /// `[admin_auth]`.
    pub admin: Option<Arc<admin::AdminAuth>>,
    me: std::sync::Weak<Auth>,
}

impl Auth {
    pub fn new(
        app: Arc<App>,
        config: AuthConfig,
        keys: Arc<KeyStore>,
        sites: HashMap<String, SiteAuth>,
    ) -> anyhow::Result<Arc<Self>> {
        let providers: Vec<oauth::Provider> = config
            .entra
            .iter()
            .map(oauth::Provider::entra)
            .chain(config.oauth.iter().map(oauth::Provider::from_config))
            .collect();
        let oauth = if providers.is_empty() {
            None
        } else {
            Some(oauth::Validator::new(providers, app.client.clone())?)
        };
        let admin = config
            .admin_auth
            .clone()
            .map(|c| admin::AdminAuth::new(app.clone(), c))
            .transpose()?;
        Ok(Arc::new_cyclic(|me| Self {
            admin,
            lockout: AuthLockoutTracker::new(config.auth_lockout.clone()),
            config,
            keys,
            oauth,
            principals: dashmap::DashMap::new(),
            sites,
            me: me.clone(),
        }))
    }
}

/// The quotas of an authenticated caller.
pub fn key_entry(principal: &Principal) -> Option<Arc<KeyEntry>> {
    principal.data.clone().downcast::<KeyEntry>().ok()
}

impl Extension for Auth {
    fn name(&self) -> &'static str {
        "auth"
    }

    fn authenticator(&self) -> Option<Arc<dyn Authenticator>> {
        Some(Arc::new(Authenticate(self.self_arc())))
    }

    fn admin_authenticator(&self) -> Option<Arc<dyn wafi_core::admin_auth::AdminAuthenticator>> {
        self.admin.as_ref().map(admin::authenticator)
    }

    fn admin_routes(&self) -> Option<axum::Router> {
        Some(
            axum::Router::new()
                .route("/admin/v1/keys/reload", axum::routing::post(reload_keys))
                .with_state(self.self_arc()),
        )
    }

    fn spawn_tasks(&self) {
        if self.config.keys_file.is_some() {
            self.keys.spawn_watcher();
        }
        if let Some(oauth) = &self.oauth {
            oauth.spawn_refresher();
        }
        if let Some(admin) = &self.admin {
            admin.spawn_tasks();
        }
        let this = self.self_arc();
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(std::time::Duration::from_secs(30));
            loop {
                tick.tick().await;
                this.lockout.sweep();
            }
        });
    }
}

impl Auth {
    /// Itself, as created by [`Auth::new`].
    fn self_arc(&self) -> Arc<Self> {
        self.me.upgrade().expect("held by the gateway")
    }
}

async fn reload_keys(State(auth): State<Arc<Auth>>) -> Response {
    match auth.keys.reload() {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
    }
}

struct Authenticate(Arc<Auth>);

impl Authenticator for Authenticate {
    fn covers(&self, site: &Site) -> bool {
        self.0.sites.contains_key(&site.name)
    }

    fn authenticate<'a>(
        &'a self,
        site: &'a Site,
        required: bool,
        ctx: &'a RequestContext,
        req: &'a mut Request,
    ) -> BoxFuture<'a, AuthOutcome> {
        Box::pin(async move {
            let auth = &self.0;
            let site_auth = auth.sites.get(&site.name);
            let methods = match site_auth {
                Some(s) => {
                    if wafi_core::paths::under_any(&s.exclude_paths, req.uri().path()) {
                        return AuthOutcome::Skip;
                    }
                    Methods {
                        api_keys: s.api_keys,
                        providers: s.oauth.as_deref(),
                    }
                }
                None if required => Methods::ALL,
                None => return AuthOutcome::Skip,
            };
            let ip = ctx.ip;
            if auth.lockout.is_blocked(ip) {
                return AuthOutcome::Deny(AuthDenial {
                    status: StatusCode::TOO_MANY_REQUESTS,
                    category: Category::RateLimited,
                    code: "auth_lockout",
                    message: "too many failed authentication attempts; try again later",
                    retry_after: Some(auth.config.auth_lockout.block_secs),
                    strike: false,
                });
            }
            match authenticate::authenticate(auth, req.headers(), methods).await {
                Ok(entry) => {
                    if let Some(s) = site_auth {
                        authenticate::strip_credentials(req.headers_mut(), s.forward_token);
                    }
                    if site_auth.is_some_and(|s| s.identity_headers) {
                        let headers = req.headers_mut();
                        if let Ok(v) = HeaderValue::from_str(&entry.id) {
                            headers.insert(PRINCIPAL_HEADER, v);
                        }
                        if let Ok(v) = HeaderValue::from_str(&entry.name) {
                            headers.insert(PRINCIPAL_NAME_HEADER, v);
                        }
                    }
                    AuthOutcome::Allow(Principal {
                        id: entry.id.clone(),
                        name: entry.name.clone(),
                        data: entry,
                    })
                }
                // Not the caller's failure: no lockout.
                Err(AuthError::Unavailable) => AuthOutcome::Deny(AuthDenial {
                    status: StatusCode::SERVICE_UNAVAILABLE,
                    category: Category::Unavailable,
                    code: "auth_unavailable",
                    message: "the access token could not be checked; try again later",
                    retry_after: None,
                    strike: false,
                }),
                Err(error) => {
                    if auth.lockout.record_failure(ip) {
                        tracing::warn!(%ip, "client blocked after repeated authentication failures");
                    }
                    let (code, message) = match &error {
                        AuthError::InvalidToken(reason) => {
                            tracing::info!(%ip, ?reason, "access token rejected");
                            ("invalid_token", "invalid or unauthorized access token")
                        }
                        _ => ("invalid_api_key", "invalid API key"),
                    };
                    AuthOutcome::Deny(AuthDenial {
                        status: StatusCode::UNAUTHORIZED,
                        category: Category::Unauthenticated,
                        code,
                        message,
                        retry_after: None,
                        strike: true,
                    })
                }
            }
        })
    }
}

fn keys_command(matches: &Matches) -> anyhow::Result<()> {
    let file: PathBuf = matches.required("file");
    let (action, m) = matches.subcommand().expect("a subcommand is required");
    let mut keys = KeyFile::read(&file)?;
    match action {
        "create" => {
            let (entry, secret) = new_key(
                &m.required::<String>("name"),
                m.required("rpm"),
                m.required("tpm"),
                m.required("max-concurrency"),
                m.values("models"),
            );
            println!(
                "id:     {}\nsecret: {secret}\n(the secret is not stored and cannot be shown again)",
                entry.id
            );
            keys.keys.push(entry);
        }
        "list" => {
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
        _ => {
            let id: String = m.required("id");
            ensure!(keys.keys.iter().any(|k| k.id == id), "no key with id {id}");
            let enabled = action == "enable";
            keys.keys
                .iter_mut()
                .filter(|k| k.id == id)
                .for_each(|k| k.enabled = enabled);
        }
    }
    keys.write(&file).context("writing the keys file")
}
