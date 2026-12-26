//! The WaFi Gateway: the gateway core (reverse proxy, WAF, edge
//! protection) with authentication, proxy-wasm plugins and the
//! OpenAI-compatible LLM API.

use std::collections::HashMap;
use std::sync::Arc;

pub use {wafi_auth, wafi_core, wafi_llm, wafi_wasm};

use wafi_auth::config::{AuthConfig, SiteAuth};
use wafi_auth::keys::KeyStore;
use wafi_core::App;
use wafi_core::config::Config;
use wafi_core::ext::{Gateway, Product};
use wafi_llm::config::LlmConfig;

pub fn product() -> Product {
    Product {
        name: "wafi-gateway",
        about: "WaFi Gateway: reverse proxy and WAF with an OpenAI-compatible LLM API",
        modules: vec![&wafi_auth::MODULE, &wafi_llm::MODULE, &wafi_wasm::MODULE],
        default_kind: wafi_llm::KIND,
        implicit_site: true,
    }
}

/// Register the product's modules (configuration loading needs them).
pub fn install() {
    wafi_core::ext::install(product());
}

/// The settings of a gateway built in code (tests, embedding) rather than
/// from a configuration file.
#[derive(Clone)]
pub struct Settings {
    pub core: Config,
    pub auth: AuthConfig,
    pub keys: Arc<KeyStore>,
    pub llm: LlmConfig,
    pub wasm: wafi_wasm::WasmConfig,
    pub backend_key: Option<String>,
    pub admin_token: String,
}

impl Settings {
    /// Build gateway settings with bearer admin authentication disabled by
    /// default (empty `admin_token` always fails closed). Callers that need
    /// static bearer admin auth must set `admin_token` explicitly or load it
    /// from a file via [`Settings::from_config`].
    pub fn new(core: Config, keys: Arc<KeyStore>) -> Self {
        Self {
            core,
            auth: AuthConfig::default(),
            keys,
            llm: LlmConfig::default(),
            wasm: wafi_wasm::WasmConfig::default(),
            backend_key: None,
            admin_token: String::new(),
        }
    }
}

impl Settings {
    /// The settings in a parsed configuration (module sections included).
    /// Loads `admin_token` from `core.admin_token_file` when that file exists;
    /// otherwise leaves `admin_token` empty so bearer admin auth fails closed.
    pub fn from_config(core: Config, keys: Arc<KeyStore>) -> anyhow::Result<Self> {
        let admin_token =
            if !core.admin_token_file.as_os_str().is_empty() && core.admin_token_file.exists() {
                wafi_common::util::read_secret(&core.admin_token_file)?
            } else {
                String::new()
            };
        Ok(Self {
            auth: core.section(wafi_auth::config::CONFIG_KEYS)?,
            llm: core.section(wafi_llm::config::CONFIG_KEYS)?,
            wasm: core.section(wafi_wasm::CONFIG_KEYS)?,
            admin_token,
            ..Self::new(core, keys)
        })
    }
}

/// A gateway and its extensions.
pub struct Running {
    pub gateway: Arc<Gateway>,
    pub auth: Arc<wafi_auth::Auth>,
    pub llm: Arc<wafi_llm::Llm>,
}

/// A running gateway from typed settings.
pub fn build(settings: Settings) -> anyhow::Result<Arc<Gateway>> {
    Ok(build_parts(settings)?.gateway)
}

/// A running gateway from typed settings, with its extensions.
pub fn build_parts(settings: Settings) -> anyhow::Result<Running> {
    install();
    settings.auth.validate()?;
    settings.llm.validate()?;
    settings.core.validate()?;
    let app = App::new(settings.core, settings.admin_token)?;
    let mut sites = HashMap::new();
    for site in &app.config.sites {
        if let Some(site_auth) = app.config.site_section::<SiteAuth>(site, "auth")? {
            site_auth.validate(&settings.auth, &site.hosts.join(","))?;
            sites.insert(
                site.hosts
                    .first()
                    .cloned()
                    .unwrap_or_else(|| "default".into()),
                site_auth,
            );
        }
    }
    let auth = wafi_auth::Auth::new(app.clone(), settings.auth, settings.keys, sites)?;
    let llm = wafi_llm::Llm::new(app.clone(), settings.llm, settings.backend_key)?;
    let mut plugins = HashMap::new();
    for site in &app.config.sites {
        if let Some(names) = app.config.site_section::<Vec<String>>(site, "plugins")? {
            plugins.insert(
                site.hosts
                    .first()
                    .cloned()
                    .unwrap_or_else(|| "default".into()),
                names,
            );
        }
    }
    let wasm = wafi_wasm::Wasm::new(&app, settings.wasm, plugins)?;
    let gateway = Gateway::new(app, vec![auth.clone(), llm.clone(), wasm])?;
    Ok(Running { gateway, auth, llm })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pass7_wave7d3_settings_new_has_no_default_admin_token() {
        let settings = Settings::new(Config::default(), KeyStore::from_entries(vec![]));
        assert!(settings.admin_token.is_empty());
        assert!(!wafi_common::util::bearer_matches(
            Some("Bearer admin"),
            &settings.admin_token
        ));
        assert!(!wafi_common::util::bearer_matches(
            Some("Bearer "),
            &settings.admin_token
        ));
    }
}
