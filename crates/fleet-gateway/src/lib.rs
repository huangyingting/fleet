//! The Fleet gateway: the gateway core (reverse proxy, WAF, edge
//! protection) with authentication, proxy-wasm plugins and the
//! OpenAI-compatible LLM API.

use std::collections::HashMap;
use std::sync::Arc;

pub use {fleet_auth, fleet_core, fleet_llm, fleet_wasm};

use fleet_auth::config::{AuthConfig, SiteAuth};
use fleet_auth::keys::KeyStore;
use fleet_core::App;
use fleet_core::config::Config;
use fleet_core::ext::{Gateway, Product};
use fleet_llm::config::LlmConfig;

pub fn product() -> Product {
    Product {
        name: "fleet-gateway",
        about: "Fleet gateway: reverse proxy and WAF with an OpenAI-compatible LLM API",
        modules: vec![&fleet_auth::MODULE, &fleet_llm::MODULE, &fleet_wasm::MODULE],
        default_kind: fleet_llm::KIND,
        implicit_site: true,
    }
}

/// Register the product's modules (configuration loading needs them).
pub fn install() {
    fleet_core::ext::install(product());
}

/// The settings of a gateway built in code (tests, embedding) rather than
/// from a configuration file.
#[derive(Clone)]
pub struct Settings {
    pub core: Config,
    pub auth: AuthConfig,
    pub keys: Arc<KeyStore>,
    pub llm: LlmConfig,
    pub wasm: fleet_wasm::WasmConfig,
    pub backend_key: Option<String>,
    pub admin_token: String,
}

impl Settings {
    pub fn new(core: Config, keys: Arc<KeyStore>) -> Self {
        Self {
            core,
            auth: AuthConfig::default(),
            keys,
            llm: LlmConfig::default(),
            wasm: fleet_wasm::WasmConfig::default(),
            backend_key: None,
            admin_token: "admin".into(),
        }
    }
}

impl Settings {
    /// The settings in a parsed configuration (module sections included).
    pub fn from_config(core: Config, keys: Arc<KeyStore>) -> anyhow::Result<Self> {
        Ok(Self {
            auth: core.section(fleet_auth::config::CONFIG_KEYS)?,
            llm: core.section(fleet_llm::config::CONFIG_KEYS)?,
            wasm: core.section(fleet_wasm::CONFIG_KEYS)?,
            ..Self::new(core, keys)
        })
    }
}

/// A gateway and its extensions.
pub struct Running {
    pub gateway: Arc<Gateway>,
    pub auth: Arc<fleet_auth::Auth>,
    pub llm: Arc<fleet_llm::Llm>,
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
    let auth = fleet_auth::Auth::new(app.clone(), settings.auth, settings.keys, sites)?;
    let llm = fleet_llm::Llm::new(app.clone(), settings.llm, settings.backend_key)?;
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
    let wasm = fleet_wasm::Wasm::new(&app, settings.wasm, plugins)?;
    let gateway = Gateway::new(app, vec![auth.clone(), llm.clone(), wasm])?;
    Ok(Running { gateway, auth, llm })
}
