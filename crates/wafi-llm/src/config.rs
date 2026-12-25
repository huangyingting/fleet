//! LLM API configuration: the top-level keys this module owns (models,
//! providers, pools, quotas and request limits).

use std::collections::{BTreeMap, HashSet};
use std::path::PathBuf;

use anyhow::ensure;
use serde::Deserialize;

/// The top-level keys this module owns in the gateway configuration.
pub const CONFIG_KEYS: &[&str] = &[
    "backend_api_key_file",
    "node_table_file",
    "max_concurrent_requests",
    "max_attempts",
    "request_limits",
    "models",
    "providers",
    "pools",
];

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LlmConfig {
    /// Shared secret presented to backends (vLLM `--api-key`).
    pub backend_api_key_file: Option<PathBuf>,
    /// Last node table from the controller, so a restarted gateway serves
    /// immediately instead of waiting for the next push.
    pub node_table_file: Option<PathBuf>,
    /// Upper bound on concurrent proxied requests across all keys.
    #[serde(default = "default_max_concurrent")]
    pub max_concurrent_requests: usize,
    /// Backends tried per request (only before any byte reaches the client).
    #[serde(default = "default_max_attempts")]
    pub max_attempts: usize,
    #[serde(default)]
    pub request_limits: RequestLimits,
    /// Public model names and where requests for them go. Without models,
    /// every pool is exposed under its own name.
    #[serde(default)]
    pub models: Vec<ModelRoute>,
    /// External OpenAI-compatible endpoints usable as targets.
    #[serde(default)]
    pub providers: Vec<Provider>,
    /// Backends defined in configuration (standalone use without the
    /// controller); merged with controller-managed nodes of the same pool.
    #[serde(default)]
    pub pools: Vec<StaticPool>,
}

impl Default for LlmConfig {
    fn default() -> Self {
        Self {
            backend_api_key_file: None,
            node_table_file: None,
            max_concurrent_requests: default_max_concurrent(),
            max_attempts: default_max_attempts(),
            request_limits: RequestLimits::default(),
            models: Vec::new(),
            providers: Vec::new(),
            pools: Vec::new(),
        }
    }
}

impl LlmConfig {
    pub fn validate(&self) -> anyhow::Result<()> {
        ensure!(self.max_attempts >= 1, "max_attempts must be at least 1");
        let providers: HashSet<&str> = self.providers.iter().map(|p| p.name.as_str()).collect();
        ensure!(
            providers.len() == self.providers.len(),
            "duplicate provider names"
        );
        for provider in &self.providers {
            crate::nodes::validate_provider_base_url(&provider.base_url).map_err(|reason| {
                anyhow::anyhow!("provider {} invalid base_url: {reason}", provider.name)
            })?;
        }
        let pools: HashSet<&str> = self.pools.iter().map(|p| p.name.as_str()).collect();
        ensure!(pools.len() == self.pools.len(), "duplicate pool names");
        for pool in &self.pools {
            for url in &pool.backends {
                crate::nodes::validate_node_base_url(url).map_err(|reason| {
                    anyhow::anyhow!("pool {} invalid backend url: {reason}", pool.name)
                })?;
            }
        }
        let mut names = HashSet::new();
        for route in &self.models {
            ensure!(
                names.insert(route.name.as_str()),
                "duplicate model {}",
                route.name
            );
            ensure!(
                !route.targets.is_empty(),
                "model {} has no targets",
                route.name
            );
            for target in &route.targets {
                match (&target.pool, &target.provider) {
                    (Some(_), None) => {}
                    (None, Some(p)) => ensure!(
                        providers.contains(p.as_str()),
                        "model {} uses unknown provider {p}",
                        route.name
                    ),
                    _ => anyhow::bail!(
                        "each target of model {} needs exactly one of pool or provider",
                        route.name
                    ),
                }
            }
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Strategy {
    /// Targets in order; the next one only when the previous cannot serve.
    #[default]
    Priority,
    /// Spread by weight; the others remain fallbacks.
    Weighted,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModelRoute {
    /// Name clients send in `model` (or the Azure deployment name).
    pub name: String,
    #[serde(default)]
    pub strategy: Strategy,
    pub targets: Vec<Target>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Target {
    /// A pool of WaFi nodes or static backends.
    pub pool: Option<String>,
    /// An external provider.
    pub provider: Option<String>,
    /// Model name sent upstream; defaults to the pool name, or the route name
    /// for providers.
    pub model: Option<String>,
    #[serde(default = "default_weight")]
    pub weight: u32,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Provider {
    pub name: String,
    /// OpenAI-compatible base URL including the version path, e.g.
    /// https://x.openai.azure.com/openai/v1 or https://api.openai.com/v1.
    pub base_url: String,
    #[serde(default)]
    pub auth: ProviderAuth,
    /// Extra request headers.
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields, tag = "kind", rename_all = "snake_case")]
pub enum ProviderAuth {
    #[default]
    None,
    /// Key from a file, sent as `Authorization: Bearer` or in `header`
    /// (e.g. `api-key` for Azure OpenAI).
    ApiKey {
        key_file: PathBuf,
        #[serde(default = "default_auth_header")]
        header: String,
    },
    /// Entra token of the VM's managed identity for `resource`.
    ManagedIdentity {
        #[serde(default = "default_cognitive_resource")]
        resource: String,
        client_id: Option<String>,
    },
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StaticPool {
    pub name: String,
    /// Backend base URLs (without `/v1`).
    pub backends: Vec<String>,
}

/// Positive validation of request parameters that drive backend cost.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct RequestLimits {
    pub max_output_tokens: u64,
    pub max_n: u64,
    pub max_messages: usize,
    pub max_logprobs: u64,
    pub max_stop_sequences: usize,
}

impl Default for RequestLimits {
    fn default() -> Self {
        Self {
            max_output_tokens: 16_384,
            max_n: 4,
            max_messages: 2_048,
            max_logprobs: 20,
            max_stop_sequences: 8,
        }
    }
}

fn default_weight() -> u32 {
    1
}

fn default_auth_header() -> String {
    "authorization".into()
}

fn default_cognitive_resource() -> String {
    "https://cognitiveservices.azure.com".into()
}

fn default_max_concurrent() -> usize {
    2048
}

fn default_max_attempts() -> usize {
    3
}
