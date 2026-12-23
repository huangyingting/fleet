//! Model routing: which upstreams can serve a requested model, in which order.
//!
//! A public model name maps to targets. A target is a pool (Fleet nodes and
//! configured static backends) or an external OpenAI-compatible provider.
//! `priority` tries targets in order; `weighted` picks the first by weight and
//! keeps the rest as fallbacks. Without configured models, every pool is
//! published under its own name.

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use anyhow::Context;
use reqwest::header::{HeaderName, HeaderValue};

use crate::config::{Config, ProviderAuth, Strategy};
use crate::nodes::NodeRegistry;

pub enum Auth {
    None,
    Header(HeaderName, HeaderValue),
    ManagedIdentity {
        resource: String,
        client_id: Option<String>,
        /// Held across the fetch: concurrent requests wait for one token.
        cached: tokio::sync::Mutex<Option<(String, Instant)>>,
    },
}

pub struct ProviderRuntime {
    pub name: String,
    /// Base URL including the version path, without trailing slash.
    pub base_url: String,
    auth: Auth,
    headers: Vec<(HeaderName, HeaderValue)>,
    circuit_open_until: AtomicU64,
    epoch: Instant,
}

impl ProviderRuntime {
    fn from_config(p: &crate::config::Provider) -> anyhow::Result<Self> {
        let auth = match &p.auth {
            ProviderAuth::None => Auth::None,
            ProviderAuth::ApiKey { key_file, header } => {
                let key = fleet_common::util::read_secret(key_file)?;
                let name = HeaderName::from_bytes(header.to_ascii_lowercase().as_bytes())
                    .with_context(|| format!("provider {}: bad header {header}", p.name))?;
                let value = if name == reqwest::header::AUTHORIZATION {
                    format!("Bearer {key}")
                } else {
                    key
                };
                let mut value = HeaderValue::from_str(&value)?;
                value.set_sensitive(true);
                Auth::Header(name, value)
            }
            ProviderAuth::ManagedIdentity {
                resource,
                client_id,
            } => Auth::ManagedIdentity {
                resource: resource.clone(),
                client_id: client_id.clone(),
                cached: tokio::sync::Mutex::new(None),
            },
        };
        let headers = p
            .headers
            .iter()
            .map(|(k, v)| {
                Ok((
                    HeaderName::from_bytes(k.to_ascii_lowercase().as_bytes())?,
                    HeaderValue::from_str(v)?,
                ))
            })
            .collect::<anyhow::Result<_>>()?;
        Ok(Self {
            name: p.name.clone(),
            base_url: p.base_url.trim_end_matches('/').to_string(),
            auth,
            headers,
            circuit_open_until: AtomicU64::new(0),
            epoch: Instant::now(),
        })
    }

    pub fn circuit_open(&self) -> bool {
        (self.epoch.elapsed().as_millis() as u64) < self.circuit_open_until.load(Ordering::Relaxed)
    }

    pub fn trip(&self, duration: Duration) {
        let until = self.epoch.elapsed().as_millis() as u64 + duration.as_millis() as u64;
        self.circuit_open_until.store(until, Ordering::Relaxed);
    }

    pub fn reset_circuit(&self) {
        self.circuit_open_until.store(0, Ordering::Relaxed);
    }

    /// Add authentication and configured headers to an upstream request.
    pub async fn authorize(
        &self,
        builder: reqwest::RequestBuilder,
        imds: &reqwest::Client,
    ) -> anyhow::Result<reqwest::RequestBuilder> {
        let mut builder = builder;
        for (k, v) in &self.headers {
            builder = builder.header(k, v);
        }
        Ok(match &self.auth {
            Auth::None => builder,
            Auth::Header(name, value) => builder.header(name, value),
            Auth::ManagedIdentity {
                resource,
                client_id,
                cached,
            } => {
                let token =
                    managed_identity_token(imds, resource, client_id.as_deref(), cached).await?;
                builder.bearer_auth(token)
            }
        })
    }
}

/// Token from the VM's managed identity (IMDS), cached until 5 minutes
/// before expiry.
pub(crate) async fn managed_identity_token(
    imds: &reqwest::Client,
    resource: &str,
    client_id: Option<&str>,
    cached: &tokio::sync::Mutex<Option<(String, Instant)>>,
) -> anyhow::Result<String> {
    // IMDS throttles around 5 requests/s per VM: only one caller fetches.
    let mut cached = cached.lock().await;
    if let Some((token, expires)) = cached.as_ref()
        && Instant::now() + Duration::from_secs(300) < *expires
    {
        return Ok(token.clone());
    }
    let mut query = vec![("api-version", "2018-02-01"), ("resource", resource)];
    if let Some(id) = client_id {
        query.push(("client_id", id));
    }
    // Overridable for tests; the default is the Azure Instance Metadata Service.
    let endpoint = std::env::var("FLEET_IMDS_ENDPOINT")
        .unwrap_or_else(|_| "http://169.254.169.254/metadata/identity/oauth2/token".into());
    let url = reqwest::Url::parse_with_params(&endpoint, &query)?;
    let body: serde_json::Value = imds
        .get(url)
        .header("Metadata", "true")
        .timeout(Duration::from_secs(10))
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    let token = body["access_token"]
        .as_str()
        .context("IMDS returned no access_token")?
        .to_string();
    let lifetime = body["expires_in"]
        .as_str()
        .and_then(|s| s.parse::<u64>().ok())
        .or_else(|| body["expires_in"].as_u64())
        .unwrap_or(3600);
    *cached = Some((
        token.clone(),
        Instant::now() + Duration::from_secs(lifetime),
    ));
    Ok(token)
}

#[derive(Clone)]
pub enum TargetKind {
    Pool(String),
    Provider(Arc<ProviderRuntime>),
}

#[derive(Clone)]
pub struct PlannedTarget {
    pub kind: TargetKind,
    /// `model` sent upstream.
    pub upstream_model: String,
}

struct RouteRuntime {
    strategy: Strategy,
    targets: Vec<(PlannedTarget, u32)>,
}

pub struct Router {
    routes: HashMap<String, RouteRuntime>,
}

impl Router {
    pub fn from_config(config: &Config) -> anyhow::Result<Self> {
        let providers: HashMap<String, Arc<ProviderRuntime>> = config
            .providers
            .iter()
            .map(|p| Ok((p.name.clone(), Arc::new(ProviderRuntime::from_config(p)?))))
            .collect::<anyhow::Result<_>>()?;
        let mut routes = HashMap::new();
        for route in &config.models {
            let targets = route
                .targets
                .iter()
                .map(|t| {
                    let (kind, default_model) = match (&t.pool, &t.provider) {
                        (Some(pool), _) => (TargetKind::Pool(pool.clone()), pool.clone()),
                        (None, Some(p)) => (
                            TargetKind::Provider(providers[p].clone()),
                            route.name.clone(),
                        ),
                        (None, None) => unreachable!("validated"),
                    };
                    let upstream_model = t.model.clone().unwrap_or(default_model);
                    (
                        PlannedTarget {
                            kind,
                            upstream_model,
                        },
                        t.weight,
                    )
                })
                .collect();
            routes.insert(
                route.name.clone(),
                RouteRuntime {
                    strategy: route.strategy,
                    targets,
                },
            );
        }
        Ok(Self { routes })
    }

    fn explicit(&self) -> bool {
        !self.routes.is_empty()
    }

    /// Public model names (sorted).
    pub fn models(&self, nodes: &NodeRegistry) -> Vec<String> {
        if self.explicit() {
            let mut names: Vec<String> = self.routes.keys().cloned().collect();
            names.sort();
            names
        } else {
            nodes.models()
        }
    }

    pub fn has_model(&self, model: &str, nodes: &NodeRegistry) -> bool {
        if self.explicit() {
            self.routes.contains_key(model)
        } else {
            nodes.has_model(model)
        }
    }

    /// Targets for `model`, in the order to try them.
    pub fn plan(&self, model: &str) -> Vec<PlannedTarget> {
        let Some(route) = self.routes.get(model) else {
            return vec![PlannedTarget {
                kind: TargetKind::Pool(model.to_string()),
                upstream_model: model.to_string(),
            }];
        };
        let mut targets: Vec<(PlannedTarget, u32)> = route.targets.clone();
        if route.strategy == Strategy::Weighted && targets.len() > 1 {
            let total: u32 = targets.iter().map(|(_, w)| *w).sum();
            if total > 0 {
                let mut pick = fastrand::u32(..total);
                let first = targets
                    .iter()
                    .position(|(_, w)| {
                        if pick < *w {
                            true
                        } else {
                            pick -= w;
                            false
                        }
                    })
                    .unwrap_or(0);
                let chosen = targets.remove(first);
                targets.sort_by_key(|t| std::cmp::Reverse(t.1));
                targets.insert(0, chosen);
            }
        }
        targets.into_iter().map(|(t, _)| t).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{ModelRoute, Provider, Target};

    fn config(strategy: Strategy) -> Config {
        Config {
            providers: vec![Provider {
                name: "aoai".into(),
                base_url: "https://x.openai.azure.com/openai/v1/".into(),
                auth: ProviderAuth::None,
                headers: Default::default(),
            }],
            models: vec![ModelRoute {
                name: "chat".into(),
                strategy,
                targets: vec![
                    Target {
                        pool: Some("llama".into()),
                        provider: None,
                        model: None,
                        weight: 3,
                    },
                    Target {
                        pool: None,
                        provider: Some("aoai".into()),
                        model: Some("gpt-4o-mini".into()),
                        weight: 1,
                    },
                ],
            }],
            ..Config::default()
        }
    }

    fn names(plan: &[PlannedTarget]) -> Vec<String> {
        plan.iter()
            .map(|t| match &t.kind {
                TargetKind::Pool(p) => format!("pool:{p}:{}", t.upstream_model),
                TargetKind::Provider(p) => format!("provider:{}:{}", p.name, t.upstream_model),
            })
            .collect()
    }

    #[test]
    fn priority_keeps_order_and_rewrites_models() {
        let router = Router::from_config(&config(Strategy::Priority)).unwrap();
        assert_eq!(
            names(&router.plan("chat")),
            ["pool:llama:llama", "provider:aoai:gpt-4o-mini"]
        );
        assert!(router.has_model("chat", &NodeRegistry::default()));
        assert!(
            !router.has_model("llama", &NodeRegistry::default()),
            "only published names are routable"
        );
    }

    #[test]
    fn weighted_spreads_and_keeps_fallbacks() {
        let router = Router::from_config(&config(Strategy::Weighted)).unwrap();
        let mut first_pool = 0;
        for _ in 0..4000 {
            let plan = names(&router.plan("chat"));
            assert_eq!(plan.len(), 2);
            if plan[0].starts_with("pool") {
                first_pool += 1;
            }
        }
        assert!((2700..3300).contains(&first_pool), "{first_pool}");
    }

    #[test]
    fn implicit_routes_publish_pools() {
        let router = Router::from_config(&Config::default()).unwrap();
        let nodes = NodeRegistry::with_static(vec![("m".into(), vec!["http://a".into()])]);
        assert_eq!(router.models(&nodes), ["m"]);
        assert_eq!(names(&router.plan("m")), ["pool:m:m"]);
        assert_eq!(router.plan("m").len(), 1);
    }
}
