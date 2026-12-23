//! Sites: which hostnames are served and how (LLM API or reverse proxy).

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use axum::http::{Request, header};

use crate::config::{Config, SiteKind};
use crate::waf::WafMode;

/// One upstream server of a proxy route, with passive health.
pub struct Upstream {
    pub base: String,
    circuit_open_until: AtomicU64,
    epoch: Instant,
}

impl Upstream {
    fn new(base: &str) -> Arc<Self> {
        Arc::new(Self {
            base: base.trim_end_matches('/').to_string(),
            circuit_open_until: AtomicU64::new(0),
            epoch: Instant::now(),
        })
    }

    pub fn healthy(&self) -> bool {
        (self.epoch.elapsed().as_millis() as u64) >= self.circuit_open_until.load(Ordering::Relaxed)
    }

    pub fn trip(&self, duration: Duration) {
        let until = self.epoch.elapsed().as_millis() as u64 + duration.as_millis() as u64;
        self.circuit_open_until.store(until, Ordering::Relaxed);
    }

    pub fn reset(&self) {
        self.circuit_open_until.store(0, Ordering::Relaxed);
    }
}

pub struct ProxyRoute {
    pub prefix: String,
    pub upstreams: Vec<Arc<Upstream>>,
    next: AtomicUsize,
}

impl ProxyRoute {
    /// Upstreams in the order to try: round-robin start, healthy first.
    pub fn order(&self) -> Vec<Arc<Upstream>> {
        let n = self.upstreams.len();
        let start = self.next.fetch_add(1, Ordering::Relaxed) % n.max(1);
        let rotated: Vec<Arc<Upstream>> = (0..n)
            .map(|i| self.upstreams[(start + i) % n].clone())
            .collect();
        let (mut healthy, unhealthy): (Vec<_>, Vec<_>) =
            rotated.into_iter().partition(|u| u.healthy());
        healthy.extend(unhealthy);
        healthy
    }
}

pub struct Site {
    /// Name for logs and metrics: the first host, or "default".
    pub name: String,
    pub kind: SiteKind,
    /// None: the global WAF mode.
    pub waf: Option<WafMode>,
    pub max_body_bytes: usize,
    /// Longest prefix first.
    pub routes: Vec<ProxyRoute>,
}

impl Site {
    pub fn waf_mode(&self, global: Option<WafMode>) -> WafMode {
        self.waf.or(global).unwrap_or(WafMode::Off)
    }

    pub fn route(&self, path: &str) -> Option<&ProxyRoute> {
        self.routes.iter().find(|r| path.starts_with(&r.prefix))
    }
}

pub struct Sites {
    by_host: HashMap<String, Arc<Site>>,
    default: Option<Arc<Site>>,
}

impl Sites {
    pub fn from_config(config: &Config) -> Self {
        let mut by_host = HashMap::new();
        let mut default = None;
        let sites: Vec<crate::config::Site> = if config.sites.is_empty() {
            vec![crate::config::Site {
                hosts: vec![],
                kind: SiteKind::Llm,
                upstreams: vec![],
                routes: vec![],
                waf: None,
                max_body_bytes: None,
            }]
        } else {
            config.sites.clone()
        };
        for site in sites {
            let mut routes: Vec<ProxyRoute> = site
                .routes
                .iter()
                .map(|r| ProxyRoute {
                    prefix: r.path.clone(),
                    upstreams: r.upstreams.iter().map(|u| Upstream::new(u)).collect(),
                    next: AtomicUsize::new(0),
                })
                .collect();
            if !site.upstreams.is_empty() {
                routes.push(ProxyRoute {
                    prefix: "/".into(),
                    upstreams: site.upstreams.iter().map(|u| Upstream::new(u)).collect(),
                    next: AtomicUsize::new(0),
                });
            }
            routes.sort_by_key(|r| std::cmp::Reverse(r.prefix.len()));
            let runtime = Arc::new(Site {
                name: site
                    .hosts
                    .first()
                    .cloned()
                    .unwrap_or_else(|| "default".into()),
                kind: site.kind,
                waf: site.waf,
                max_body_bytes: site.max_body_bytes.unwrap_or(config.max_body_bytes),
                routes,
            });
            if site.hosts.is_empty() {
                default = Some(runtime.clone());
            }
            for host in site.hosts {
                by_host.insert(host, runtime.clone());
            }
        }
        Self { by_host, default }
    }

    pub fn find(&self, host: Option<&str>) -> Option<Arc<Site>> {
        host.and_then(|h| self.by_host.get(h))
            .or(self.default.as_ref())
            .cloned()
    }
}

/// Host of a request (HTTP/2 authority or Host header), lower case, no port.
pub fn request_host<B>(req: &Request<B>) -> Option<String> {
    let raw = req.uri().host().map(str::to_string).or_else(|| {
        req.headers()
            .get(header::HOST)
            .and_then(|h| h.to_str().ok())
            .map(str::to_string)
    })?;
    let host = if raw.starts_with('[') {
        raw.split(']')
            .next()
            .map(|h| format!("{h}]"))
            .unwrap_or(raw)
    } else {
        raw.rsplit_once(':')
            .map_or(raw.as_str(), |(h, _)| h)
            .to_string()
    };
    Some(host.to_ascii_lowercase())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{Site as SiteConfig, SiteRoute};

    fn config() -> Config {
        Config {
            sites: vec![
                SiteConfig {
                    hosts: vec!["llm.example.com".into()],
                    kind: SiteKind::Llm,
                    upstreams: vec![],
                    routes: vec![],
                    waf: None,
                    max_body_bytes: None,
                },
                SiteConfig {
                    hosts: vec!["app.example.com".into()],
                    kind: SiteKind::Proxy,
                    upstreams: vec!["http://root".into()],
                    routes: vec![SiteRoute {
                        path: "/api/".into(),
                        upstreams: vec!["http://api1".into(), "http://api2".into()],
                    }],
                    waf: Some(WafMode::Detect),
                    max_body_bytes: Some(10),
                },
            ],
            ..Config::default()
        }
    }

    #[test]
    fn finds_sites_by_host_and_routes_by_longest_prefix() {
        let sites = Sites::from_config(&config());
        assert!(
            sites.find(Some("unknown.example.com")).is_none(),
            "no default site configured"
        );
        let app = sites.find(Some("app.example.com")).unwrap();
        assert_eq!(app.route("/api/users").unwrap().prefix, "/api/");
        assert_eq!(app.route("/index.html").unwrap().prefix, "/");
        assert_eq!(app.waf_mode(Some(WafMode::Block)), WafMode::Detect);
        assert_eq!(
            sites.find(Some("llm.example.com")).unwrap().kind,
            SiteKind::Llm
        );
    }

    #[test]
    fn round_robin_prefers_healthy_upstreams() {
        let sites = Sites::from_config(&config());
        let app = sites.find(Some("app.example.com")).unwrap();
        let route = app.route("/api/x").unwrap();
        let first: Vec<String> = (0..4).map(|_| route.order()[0].base.clone()).collect();
        assert_eq!(
            first,
            ["http://api1", "http://api2", "http://api1", "http://api2"]
        );
        route.upstreams[0].trip(Duration::from_secs(60));
        for _ in 0..4 {
            assert_eq!(route.order()[0].base, "http://api2");
        }
    }

    #[test]
    fn host_parsing() {
        let req = |host: &str| {
            Request::builder()
                .uri("/")
                .header(header::HOST, host)
                .body(())
                .unwrap()
        };
        assert_eq!(
            request_host(&req("App.Example.com:8443")).unwrap(),
            "app.example.com"
        );
        assert_eq!(request_host(&req("[::1]:443")).unwrap(), "[::1]");
        let h2 = Request::builder()
            .uri("https://llm.example.com/v1/models")
            .body(())
            .unwrap();
        assert_eq!(request_host(&h2).unwrap(), "llm.example.com");
    }

    #[test]
    fn without_sites_everything_is_the_llm_api() {
        let sites = Sites::from_config(&Config::default());
        assert_eq!(sites.find(Some("anything")).unwrap().kind, SiteKind::Llm);
        assert_eq!(sites.find(None).unwrap().kind, SiteKind::Llm);
    }
}
