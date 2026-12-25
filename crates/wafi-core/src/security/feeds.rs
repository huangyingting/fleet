//! IP lists downloaded from URLs (Spamhaus DROP, cloud provider ranges, your
//! own blocklist service), refreshed in the background and cached on disk so
//! a restart does not depend on the feed being reachable.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use arc_swap::ArcSwap;
use dashmap::DashMap;
use futures_util::StreamExt;
use sha2::Digest;

use super::ipset::IpSet;

const MAX_FEED_BYTES: usize = 32 * 1024 * 1024;
const RETRY_SECS: u64 = 300;

/// Returns `true` iff `ip` is a globally routable unicast address (rejects
/// loopback, RFC 1918 private, link-local / cloud metadata `169.254.0.0/16`,
/// CGNAT `100.64.0.0/10`, multicast, unspecified, documentation, ULA, and
/// IPv4-mapped non-global IPv6 addresses).
pub fn is_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_public_v4(v4),
        IpAddr::V6(v6) => is_public_v6(v6),
    }
}

fn is_public_v4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    let is_cgnat = o[0] == 100 && (o[1] & 0xc0) == 64;
    let is_benchmark = o[0] == 198 && (o[1] == 18 || o[1] == 19);
    let is_reserved = o[0] >= 240;
    let is_this_net = o[0] == 0;
    !(ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_broadcast()
        || ip.is_documentation()
        || ip.is_multicast()
        || ip.is_unspecified()
        || is_cgnat
        || is_benchmark
        || is_reserved
        || is_this_net)
}

fn is_public_v6(ip: Ipv6Addr) -> bool {
    if let Some(v4) = ip.to_ipv4_mapped() {
        return is_public_v4(v4);
    }
    let segs = ip.segments();
    let is_ula = (segs[0] & 0xfe00) == 0xfc00;
    let is_link_local = (segs[0] & 0xffc0) == 0xfe80;
    let is_doc = segs[0] == 0x2001 && segs[1] == 0x0db8;
    !(ip.is_loopback()
        || ip.is_multicast()
        || ip.is_unspecified()
        || is_ula
        || is_link_local
        || is_doc)
}

/// Parse an `https://` feed URL, reject userinfo/internal hostnames/private IPs,
/// and resolve its host verifying every address is globally routable.
pub fn validate_public_feed_url(url: &str) -> anyhow::Result<(String, Vec<SocketAddr>)> {
    let rest = url
        .strip_prefix("https://")
        .ok_or_else(|| anyhow::anyhow!("remote feed url must use https://"))?;
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    anyhow::ensure!(
        !authority.is_empty() && !authority.contains('@'),
        "remote feed url has invalid authority"
    );
    let (host, port) = if let Some(after_open) = authority.strip_prefix('[') {
        let (h, after_close) = after_open
            .split_once(']')
            .ok_or_else(|| anyhow::anyhow!("remote feed url has malformed IPv6 host"))?;
        let port = if after_close.is_empty() {
            443
        } else if let Some(p) = after_close.strip_prefix(':') {
            p.parse::<u16>()
                .map_err(|_| anyhow::anyhow!("remote feed url has invalid port"))?
        } else {
            anyhow::bail!("remote feed url has invalid authority");
        };
        (h.to_string(), port)
    } else if let Some((h, p)) = authority.rsplit_once(':') {
        let port = p
            .parse::<u16>()
            .map_err(|_| anyhow::anyhow!("remote feed url has invalid port"))?;
        (h.to_string(), port)
    } else {
        (authority.to_string(), 443)
    };
    anyhow::ensure!(
        !host.is_empty() && port != 0,
        "remote feed url missing host"
    );
    let lower = host.trim_end_matches('.').to_ascii_lowercase();
    anyhow::ensure!(
        lower != "localhost"
            && !lower.ends_with(".localhost")
            && !lower.ends_with(".local")
            && !lower.ends_with(".internal"),
        "remote feed url cannot target local/internal hostnames"
    );
    if let Ok(ip) = host.parse::<IpAddr>() {
        anyhow::ensure!(
            is_public_ip(ip),
            "remote feed url cannot target private or non-public IP addresses"
        );
        return Ok((host, vec![SocketAddr::new(ip, port)]));
    }
    let addrs: Vec<SocketAddr> = (host.as_str(), port)
        .to_socket_addrs()
        .map_err(|_| anyhow::anyhow!("remote feed host could not be resolved"))?
        .collect();
    anyhow::ensure!(
        !addrs.is_empty(),
        "remote feed host resolved to no addresses"
    );
    for addr in &addrs {
        anyhow::ensure!(
            is_public_ip(addr.ip()),
            "remote feed host resolves to private or non-public IP address"
        );
    }
    Ok((host, addrs))
}

pub struct Feed {
    pub url: String,
    /// Request headers (another deployment's export needs its token).
    headers: ArcSwap<Vec<(String, String)>>,
    refresh_secs: AtomicU64,
    public_only: AtomicBool,
    set: ArcSwap<IpSet>,
    next_due: AtomicU64,
    cache_file: Option<PathBuf>,
}

impl Feed {
    pub fn contains(&self, ip: IpAddr) -> bool {
        self.set.load().contains(ip)
    }

    pub fn ranges(&self) -> usize {
        self.set.load().ranges()
    }

    pub fn snapshot(&self) -> Arc<IpSet> {
        self.set.load_full()
    }
}

pub struct Feeds {
    by_url: DashMap<String, Arc<Feed>>,
    cache_dir: Option<PathBuf>,
}

impl Feeds {
    pub fn new(cache_dir: Option<PathBuf>) -> Self {
        Self {
            by_url: DashMap::new(),
            cache_dir,
        }
    }

    /// The feed for `url`, created (from the disk cache when present) on
    /// first use.
    pub fn register(&self, url: &str, refresh_secs: u64) -> Arc<Feed> {
        self.register_with(url, refresh_secs, Vec::new())
    }

    /// [`register`](Self::register) with request headers.
    pub fn register_with(
        &self,
        url: &str,
        refresh_secs: u64,
        headers: Vec<(String, String)>,
    ) -> Arc<Feed> {
        self.register_with_policy(url, refresh_secs, headers, false)
    }

    /// Register a feed with optional SSRF-hardened `public_only` enforcement
    /// (requires HTTPS, re-validates public DNS, pins the resolved IP, and
    /// disables HTTP redirects — used for feeds introduced via remote policy API).
    pub fn register_with_policy(
        &self,
        url: &str,
        refresh_secs: u64,
        headers: Vec<(String, String)>,
        public_only: bool,
    ) -> Arc<Feed> {
        if let Some(feed) = self.by_url.get(url) {
            feed.refresh_secs.store(refresh_secs, Ordering::Relaxed);
            feed.headers.store(Arc::new(headers));
            if public_only {
                feed.public_only.store(true, Ordering::Relaxed);
            }
            return feed.clone();
        }
        let cache_file = self.cache_dir.as_ref().map(|dir| {
            let digest = wafi_common::hex::encode(&sha2::Sha256::digest(url.as_bytes())[..12]);
            dir.join(format!("feed-{digest}.txt"))
        });
        let cached = cache_file
            .as_ref()
            .and_then(|f| std::fs::read_to_string(f).ok())
            .and_then(|text| IpSet::parse_text(&text).ok());
        if let Some(set) = &cached {
            tracing::info!(%url, ranges = set.ranges(), "IP feed loaded from cache");
        }
        let feed = Arc::new(Feed {
            url: url.to_string(),
            headers: ArcSwap::from_pointee(headers),
            refresh_secs: AtomicU64::new(refresh_secs),
            public_only: AtomicBool::new(public_only),
            set: ArcSwap::from_pointee(cached.unwrap_or_default()),
            next_due: AtomicU64::new(0),
            cache_file,
        });
        self.by_url.insert(url.to_string(), feed.clone());
        feed
    }

    /// Forget feeds no longer referenced by the policy.
    pub fn retain(&self, urls: &std::collections::HashSet<String>) {
        self.by_url.retain(|url, _| urls.contains(url));
    }

    pub fn all(&self) -> Vec<Arc<Feed>> {
        self.by_url.iter().map(|e| e.value().clone()).collect()
    }

    /// Download every feed that is due.
    pub async fn refresh_due(&self, client: &wafi_http::client::Client) {
        let now = wafi_common::util::unix_now() as u64;
        for feed in self.all() {
            if feed.next_due.load(Ordering::Relaxed) > now {
                continue;
            }
            let next = match fetch(
                client,
                &feed.url,
                &feed.headers.load(),
                feed.public_only.load(Ordering::Relaxed),
            )
            .await
            {
                Ok((set, text)) => {
                    tracing::info!(url = %feed.url, ranges = set.ranges(), "IP feed refreshed");
                    feed.set.store(Arc::new(set));
                    if let Some(file) = &feed.cache_file {
                        let file = file.clone();
                        let _ = tokio::task::spawn_blocking(move || {
                            if let Some(dir) = file.parent() {
                                let _ = std::fs::create_dir_all(dir);
                            }
                            wafi_common::util::atomic_write(&file, text.as_bytes(), 0o640)
                        })
                        .await;
                    }
                    feed.refresh_secs.load(Ordering::Relaxed)
                }
                Err(e) => {
                    tracing::warn!(url = %feed.url, error = %format!("{e:#}"), "IP feed refresh failed; keeping the previous list");
                    RETRY_SECS.min(feed.refresh_secs.load(Ordering::Relaxed))
                }
            };
            feed.next_due.store(now + next, Ordering::Relaxed);
        }
    }
}

async fn fetch(
    client: &wafi_http::client::Client,
    url: &str,
    headers: &[(String, String)],
    public_only: bool,
) -> anyhow::Result<(IpSet, String)> {
    let pinned_client;
    let effective_client = if public_only {
        let url_owned = url.to_string();
        let (host, addrs) =
            tokio::task::spawn_blocking(move || validate_public_feed_url(&url_owned))
                .await
                .map_err(|e| anyhow::anyhow!("feed DNS validation task failed: {e}"))??;
        pinned_client = wafi_http::client::Client::builder()
            .redirect(wafi_http::client::Redirect::none())
            .resolve_to_addrs(&host, &addrs)
            .timeout(Duration::from_secs(60))
            .build()?;
        &pinned_client
    } else {
        client
    };
    let mut request = effective_client.get(url).timeout(Duration::from_secs(60));
    for (name, value) in headers {
        request = request.header(name, value);
    }
    let response = request.send().await?.error_for_status()?;
    let mut body = Vec::new();
    let mut stream = response.bytes_stream();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk?;
        anyhow::ensure!(
            body.len() + chunk.len() <= MAX_FEED_BYTES,
            "feed larger than {MAX_FEED_BYTES} bytes"
        );
        body.extend_from_slice(&chunk);
    }
    let text = String::from_utf8(body)?;
    let set = IpSet::parse_text(&text)?;
    // An empty download is far more likely an outage page than a real list.
    anyhow::ensure!(!set.is_empty(), "feed is empty");
    Ok((set, text))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn downloads_caches_and_survives_failures() {
        let dir = std::env::temp_dir().join(format!("wafi-feeds-{}", wafi_common::rand::u64(..)));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let healthy = Arc::new(std::sync::atomic::AtomicBool::new(true));
        let flag = healthy.clone();
        let app = wafi_http::router::Router::new().route(
            "/drop.txt",
            wafi_http::router::get(move || {
                let ok = flag.load(Ordering::Relaxed);
                async move {
                    if ok {
                        (
                            http::StatusCode::OK,
                            "; Spamhaus DROP\n192.0.2.0/24 ; SBL1\n",
                        )
                    } else {
                        (http::StatusCode::SERVICE_UNAVAILABLE, "")
                    }
                }
            }),
        );
        tokio::spawn(async move { wafi_http::router::serve(listener, app).await });
        let url = format!("http://{addr}/drop.txt");
        let client = wafi_http::client::Client::new();

        let feeds = Feeds::new(Some(dir.clone()));
        let feed = feeds.register(&url, 3600);
        assert!(!feed.contains("192.0.2.9".parse().unwrap()));
        feeds.refresh_due(&client).await;
        assert!(feed.contains("192.0.2.9".parse().unwrap()));

        // A failed refresh keeps the list.
        healthy.store(false, Ordering::Relaxed);
        feed.next_due.store(0, Ordering::Relaxed);
        feeds.refresh_due(&client).await;
        assert!(feed.contains("192.0.2.9".parse().unwrap()));

        // A new process starts from the cache.
        let restarted = Feeds::new(Some(dir.clone()));
        assert!(
            restarted
                .register(&url, 3600)
                .contains("192.0.2.9".parse().unwrap())
        );
        std::fs::remove_dir_all(dir).unwrap();
    }
}
