//! IP lists downloaded from URLs (Spamhaus DROP, cloud provider ranges, your
//! own blocklist service), refreshed in the background and cached on disk so
//! a restart does not depend on the feed being reachable.

use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use arc_swap::ArcSwap;
use dashmap::DashMap;
use futures_util::StreamExt;
use sha2::Digest;

use super::ipset::IpSet;

const MAX_FEED_BYTES: usize = 32 * 1024 * 1024;
const RETRY_SECS: u64 = 300;

pub struct Feed {
    pub url: String,
    /// Request headers (another deployment's export needs its token).
    headers: ArcSwap<Vec<(String, String)>>,
    refresh_secs: AtomicU64,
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
        if let Some(feed) = self.by_url.get(url) {
            feed.refresh_secs.store(refresh_secs, Ordering::Relaxed);
            feed.headers.store(Arc::new(headers));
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
    pub async fn refresh_due(&self, client: &reqwest::Client) {
        let now = wafi_common::util::unix_now() as u64;
        for feed in self.all() {
            if feed.next_due.load(Ordering::Relaxed) > now {
                continue;
            }
            let next = match fetch(client, &feed.url, &feed.headers.load()).await {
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
    client: &reqwest::Client,
    url: &str,
    headers: &[(String, String)],
) -> anyhow::Result<(IpSet, String)> {
    let mut request = client.get(url).timeout(Duration::from_secs(60));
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
        let client = reqwest::Client::new();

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
