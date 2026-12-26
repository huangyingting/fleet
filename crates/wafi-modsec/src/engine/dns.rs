//! DNS for `@rbl`: the engine asks a resolver the host gives it
//! ([`ModSecurity::with_dns_resolver`](super::ModSecurity::with_dns_resolver))
//! for the IPv4 address of a blocklist name. Without one, `@rbl` matches
//! nothing. A gateway answers from a cache it fills without blocking the
//! request; [`SystemResolver`] asks the system's resolver as ModSecurity v3
//! does (`getaddrinfo`, blocking), its answers cached for a while.

use std::collections::HashMap;
use std::net::{Ipv4Addr, ToSocketAddrs};
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// Answers `@rbl`'s questions: the IPv4 address `name` resolves to, if any.
pub trait DnsResolver: Send + Sync {
    /// The first IPv4 address of `name`, or `None` (no such name, no
    /// answer yet, or an error).
    fn resolve_ipv4(&self, name: &str) -> Option<Ipv4Addr>;
}

/// Most names [`SystemResolver`] keeps answers for; past it the cache
/// starts over.
const CACHE_ENTRIES: usize = 10_000;

/// The system's resolver, blocking, its answers (and the lack of one) kept
/// for `ttl`. Meant for an engine run outside an async runtime, as v3's is.
pub struct SystemResolver {
    ttl: Duration,
    cache: Mutex<HashMap<String, (Option<Ipv4Addr>, Instant)>>,
}

impl SystemResolver {
    /// A resolver keeping answers for `ttl`.
    pub fn new(ttl: Duration) -> Self {
        Self {
            ttl,
            cache: Mutex::new(HashMap::new()),
        }
    }
}

impl Default for SystemResolver {
    fn default() -> Self {
        Self::new(Duration::from_secs(300))
    }
}

impl DnsResolver for SystemResolver {
    fn resolve_ipv4(&self, name: &str) -> Option<Ipv4Addr> {
        let now = Instant::now();
        if let Some((answer, at)) = self.cache.lock().ok()?.get(name) {
            if now.duration_since(*at) < self.ttl {
                return *answer;
            }
        }
        let answer = (name, 0).to_socket_addrs().ok().and_then(|mut addrs| {
            addrs.find_map(|addr| match addr.ip() {
                std::net::IpAddr::V4(v4) => Some(v4),
                std::net::IpAddr::V6(_) => None,
            })
        });
        let mut cache = self.cache.lock().ok()?;
        if cache.len() >= CACHE_ENTRIES {
            cache.clear();
        }
        cache.insert(name.to_owned(), (answer, now));
        answer
    }
}
