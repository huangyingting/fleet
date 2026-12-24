//! Choosing upstreams (`lb`): round robin by weight (nginx's smooth
//! weighted round robin), least connections, random, first available,
//! consistent hashing of the client address or a header (rendezvous
//! hashing: few clients move when upstreams come or go), and sticky
//! sessions by cookie. Unhealthy upstreams come last, tried only when no
//! other is left.

use std::net::IpAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use axum::http::{HeaderMap, HeaderName, HeaderValue, header};

use crate::config::{LbPolicy, LoadBalancing};
use crate::sites::Upstream;

const DEFAULT_COOKIE: &str = "fleet_upstream";

/// What a choice may depend on.
pub struct Pick<'a> {
    pub ip: IpAddr,
    pub headers: &'a HeaderMap,
}

pub struct Balancer {
    policy: LbPolicy,
    weights: Vec<u32>,
    header: Option<HeaderName>,
    cookie: String,
    cookie_max_age: Option<u64>,
    next: AtomicUsize,
    /// Smooth weighted round robin: each upstream's current weight.
    current: Mutex<Vec<i64>>,
}

impl Balancer {
    pub fn new(lb: Option<&LoadBalancing>, upstreams: usize) -> Self {
        let lb = lb.cloned().unwrap_or_default();
        let weights = if lb.weights.len() == upstreams {
            lb.weights.clone()
        } else {
            vec![1; upstreams]
        };
        Self {
            policy: lb.policy,
            weights,
            header: lb
                .header
                .as_deref()
                .and_then(|h| HeaderName::from_bytes(h.to_ascii_lowercase().as_bytes()).ok()),
            cookie: lb.cookie.unwrap_or_else(|| DEFAULT_COOKIE.into()),
            cookie_max_age: lb.cookie_max_age_secs,
            next: AtomicUsize::new(0),
            current: Mutex::new(vec![0; upstreams]),
        }
    }

    /// The upstreams in the order to try.
    pub fn order(&self, upstreams: &[Arc<Upstream>], pick: Option<&Pick>) -> Vec<Arc<Upstream>> {
        let n = upstreams.len();
        match n {
            0 => return Vec::new(),
            1 => return vec![upstreams[0].clone()],
            _ => {}
        }
        let healthy: Vec<usize> = (0..n).filter(|&i| upstreams[i].healthy()).collect();
        let candidates: Vec<usize> = if healthy.is_empty() {
            (0..n).collect()
        } else {
            healthy
        };
        let hashed = |key: &[u8]| self.rendezvous(upstreams, &candidates, key);
        let first = match (self.policy, pick) {
            (LbPolicy::First, _) => candidates[0],
            (LbPolicy::Random, _) => self.random(&candidates),
            (LbPolicy::LeastConn, _) => self.least_conn(upstreams, &candidates),
            (LbPolicy::IpHash, Some(pick)) => hashed(&ip_key(pick.ip)),
            (LbPolicy::Header, Some(pick)) => {
                match self.header.as_ref().and_then(|h| pick.headers.get(h)) {
                    Some(value) => hashed(value.as_bytes()),
                    None => self.round_robin(&candidates),
                }
            }
            (LbPolicy::Cookie, Some(pick)) => {
                match self.sticky(upstreams, &candidates, pick.headers) {
                    Some(i) => i,
                    None => self.round_robin(&candidates),
                }
            }
            _ => self.round_robin(&candidates),
        };
        // Then the other candidates in turn after it, then the rest.
        let position = candidates.iter().position(|&i| i == first).unwrap_or(0);
        let mut order: Vec<Arc<Upstream>> = (0..candidates.len())
            .map(|k| upstreams[candidates[(position + k) % candidates.len()]].clone())
            .collect();
        order.extend(
            (0..n)
                .filter(|i| !candidates.contains(i))
                .map(|i| upstreams[i].clone()),
        );
        order
    }

    fn round_robin(&self, candidates: &[usize]) -> usize {
        if candidates
            .iter()
            .all(|&i| self.weights[i] == self.weights[candidates[0]])
        {
            return candidates[self.next.fetch_add(1, Ordering::Relaxed) % candidates.len()];
        }
        // nginx's smooth weighted round robin: spreads the heavier ones out.
        let mut current = self.current.lock().unwrap_or_else(|e| e.into_inner());
        let total: i64 = candidates.iter().map(|&i| i64::from(self.weights[i])).sum();
        let mut best = candidates[0];
        for &i in candidates {
            current[i] += i64::from(self.weights[i]);
            if current[i] > current[best] {
                best = i;
            }
        }
        current[best] -= total;
        best
    }

    fn random(&self, candidates: &[usize]) -> usize {
        let total: u64 = candidates.iter().map(|&i| u64::from(self.weights[i])).sum();
        let mut point = fastrand::u64(0..total.max(1));
        for &i in candidates {
            let w = u64::from(self.weights[i]);
            if point < w {
                return i;
            }
            point -= w;
        }
        candidates[0]
    }

    /// The fewest requests in flight per unit of weight; ties in turn.
    fn least_conn(&self, upstreams: &[Arc<Upstream>], candidates: &[usize]) -> usize {
        let start = self.next.fetch_add(1, Ordering::Relaxed);
        let load = |i: usize| upstreams[i].in_flight() as u64 * 1000 / u64::from(self.weights[i]);
        (0..candidates.len())
            .map(|k| candidates[(start + k) % candidates.len()])
            .min_by_key(|&i| load(i))
            .expect("candidates")
    }

    /// Weighted rendezvous hashing: the highest score wins, and only the
    /// clients of an upstream that leaves move.
    fn rendezvous(&self, upstreams: &[Arc<Upstream>], candidates: &[usize], key: &[u8]) -> usize {
        let score = |i: usize| {
            let h = hash(key, upstreams[i].base.as_bytes());
            // A uniform value in (0, 1).
            let u = ((h >> 11) as f64 + 0.5) / (1u64 << 53) as f64;
            -f64::from(self.weights[i]) / u.ln()
        };
        candidates
            .iter()
            .copied()
            .max_by(|&a, &b| score(a).total_cmp(&score(b)))
            .expect("candidates")
    }

    /// The upstream the client's cookie names, if it is a candidate.
    fn sticky(
        &self,
        upstreams: &[Arc<Upstream>],
        candidates: &[usize],
        headers: &HeaderMap,
    ) -> Option<usize> {
        let id = cookie(headers, &self.cookie)?;
        candidates.iter().copied().find(|&i| upstreams[i].id == id)
    }

    /// `cookie` policy: the `Set-Cookie` naming `upstream`, unless the
    /// client's cookie already does.
    pub fn set_cookie(
        &self,
        upstream: &Upstream,
        headers: &HeaderMap,
        secure: bool,
    ) -> Option<HeaderValue> {
        if self.policy != LbPolicy::Cookie
            || cookie(headers, &self.cookie) == Some(upstream.id.as_str())
        {
            return None;
        }
        let mut value = format!(
            "{}={}; Path=/; HttpOnly; SameSite=Lax",
            self.cookie, upstream.id
        );
        if secure {
            value.push_str("; Secure");
        }
        if let Some(age) = self.cookie_max_age {
            value.push_str(&format!("; Max-Age={age}"));
        }
        HeaderValue::from_str(&value).ok()
    }
}

/// A cookie's value from the request's `Cookie` headers.
fn cookie<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .filter_map(|pair| pair.trim().split_once('='))
        .find(|(k, _)| *k == name)
        .map(|(_, v)| v)
}

/// The client address as hashed: IPv6 by /64, as the gateway counts clients.
fn ip_key(ip: IpAddr) -> Vec<u8> {
    match ip.to_canonical() {
        IpAddr::V4(v4) => v4.octets().to_vec(),
        IpAddr::V6(v6) => v6.octets()[..8].to_vec(),
    }
}

/// FNV-1a and a SplitMix64 finish: stable across processes and versions,
/// so every gateway instance maps a key to the same upstream.
fn hash(key: &[u8], upstream: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in key.iter().chain(&[0xff]).chain(upstream) {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    h = (h ^ (h >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    h = (h ^ (h >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    h ^ (h >> 31)
}

/// A request in flight to an upstream (`least_conn`), until dropped.
pub struct InFlight(Arc<Upstream>);

impl InFlight {
    pub fn new(upstream: &Arc<Upstream>) -> Self {
        upstream.active.fetch_add(1, Ordering::Relaxed);
        Self(upstream.clone())
    }
}

impl Drop for InFlight {
    fn drop(&mut self) {
        self.0.active.fetch_sub(1, Ordering::Relaxed);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn upstreams(n: usize) -> Vec<Arc<Upstream>> {
        (0..n)
            .map(|i| Upstream::new(&format!("http://u{i}")))
            .collect()
    }

    fn lb(policy: LbPolicy, weights: &[u32]) -> LoadBalancing {
        LoadBalancing {
            policy,
            weights: weights.to_vec(),
            header: (policy == LbPolicy::Header).then(|| "x-user".into()),
            ..Default::default()
        }
    }

    fn firsts(b: &Balancer, ups: &[Arc<Upstream>], pick: Option<&Pick>, n: usize) -> Vec<String> {
        (0..n).map(|_| b.order(ups, pick)[0].base.clone()).collect()
    }

    #[test]
    fn weighted_round_robin_is_smooth() {
        let ups = upstreams(3);
        let b = Balancer::new(Some(&lb(LbPolicy::RoundRobin, &[5, 1, 1])), 3);
        let picks = firsts(&b, &ups, None, 7);
        // nginx's sequence for 5:1:1 - a a b a c a a.
        assert_eq!(
            picks,
            [
                "http://u0",
                "http://u0",
                "http://u1",
                "http://u0",
                "http://u2",
                "http://u0",
                "http://u0"
            ]
        );
        // Unweighted: in turn; failed upstreams skipped.
        let b = Balancer::new(None, 3);
        ups[1].trip(std::time::Duration::from_secs(60));
        assert_eq!(
            firsts(&b, &ups, None, 4),
            ["http://u0", "http://u2", "http://u0", "http://u2"]
        );
        assert_eq!(
            b.order(&ups, None).last().unwrap().base,
            "http://u1",
            "unhealthy last"
        );
    }

    #[test]
    fn least_conn_and_first() {
        let ups = upstreams(3);
        let b = Balancer::new(Some(&lb(LbPolicy::LeastConn, &[])), 3);
        let _busy = [
            InFlight::new(&ups[0]),
            InFlight::new(&ups[0]),
            InFlight::new(&ups[2]),
        ];
        assert!(firsts(&b, &ups, None, 5).iter().all(|u| u == "http://u1"));
        let b = Balancer::new(Some(&lb(LbPolicy::First, &[])), 3);
        assert!(firsts(&b, &ups, None, 3).iter().all(|u| u == "http://u0"));
        ups[0].set_down(true);
        assert_eq!(b.order(&ups, None)[0].base, "http://u1");
    }

    #[test]
    fn hashing_is_consistent() {
        let headers = HeaderMap::new();
        let ups = upstreams(5);
        let b = Balancer::new(Some(&lb(LbPolicy::IpHash, &[])), 5);
        let before: Vec<String> = (0..200u8)
            .map(|i| {
                let pick = Pick {
                    ip: IpAddr::from([10, 0, 0, i]),
                    headers: &headers,
                };
                b.order(&ups, Some(&pick))[0].base.clone()
            })
            .collect();
        // Every client sticks; spread over all upstreams.
        for (i, first) in before.iter().enumerate() {
            let pick = Pick {
                ip: IpAddr::from([10, 0, 0, i as u8]),
                headers: &headers,
            };
            assert_eq!(&b.order(&ups, Some(&pick))[0].base, first);
        }
        assert_eq!(
            before
                .iter()
                .collect::<std::collections::HashSet<_>>()
                .len(),
            5
        );
        // One upstream fails: only its clients move.
        ups[3].trip(std::time::Duration::from_secs(60));
        for (i, first) in before.iter().enumerate() {
            let pick = Pick {
                ip: IpAddr::from([10, 0, 0, i as u8]),
                headers: &headers,
            };
            let now = b.order(&ups, Some(&pick))[0].base.clone();
            if first != "http://u3" {
                assert_eq!(&now, first);
            } else {
                assert_ne!(now, "http://u3");
            }
        }
    }

    #[test]
    fn sticky_cookies() {
        let ups = upstreams(3);
        let b = Balancer::new(
            Some(&LoadBalancing {
                policy: LbPolicy::Cookie,
                cookie_max_age_secs: Some(60),
                ..Default::default()
            }),
            3,
        );
        let none = HeaderMap::new();
        let pick = Pick {
            ip: IpAddr::from([1, 1, 1, 1]),
            headers: &none,
        };
        let first = b.order(&ups, Some(&pick))[0].clone();
        let set = b.set_cookie(&first, &none, true).unwrap();
        let set = set.to_str().unwrap();
        assert!(
            set.starts_with(&format!(
                "fleet_upstream={}; Path=/; HttpOnly; SameSite=Lax; Secure; Max-Age=60",
                first.id
            )),
            "{set}"
        );
        let mut with = HeaderMap::new();
        with.insert(
            header::COOKIE,
            format!("a=b; fleet_upstream={}", ups[2].id)
                .parse()
                .unwrap(),
        );
        let pick = Pick {
            ip: IpAddr::from([1, 1, 1, 1]),
            headers: &with,
        };
        for _ in 0..5 {
            assert_eq!(b.order(&ups, Some(&pick))[0].base, "http://u2");
        }
        assert!(b.set_cookie(&ups[2], &with, true).is_none(), "already set");
        // The upstream is gone: another, and a new cookie.
        ups[2].set_down(true);
        let other = b.order(&ups, Some(&pick))[0].clone();
        assert_ne!(other.base, "http://u2");
        assert!(b.set_cookie(&other, &with, true).is_some());
    }
}
