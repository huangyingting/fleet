//! Choosing upstreams (`lb`): round robin by weight (nginx's smooth
//! weighted round robin), least connections, random, first available,
//! consistent hashing of the client address or a header (rendezvous
//! hashing: few clients move when upstreams come or go), and sticky
//! sessions by cookie. Unhealthy upstreams come last, tried only when no
//! other is left.

use std::net::IpAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use http::{HeaderMap, HeaderName, HeaderValue, header};

use crate::config::{LbPolicy, LoadBalancing};
use crate::sites::Upstream;

const DEFAULT_COOKIE: &str = "wafi_upstream";
const STACK_CANDIDATES: usize = 64;

/// What a choice may depend on.
pub struct Pick<'a> {
    pub ip: IpAddr,
    pub headers: &'a HeaderMap,
}

pub struct Balancer {
    policy: LbPolicy,
    weights: Vec<u32>,
    equal_weights: bool,
    slow_start_ms: u64,
    header: Option<HeaderName>,
    cookie: String,
    cookie_max_age: Option<u64>,
    next: AtomicUsize,
    /// Smooth weighted round robin: each upstream's current weight.
    current: Mutex<Vec<i64>>,
}

impl Balancer {
    pub fn new(lb: Option<&LoadBalancing>, upstreams: usize) -> Self {
        Self::new_with_slow_start(lb, upstreams, 0)
    }

    pub fn new_with_slow_start(
        lb: Option<&LoadBalancing>,
        upstreams: usize,
        slow_start_ms: u64,
    ) -> Self {
        let lb = lb.cloned().unwrap_or_default();
        let weights = if lb.weights.len() == upstreams {
            lb.weights.clone()
        } else {
            vec![1; upstreams]
        };
        let equal_weights = weights
            .first()
            .is_none_or(|&w0| weights.iter().all(|&w| w == w0));
        Self {
            policy: lb.policy,
            weights,
            equal_weights,
            slow_start_ms,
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

    /// Whether this balancer uses cookie stickiness (and therefore needs to
    /// inspect the client's `Cookie` header after proxying).
    #[inline]
    pub fn is_cookie(&self) -> bool {
        self.policy == LbPolicy::Cookie
    }

    /// Whether this balancer depends on per-upstream in-flight request counts.
    #[inline]
    pub fn tracks_in_flight(&self, upstreams: usize) -> bool {
        self.policy == LbPolicy::LeastConn && upstreams > 1
    }

    /// The first upstream to try: identical to `order(upstreams, pick).into_iter().next()`,
    /// without allocating intermediate `Vec`s on the common paths.
    pub fn first(&self, upstreams: &[Arc<Upstream>], pick: Option<&Pick>) -> Option<Arc<Upstream>> {
        let n = upstreams.len();
        match n {
            0 => return None,
            1 => return Some(upstreams[0].clone()),
            _ => {}
        }
        if self.policy == LbPolicy::Cookie
            && let Some(pick) = pick
            && let Some(id) = cookie(pick.headers, &self.cookie)
            && let Some(u) = upstreams.iter().find(|u| u.id == id && u.healthy())
        {
            return Some(u.clone());
        }
        if self.policy == LbPolicy::First {
            return upstreams
                .iter()
                .find(|u| u.healthy())
                .or_else(|| upstreams.first())
                .cloned();
        }
        let idx = if n <= STACK_CANDIDATES {
            let mut healthy_mask: u64 = 0;
            let mut ready_mask: u64 = 0;
            for (i, u) in upstreams.iter().enumerate() {
                if u.healthy() {
                    healthy_mask |= 1u64 << i;
                    if u.has_bulkhead_capacity() {
                        ready_mask |= 1u64 << i;
                    }
                }
            }
            let effective_mask = if ready_mask != 0 {
                ready_mask
            } else {
                healthy_mask
            };
            let all_mask = if n == 64 { u64::MAX } else { (1u64 << n) - 1 };
            if effective_mask == all_mask || effective_mask == 0 {
                self.select_all(upstreams, pick)
            } else {
                self.select_masked(upstreams, effective_mask, pick)
            }
        } else if upstreams
            .iter()
            .all(|u| u.healthy() && u.has_bulkhead_capacity())
        {
            self.select_all(upstreams, pick)
        } else {
            let ready: Vec<usize> = (0..n)
                .filter(|&i| upstreams[i].healthy() && upstreams[i].has_bulkhead_capacity())
                .collect();
            let chosen = if !ready.is_empty() {
                ready
            } else {
                (0..n).filter(|&i| upstreams[i].healthy()).collect()
            };
            if chosen.is_empty() {
                self.select_all(upstreams, pick)
            } else {
                self.select(upstreams, &chosen, pick)
            }
        };
        Some(upstreams[idx].clone())
    }

    /// The upstreams in the order to try.
    pub fn order(&self, upstreams: &[Arc<Upstream>], pick: Option<&Pick>) -> Vec<Arc<Upstream>> {
        let n = upstreams.len();
        match n {
            0 => return Vec::new(),
            1 => return vec![upstreams[0].clone()],
            _ => {}
        }
        if n <= STACK_CANDIDATES {
            let mut healthy_mask: u64 = 0;
            let mut ready_mask: u64 = 0;
            for (i, u) in upstreams.iter().enumerate() {
                if u.healthy() {
                    healthy_mask |= 1u64 << i;
                    if u.has_bulkhead_capacity() {
                        ready_mask |= 1u64 << i;
                    }
                }
            }
            let effective_mask = if ready_mask != 0 {
                ready_mask
            } else {
                healthy_mask
            };
            let all_mask = if n == 64 { u64::MAX } else { (1u64 << n) - 1 };
            if effective_mask == all_mask || effective_mask == 0 {
                let first = self.select_all(upstreams, pick);
                return (0..n).map(|k| upstreams[(first + k) % n].clone()).collect();
            }
            let mut stack = [0usize; STACK_CANDIDATES];
            let mut len = 0;
            let mut mask = effective_mask;
            while mask != 0 {
                let i = mask.trailing_zeros() as usize;
                stack[len] = i;
                len += 1;
                mask &= mask - 1;
            }
            let candidates = &stack[..len];
            let first = self.select(upstreams, candidates, pick);
            let position = candidates.iter().position(|&i| i == first).unwrap_or(0);
            let mut order = Vec::with_capacity(n);
            for k in 0..len {
                order.push(upstreams[candidates[(position + k) % len]].clone());
            }
            // Healthy but saturated peers next, then unhealthy peers last.
            let saturated_mask = healthy_mask & !effective_mask;
            let mut sm = saturated_mask;
            while sm != 0 {
                let i = sm.trailing_zeros() as usize;
                order.push(upstreams[i].clone());
                sm &= sm - 1;
            }
            for (i, u) in upstreams.iter().enumerate() {
                if (healthy_mask & (1u64 << i)) == 0 {
                    order.push(u.clone());
                }
            }
            return order;
        }
        let healthy: Vec<usize> = (0..n).filter(|&i| upstreams[i].healthy()).collect();
        if healthy.is_empty() || healthy.len() == n {
            let first = self.select_all(upstreams, pick);
            return (0..n).map(|k| upstreams[(first + k) % n].clone()).collect();
        }
        let first = self.select(upstreams, &healthy, pick);
        // Then the other candidates in turn after it, then the rest.
        let position = healthy.iter().position(|&i| i == first).unwrap_or(0);
        let mut order = Vec::with_capacity(n);
        for k in 0..healthy.len() {
            order.push(upstreams[healthy[(position + k) % healthy.len()]].clone());
        }
        order.extend(
            (0..n)
                .filter(|i| !healthy.contains(i))
                .map(|i| upstreams[i].clone()),
        );
        order
    }

    fn select_masked(
        &self,
        upstreams: &[Arc<Upstream>],
        mut healthy_mask: u64,
        pick: Option<&Pick>,
    ) -> usize {
        let mut stack = [0usize; STACK_CANDIDATES];
        let mut len = 0;
        while healthy_mask != 0 {
            let i = healthy_mask.trailing_zeros() as usize;
            stack[len] = i;
            len += 1;
            healthy_mask &= healthy_mask - 1;
        }
        self.select(upstreams, &stack[..len], pick)
    }

    fn select(
        &self,
        upstreams: &[Arc<Upstream>],
        candidates: &[usize],
        pick: Option<&Pick>,
    ) -> usize {
        match (self.policy, pick) {
            (LbPolicy::First, _) => candidates[0],
            (LbPolicy::Random, _) => self.random(upstreams, candidates),
            (LbPolicy::LeastConn, _) => self.least_conn(upstreams, candidates),
            (LbPolicy::IpHash, Some(pick)) => {
                let key = ip_key(pick.ip);
                self.rendezvous(upstreams, candidates, key.as_slice())
            }
            (LbPolicy::Header, Some(pick)) => {
                match self.header.as_ref().and_then(|h| pick.headers.get(h)) {
                    Some(value) => self.rendezvous(upstreams, candidates, value.as_bytes()),
                    None => self.round_robin(upstreams, candidates),
                }
            }
            (LbPolicy::Cookie, Some(pick)) => {
                match self.sticky(upstreams, candidates, pick.headers) {
                    Some(i) => i,
                    None => self.round_robin(upstreams, candidates),
                }
            }
            _ => self.round_robin(upstreams, candidates),
        }
    }

    fn select_all(&self, upstreams: &[Arc<Upstream>], pick: Option<&Pick>) -> usize {
        match (self.policy, pick) {
            (LbPolicy::First, _) => 0,
            (LbPolicy::Random, _) => self.random_all(upstreams),
            (LbPolicy::LeastConn, _) => self.least_conn_all(upstreams),
            (LbPolicy::IpHash, Some(pick)) => {
                let key = ip_key(pick.ip);
                self.rendezvous_all(upstreams, key.as_slice())
            }
            (LbPolicy::Header, Some(pick)) => {
                match self.header.as_ref().and_then(|h| pick.headers.get(h)) {
                    Some(value) => self.rendezvous_all(upstreams, value.as_bytes()),
                    None => self.round_robin_all(upstreams),
                }
            }
            (LbPolicy::Cookie, Some(pick)) => match self.sticky_all(upstreams, pick.headers) {
                Some(i) => i,
                None => self.round_robin_all(upstreams),
            },
            _ => self.round_robin_all(upstreams),
        }
    }

    #[inline]
    fn effective_weight(&self, upstreams: &[Arc<Upstream>], idx: usize) -> i64 {
        let base = i64::from(self.weights[idx].max(1));
        if self.slow_start_ms == 0 {
            return base;
        }
        let factor = i64::from(upstreams[idx].slow_start_factor(self.slow_start_ms));
        (base * factor).max(1)
    }

    fn round_robin(&self, upstreams: &[Arc<Upstream>], candidates: &[usize]) -> usize {
        let slow_active = self.slow_start_ms > 0
            && candidates
                .iter()
                .any(|&i| upstreams[i].slow_start_factor(self.slow_start_ms) < 100);
        if !slow_active
            && (self.equal_weights
                || candidates
                    .iter()
                    .all(|&i| self.weights[i] == self.weights[candidates[0]]))
        {
            return candidates[self.next.fetch_add(1, Ordering::Relaxed) % candidates.len()];
        }
        // nginx's smooth weighted round robin (with slow-start weight scaling
        // when recovering upstreams are ramping up).
        let mut current = self.current.lock().unwrap_or_else(|e| e.into_inner());
        let mut total = 0i64;
        let mut best = candidates[0];
        for &i in candidates {
            let w = self.effective_weight(upstreams, i);
            total += w;
            current[i] += w;
            if current[i] > current[best] {
                best = i;
            }
        }
        current[best] -= total;
        best
    }

    fn round_robin_all(&self, upstreams: &[Arc<Upstream>]) -> usize {
        let n = upstreams.len();
        let slow_active = self.slow_start_ms > 0
            && upstreams
                .iter()
                .any(|u| u.slow_start_factor(self.slow_start_ms) < 100);
        if !slow_active
            && (self.equal_weights || self.weights[..n].iter().all(|&w| w == self.weights[0]))
        {
            return self.next.fetch_add(1, Ordering::Relaxed) % n;
        }
        let mut current = self.current.lock().unwrap_or_else(|e| e.into_inner());
        let mut total = 0i64;
        let mut best = 0;
        for i in 0..n {
            let w = self.effective_weight(upstreams, i);
            total += w;
            current[i] += w;
            if current[i] > current[best] {
                best = i;
            }
        }
        current[best] -= total;
        best
    }

    fn random(&self, upstreams: &[Arc<Upstream>], candidates: &[usize]) -> usize {
        let slow_active = self.slow_start_ms > 0
            && candidates
                .iter()
                .any(|&i| upstreams[i].slow_start_factor(self.slow_start_ms) < 100);
        if !slow_active && self.equal_weights && self.weights[candidates[0]] > 0 {
            return candidates[wafi_common::rand::u64(0..candidates.len() as u64) as usize];
        }
        let total: u64 = candidates
            .iter()
            .map(|&i| self.effective_weight(upstreams, i) as u64)
            .sum();
        let mut point = wafi_common::rand::u64(0..total.max(1));
        for &i in candidates {
            let w = self.effective_weight(upstreams, i) as u64;
            if point < w {
                return i;
            }
            point -= w;
        }
        candidates[0]
    }

    fn random_all(&self, upstreams: &[Arc<Upstream>]) -> usize {
        let n = upstreams.len();
        let slow_active = self.slow_start_ms > 0
            && upstreams
                .iter()
                .any(|u| u.slow_start_factor(self.slow_start_ms) < 100);
        if !slow_active && self.equal_weights && self.weights[0] > 0 {
            return wafi_common::rand::u64(0..n as u64) as usize;
        }
        let total: u64 = (0..n)
            .map(|i| self.effective_weight(upstreams, i) as u64)
            .sum();
        let mut point = wafi_common::rand::u64(0..total.max(1));
        for i in 0..n {
            let w = self.effective_weight(upstreams, i) as u64;
            if point < w {
                return i;
            }
            point -= w;
        }
        0
    }

    #[inline]
    fn least_conn_load(&self, upstreams: &[Arc<Upstream>], i: usize) -> u64 {
        let w = self.effective_weight(upstreams, i).max(1) as u64;
        let active = upstreams[i].in_flight() as u64;
        let eff_active =
            if self.slow_start_ms > 0 && upstreams[i].slow_start_factor(self.slow_start_ms) < 100 {
                active + 1
            } else {
                active
            };
        eff_active * 100_000 / w
    }

    /// The fewest requests in flight per unit of effective weight; ties in turn.
    fn least_conn(&self, upstreams: &[Arc<Upstream>], candidates: &[usize]) -> usize {
        let start = self.next.fetch_add(1, Ordering::Relaxed);
        (0..candidates.len())
            .map(|k| candidates[(start + k) % candidates.len()])
            .min_by_key(|&i| self.least_conn_load(upstreams, i))
            .expect("candidates")
    }

    fn least_conn_all(&self, upstreams: &[Arc<Upstream>]) -> usize {
        let n = upstreams.len();
        let start = self.next.fetch_add(1, Ordering::Relaxed);
        (0..n)
            .map(|k| (start + k) % n)
            .min_by_key(|&i| self.least_conn_load(upstreams, i))
            .expect("upstreams")
    }

    fn rendezvous_score(&self, upstream: &Upstream, weight: u32, key: &[u8]) -> f64 {
        let h = hash(key, upstream.base.as_bytes());
        // A uniform value in (0, 1).
        let u = ((h >> 11) as f64 + 0.5) / (1u64 << 53) as f64;
        -f64::from(weight) / u.ln()
    }

    /// Weighted rendezvous hashing: the highest score wins, and only the
    /// clients of an upstream that leaves move.
    fn rendezvous(&self, upstreams: &[Arc<Upstream>], candidates: &[usize], key: &[u8]) -> usize {
        let mut iter = candidates.iter().copied();
        let mut best = iter.next().expect("candidates");
        let mut best_score = self.rendezvous_score(&upstreams[best], self.weights[best], key);
        for i in iter {
            let s = self.rendezvous_score(&upstreams[i], self.weights[i], key);
            if s.total_cmp(&best_score) != std::cmp::Ordering::Less {
                best = i;
                best_score = s;
            }
        }
        best
    }

    fn rendezvous_all(&self, upstreams: &[Arc<Upstream>], key: &[u8]) -> usize {
        let mut best = 0;
        let mut best_score = self.rendezvous_score(&upstreams[0], self.weights[0], key);
        for (i, u) in upstreams.iter().enumerate().skip(1) {
            let s = self.rendezvous_score(u, self.weights[i], key);
            if s.total_cmp(&best_score) != std::cmp::Ordering::Less {
                best = i;
                best_score = s;
            }
        }
        best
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

    fn sticky_all(&self, upstreams: &[Arc<Upstream>], headers: &HeaderMap) -> Option<usize> {
        let id = cookie(headers, &self.cookie)?;
        upstreams.iter().position(|u| u.id == id)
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

struct IpKey {
    buf: [u8; 8],
    len: usize,
}

impl IpKey {
    fn as_slice(&self) -> &[u8] {
        &self.buf[..self.len]
    }
}

/// The client address as hashed: IPv6 by /64, as the gateway counts clients.
fn ip_key(ip: IpAddr) -> IpKey {
    match ip.to_canonical() {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            IpKey {
                buf: [o[0], o[1], o[2], o[3], 0, 0, 0, 0],
                len: 4,
            }
        }
        IpAddr::V6(v6) => {
            let mut buf = [0u8; 8];
            buf.copy_from_slice(&v6.octets()[..8]);
            IpKey { buf, len: 8 }
        }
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
pub struct InFlight(Option<Arc<Upstream>>);

impl InFlight {
    pub fn new(upstream: &Arc<Upstream>) -> Self {
        upstream.active.fetch_add(1, Ordering::Relaxed);
        Self(Some(upstream.clone()))
    }

    /// Track in-flight counts only when the balancer uses `least_conn`,
    /// avoiding cross-core atomic RMW traffic on the shared `Upstream` cache
    /// line for round-robin / single-upstream routes.
    #[inline]
    pub fn maybe(upstream: &Arc<Upstream>, track: bool) -> Self {
        if track {
            Self::new(upstream)
        } else {
            Self(None)
        }
    }
}

impl Drop for InFlight {
    #[inline]
    fn drop(&mut self) {
        if let Some(u) = &self.0 {
            u.active.fetch_sub(1, Ordering::Relaxed);
        }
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
                "wafi_upstream={}; Path=/; HttpOnly; SameSite=Lax; Secure; Max-Age=60",
                first.id
            )),
            "{set}"
        );
        let mut with = HeaderMap::new();
        with.insert(
            header::COOKIE,
            format!("a=b; wafi_upstream={}", ups[2].id).parse().unwrap(),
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

    #[test]
    fn first_matches_order_across_policies() {
        // Empty and single upstream fast paths.
        let empty: Vec<Arc<Upstream>> = Vec::new();
        let b0 = Balancer::new(None, 0);
        assert!(b0.first(&empty, None).is_none());
        assert!(b0.order(&empty, None).is_empty());

        let single = upstreams(1);
        let b1 = Balancer::new(None, 1);
        assert_eq!(
            b1.first(&single, None).unwrap().base,
            b1.order(&single, None)[0].base
        );
        single[0].set_down(true);
        assert_eq!(
            b1.first(&single, None).unwrap().base,
            b1.order(&single, None)[0].base
        );

        // Equal-weight RoundRobin: all healthy, partial unhealthy, all unhealthy.
        for unhealthy in [vec![], vec![1], vec![0, 1, 2]] {
            let ups = upstreams(3);
            for i in unhealthy {
                ups[i].set_down(true);
            }
            let b_first = Balancer::new(Some(&lb(LbPolicy::RoundRobin, &[])), 3);
            let b_order = Balancer::new(Some(&lb(LbPolicy::RoundRobin, &[])), 3);
            for _ in 0..9 {
                assert_eq!(
                    b_first.first(&ups, None).unwrap().base,
                    b_order.order(&ups, None)[0].base
                );
            }
        }

        // Weighted RoundRobin: all healthy, heavy upstream unhealthy (equal remaining),
        // light upstream unhealthy (unequal remaining), all unhealthy.
        for unhealthy in [vec![], vec![0], vec![2], vec![0, 1, 2]] {
            let ups = upstreams(3);
            for i in unhealthy {
                ups[i].set_down(true);
            }
            let b_first = Balancer::new(Some(&lb(LbPolicy::RoundRobin, &[5, 1, 1])), 3);
            let b_order = Balancer::new(Some(&lb(LbPolicy::RoundRobin, &[5, 1, 1])), 3);
            for _ in 0..14 {
                assert_eq!(
                    b_first.first(&ups, None).unwrap().base,
                    b_order.order(&ups, None)[0].base
                );
            }
        }

        // LeastConn: with ties, unequal load, weights, and unhealthy fallback.
        for unhealthy in [vec![], vec![1], vec![0, 1, 2]] {
            let ups = upstreams(3);
            for i in unhealthy {
                ups[i].set_down(true);
            }
            let _busy = [InFlight::new(&ups[0]), InFlight::new(&ups[2])];
            let b_first = Balancer::new(Some(&lb(LbPolicy::LeastConn, &[2, 1, 1])), 3);
            let b_order = Balancer::new(Some(&lb(LbPolicy::LeastConn, &[2, 1, 1])), 3);
            for _ in 0..9 {
                assert_eq!(
                    b_first.first(&ups, None).unwrap().base,
                    b_order.order(&ups, None)[0].base
                );
            }
        }

        // First policy: healthy, leading unhealthy, all unhealthy.
        for unhealthy in [vec![], vec![0], vec![0, 1], vec![0, 1, 2]] {
            let ups = upstreams(3);
            for i in unhealthy {
                ups[i].set_down(true);
            }
            let b = Balancer::new(Some(&lb(LbPolicy::First, &[])), 3);
            assert_eq!(
                b.first(&ups, None).unwrap().base,
                b.order(&ups, None)[0].base
            );
        }

        // Consistent hashing: IpHash (v4 + v6) and Header (present + absent), healthy + unhealthy.
        let empty_headers = HeaderMap::new();
        for unhealthy in [vec![], vec![2, 4], vec![0, 1, 2, 3, 4]] {
            let ups = upstreams(5);
            for i in unhealthy {
                ups[i].set_down(true);
            }
            let b_ip = Balancer::new(Some(&lb(LbPolicy::IpHash, &[3, 1, 2, 1, 4])), 5);
            for ip in [
                IpAddr::from([10, 0, 0, 1]),
                IpAddr::from([192, 168, 1, 42]),
                "2001:db8:abcd:0012::1".parse().unwrap(),
            ] {
                let pick = Pick {
                    ip,
                    headers: &empty_headers,
                };
                assert_eq!(
                    b_ip.first(&ups, Some(&pick)).unwrap().base,
                    b_ip.order(&ups, Some(&pick))[0].base
                );
            }

            let b_hdr_first = Balancer::new(Some(&lb(LbPolicy::Header, &[])), 5);
            let b_hdr_order = Balancer::new(Some(&lb(LbPolicy::Header, &[])), 5);
            let mut with_hdr = HeaderMap::new();
            with_hdr.insert("x-user", "alice".parse().unwrap());
            let pick_with = Pick {
                ip: IpAddr::from([1, 2, 3, 4]),
                headers: &with_hdr,
            };
            assert_eq!(
                b_hdr_first.first(&ups, Some(&pick_with)).unwrap().base,
                b_hdr_order.order(&ups, Some(&pick_with))[0].base
            );
            let pick_without = Pick {
                ip: IpAddr::from([1, 2, 3, 4]),
                headers: &empty_headers,
            };
            for _ in 0..5 {
                assert_eq!(
                    b_hdr_first.first(&ups, Some(&pick_without)).unwrap().base,
                    b_hdr_order.order(&ups, Some(&pick_without))[0].base
                );
            }
        }

        // Sticky Cookie: healthy hit, unhealthy cookie target (fallback to RR), all unhealthy
        // (keeps cookie target), missing cookie (RR).
        for unhealthy in [vec![], vec![2], vec![0, 1, 2]] {
            let ups = upstreams(3);
            for i in unhealthy {
                ups[i].set_down(true);
            }
            let b_first = Balancer::new(Some(&lb(LbPolicy::Cookie, &[])), 3);
            let b_order = Balancer::new(Some(&lb(LbPolicy::Cookie, &[])), 3);
            let mut with_cookie = HeaderMap::new();
            with_cookie.insert(
                header::COOKIE,
                format!("wafi_upstream={}", ups[2].id).parse().unwrap(),
            );
            let pick_cookie = Pick {
                ip: IpAddr::from([1, 1, 1, 1]),
                headers: &with_cookie,
            };
            for _ in 0..4 {
                assert_eq!(
                    b_first.first(&ups, Some(&pick_cookie)).unwrap().base,
                    b_order.order(&ups, Some(&pick_cookie))[0].base
                );
            }
            let pick_none = Pick {
                ip: IpAddr::from([1, 1, 1, 1]),
                headers: &empty_headers,
            };
            for _ in 0..4 {
                assert_eq!(
                    b_first.first(&ups, Some(&pick_none)).unwrap().base,
                    b_order.order(&ups, Some(&pick_none))[0].base
                );
            }
        }

        // Random: always returns a healthy candidate (or any when all unhealthy).
        let ups = upstreams(4);
        ups[0].set_down(true);
        ups[2].set_down(true);
        let b_rand = Balancer::new(Some(&lb(LbPolicy::Random, &[1, 3, 1, 1])), 4);
        for _ in 0..32 {
            let picked = b_rand.first(&ups, None).unwrap();
            assert!(picked.base == "http://u1" || picked.base == "http://u3");
        }
        ups[1].set_down(true);
        ups[3].set_down(true);
        assert!(b_rand.first(&ups, None).is_some());

        // Large upstream pool (> STACK_CANDIDATES) with partial unhealthy.
        let large = upstreams(70);
        large[0].set_down(true);
        large[65].set_down(true);
        let b_lg_first = Balancer::new(Some(&lb(LbPolicy::RoundRobin, &[])), 70);
        let b_lg_order = Balancer::new(Some(&lb(LbPolicy::RoundRobin, &[])), 70);
        for _ in 0..10 {
            assert_eq!(
                b_lg_first.first(&large, None).unwrap().base,
                b_lg_order.order(&large, None)[0].base
            );
        }
    }
}
