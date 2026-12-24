//! DNS-based client checks: search-engine crawler verification (reverse DNS
//! then forward confirmation, as Google and Bing document) and DNS
//! blocklists. Results are cached; lookups only happen when a rule's other
//! conditions already matched.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use dashmap::DashMap;
use regex::Regex;
use serde::Deserialize;

const LOOKUP_TIMEOUT: Duration = Duration::from_millis(1500);
const BOT_TTL: Duration = Duration::from_secs(3600);
const DNSBL_TTL: Duration = Duration::from_secs(1800);

/// A crawler that can be verified through DNS.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BotConfig {
    pub name: String,
    /// Regex over the User-Agent identifying the bot's claim.
    pub user_agent: String,
    /// Hostname suffixes its reverse DNS must end with (e.g. ".googlebot.com").
    pub domains: Vec<String>,
}

/// Crawlers whose operators document reverse-DNS verification.
pub fn builtin_bots() -> Vec<BotConfig> {
    let bot = |name: &str, ua: &str, domains: &[&str]| BotConfig {
        name: name.into(),
        user_agent: ua.into(),
        domains: domains.iter().map(|d| d.to_string()).collect(),
    };
    vec![
        bot(
            "googlebot",
            r"(?i)googlebot|google-inspectiontool|googleother|storebot-google|adsbot-google|mediapartners-google|apis-google|feedfetcher-google",
            // Not googleusercontent.com: every Google Cloud VM has a
            // forward-confirmed name there, so it proves nothing.
            &[".googlebot.com", ".google.com"],
        ),
        bot(
            "bingbot",
            r"(?i)bingbot|bingpreview|msnbot|adidxbot",
            &[".search.msn.com"],
        ),
        bot("applebot", r"(?i)applebot", &[".applebot.apple.com"]),
        bot(
            "yandexbot",
            r"(?i)yandex(bot|images|mobilebot|metrika|webmaster)",
            &[".yandex.ru", ".yandex.net", ".yandex.com"],
        ),
        bot(
            "baiduspider",
            r"(?i)baiduspider",
            &[".baidu.com", ".baidu.jp"],
        ),
        bot("petalbot", r"(?i)petalbot", &[".petalsearch.com"]),
        bot("naver", r"(?i)\byeti\b", &[".naver.com"]),
        bot("sogou", r"(?i)sogou web spider", &[".sogou.com"]),
    ]
}

pub struct Bot {
    pub name: String,
    user_agent: Regex,
    domains: Vec<String>,
}

pub fn compile_bots(extra: &[BotConfig]) -> anyhow::Result<Vec<Bot>> {
    let mut bots = Vec::new();
    for b in builtin_bots().iter().chain(extra) {
        anyhow::ensure!(!b.domains.is_empty(), "bot {} needs domains", b.name);
        bots.push(Bot {
            name: b.name.clone(),
            user_agent: Regex::new(&b.user_agent)
                .map_err(|e| anyhow::anyhow!("bot {}: invalid user_agent regex: {e}", b.name))?,
            domains: b
                .domains
                .iter()
                .map(|d| {
                    let d = d.to_ascii_lowercase();
                    if d.starts_with('.') {
                        d
                    } else {
                        format!(".{d}")
                    }
                })
                .collect(),
        });
    }
    Ok(bots)
}

/// The bot a User-Agent claims to be.
pub fn claimed<'a>(bots: &'a [Bot], user_agent: &str) -> Option<&'a Bot> {
    // Custom bots come last but are more specific; prefer them.
    bots.iter()
        .rev()
        .find(|b| b.user_agent.is_match(user_agent))
}

/// Fixed answers instead of real DNS (tests, air-gapped setups).
#[derive(Default)]
pub struct StaticDns {
    pub ptr: HashMap<IpAddr, Vec<String>>,
    pub ip: HashMap<String, Vec<IpAddr>>,
}

pub enum Dns {
    System(Box<hickory_resolver::TokioResolver>),
    Static(StaticDns),
    Unavailable,
}

impl Dns {
    pub fn system() -> Self {
        match hickory_resolver::TokioResolver::builder_tokio().and_then(|mut b| {
            b.options_mut().timeout = Duration::from_millis(1000);
            b.options_mut().attempts = 1;
            b.build()
        }) {
            Ok(resolver) => Dns::System(Box::new(resolver)),
            Err(e) => {
                tracing::warn!(error = %e, "no DNS resolver; bot verification and DNS blocklists are disabled");
                Dns::Unavailable
            }
        }
    }

    async fn ptr(&self, ip: IpAddr) -> Vec<String> {
        match self {
            Dns::System(r) => {
                match tokio::time::timeout(LOOKUP_TIMEOUT, r.reverse_lookup(ip)).await {
                    Ok(Ok(lookup)) => lookup
                        .answers()
                        .iter()
                        .filter_map(|rec| match &rec.data {
                            hickory_resolver::proto::rr::RData::PTR(name) => {
                                Some(name.0.to_string())
                            }
                            _ => None,
                        })
                        .collect(),
                    _ => Vec::new(),
                }
            }
            Dns::Static(s) => s.ptr.get(&ip).cloned().unwrap_or_default(),
            Dns::Unavailable => Vec::new(),
        }
    }

    async fn ips(&self, name: &str) -> Vec<IpAddr> {
        match self {
            Dns::System(r) => {
                match tokio::time::timeout(LOOKUP_TIMEOUT, r.lookup_ip(format!("{name}."))).await {
                    Ok(Ok(lookup)) => lookup.iter().collect(),
                    _ => Vec::new(),
                }
            }
            Dns::Static(s) => s.ip.get(name).cloned().unwrap_or_default(),
            Dns::Unavailable => Vec::new(),
        }
    }
}

/// The DNSBL query name for `ip` in `zone`.
pub fn dnsbl_name(ip: IpAddr, zone: &str) -> String {
    match ip.to_canonical() {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            format!("{}.{}.{}.{}.{zone}", o[3], o[2], o[1], o[0])
        }
        IpAddr::V6(v6) => {
            let mut parts: Vec<String> = Vec::with_capacity(33);
            for byte in v6.octets().iter().rev() {
                parts.push(format!("{:x}", byte & 0x0f));
                parts.push(format!("{:x}", byte >> 4));
            }
            parts.push(zone.to_string());
            parts.join(".")
        }
    }
}

/// Listed: an answer in 127.0.0.0/8, except 127.255.255.0/24, which
/// blocklists use for errors (e.g. Spamhaus refusing public resolvers).
fn listed(answers: &[IpAddr]) -> bool {
    answers.iter().any(|a| match a {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            o[0] == 127 && !(o[1] == 255 && o[2] == 255)
        }
        IpAddr::V6(_) => false,
    })
}

pub struct DnsChecks {
    dns: Dns,
    /// (ip, bot) -> verified
    bots: DashMap<(IpAddr, String), (bool, Instant)>,
    /// (ip, zone) -> listed
    lists: DashMap<(IpAddr, String), (bool, Instant)>,
}

impl DnsChecks {
    pub fn new(dns: Dns) -> Self {
        Self {
            dns,
            bots: DashMap::new(),
            lists: DashMap::new(),
        }
    }

    /// Reverse DNS ends in one of the bot's domains and that name resolves
    /// back to the address.
    pub async fn verify_bot(&self, ip: IpAddr, bot: &Bot) -> bool {
        let ip = ip.to_canonical();
        let key = (ip, bot.name.clone());
        if let Some(hit) = self.bots.get(&key)
            && hit.1.elapsed() < BOT_TTL
        {
            return hit.0;
        }
        let mut verified = false;
        for name in self.dns.ptr(ip).await {
            let host = name.trim_end_matches('.').to_ascii_lowercase();
            if !bot.domains.iter().any(|d| host.ends_with(d.as_str())) {
                continue;
            }
            if self
                .dns
                .ips(&host)
                .await
                .iter()
                .any(|a| a.to_canonical() == ip)
            {
                verified = true;
                break;
            }
        }
        self.bots.insert(key, (verified, Instant::now()));
        verified
    }

    pub async fn listed(&self, ip: IpAddr, zone: &str) -> bool {
        let ip = ip.to_canonical();
        let key = (ip, zone.to_string());
        if let Some(hit) = self.lists.get(&key)
            && hit.1.elapsed() < DNSBL_TTL
        {
            return hit.0;
        }
        let result = listed(&self.dns.ips(&dnsbl_name(ip, zone)).await);
        self.lists.insert(key, (result, Instant::now()));
        result
    }

    pub fn sweep(&self) {
        self.bots.retain(|_, v| v.1.elapsed() < BOT_TTL);
        self.lists.retain(|_, v| v.1.elapsed() < DNSBL_TTL);
    }
}

/// Per-request memo of DNS answers, so several rules share one lookup.
pub struct Lookups {
    pub checks: Arc<DnsChecks>,
    bot: tokio::sync::OnceCell<Option<String>>,
    lists: tokio::sync::Mutex<HashMap<String, bool>>,
}

impl Lookups {
    pub fn new(checks: Arc<DnsChecks>) -> Self {
        Self {
            checks,
            bot: tokio::sync::OnceCell::new(),
            lists: Default::default(),
        }
    }

    /// The verified bot behind this request, if any.
    pub async fn verified_bot(
        &self,
        bots: &[Bot],
        ip: IpAddr,
        user_agent: Option<&str>,
    ) -> Option<String> {
        self.bot
            .get_or_init(|| async {
                let bot = claimed(bots, user_agent?)?;
                self.checks
                    .verify_bot(ip, bot)
                    .await
                    .then(|| bot.name.clone())
            })
            .await
            .clone()
    }

    pub async fn listed(&self, ip: IpAddr, zone: &str) -> bool {
        if let Some(hit) = self.lists.lock().await.get(zone) {
            return *hit;
        }
        let result = self.checks.listed(ip, zone).await;
        self.lists.lock().await.insert(zone.to_string(), result);
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn checks() -> DnsChecks {
        let mut dns = StaticDns::default();
        let google: IpAddr = "66.249.66.1".parse().unwrap();
        let fake: IpAddr = "198.51.100.66".parse().unwrap();
        dns.ptr
            .insert(google, vec!["crawl-66-249-66-1.googlebot.com.".into()]);
        dns.ip
            .insert("crawl-66-249-66-1.googlebot.com".into(), vec![google]);
        // A spoofer controls its own reverse zone but not googlebot.com.
        dns.ptr.insert(fake, vec!["crawl-1.googlebot.com.".into()]);
        dns.ip.insert(
            "crawl-1.googlebot.com".into(),
            vec!["66.249.66.9".parse().unwrap()],
        );
        dns.ip.insert(
            "66.100.51.198.zen.example".into(),
            vec!["127.0.0.2".parse().unwrap()],
        );
        dns.ip.insert(
            "1.2.0.192.zen.example".into(),
            vec!["127.255.255.254".parse().unwrap()],
        );
        DnsChecks::new(Dns::Static(dns))
    }

    #[tokio::test]
    async fn verifies_bots_by_reverse_and_forward_dns() {
        let bots = compile_bots(&[]).unwrap();
        let checks = checks();
        let ua = "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)";
        let google = claimed(&bots, ua).unwrap();
        assert_eq!(google.name, "googlebot");
        assert!(
            checks
                .verify_bot("66.249.66.1".parse().unwrap(), google)
                .await
        );
        assert!(
            !checks
                .verify_bot("198.51.100.66".parse().unwrap(), google)
                .await
        );
        assert!(
            !checks
                .verify_bot("192.0.2.1".parse().unwrap(), google)
                .await
        );
        assert!(claimed(&bots, "Mozilla/5.0 Chrome/120").is_none());
        assert_eq!(
            claimed(
                &bots,
                "Mozilla/5.0 (compatible; Yeti/1.1; +https://naver.me/spd)"
            )
            .unwrap()
            .name,
            "naver"
        );
    }

    #[tokio::test]
    async fn dns_blocklists() {
        assert_eq!(
            dnsbl_name("198.51.100.66".parse().unwrap(), "zen.example"),
            "66.100.51.198.zen.example"
        );
        assert!(dnsbl_name("2001:db8::1".parse().unwrap(), "z").starts_with("1.0.0.0.0.0.0.0"));
        assert!(dnsbl_name("2001:db8::1".parse().unwrap(), "z").ends_with("8.b.d.0.1.0.0.2.z"));
        let checks = checks();
        assert!(
            checks
                .listed("198.51.100.66".parse().unwrap(), "zen.example")
                .await
        );
        assert!(
            !checks
                .listed("192.0.2.1".parse().unwrap(), "zen.example")
                .await,
            "error codes are not listings"
        );
        assert!(
            !checks
                .listed("192.0.2.9".parse().unwrap(), "zen.example")
                .await
        );
    }
}
