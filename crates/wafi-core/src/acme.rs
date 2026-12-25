//! Certificates from an ACME CA (Let's Encrypt by default), managed in
//! process:
//!
//! * challenges: TLS-ALPN-01 (on the HTTPS port), HTTP-01 (port 80) or
//!   DNS-01 (a TXT record written through a DNS provider: Azure DNS,
//!   Cloudflare, or a command), which also gives wildcard certificates;
//! * every site's names get a certificate at start; renewal when a third of
//!   the lifetime is left;
//! * on-demand certificates: a name not known in advance gets one during
//!   its first TLS handshake, if `allow` or the `ask` service approves it
//!   (as Caddy's on-demand TLS), at a bounded rate;
//! * certificates and the account are cached in `cache_dir`.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{Context, bail, ensure};
use dashmap::DashMap;
use instant_acme::{
    Account, AccountCredentials, AuthorizationStatus, ChallengeType, Identifier, LetsEncrypt,
    NewAccount, NewOrder, OrderStatus, RetryPolicy,
};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::sign::CertifiedKey;

use crate::config::{AcmeChallenge, DnsProvider, OnDemandTls, Tls};

/// The ALPN protocol of TLS-ALPN-01 validation (RFC 8737).
pub const ACME_TLS_ALPN: &[u8] = b"acme-tls/1";

/// How long a name refused (or failed) on demand is not tried again.
const ON_DEMAND_RETRY: Duration = Duration::from_secs(600);

/// Refusals remembered at most: random names in ClientHellos must not grow
/// memory without bound.
const ON_DEMAND_REFUSED_MAX: usize = 100_000;

/// One certificate's names and lifetime.
#[derive(Clone, Debug)]
struct Managed {
    names: Vec<String>,
    not_before: i64,
    not_after: i64,
}

impl Managed {
    fn due(&self, now: i64) -> bool {
        // Renew with a third of the lifetime left (30 days of Let's
        // Encrypt's 90; two of a 6-day certificate).
        now >= self.not_after - (self.not_after - self.not_before) / 3
    }
}

struct OnDemand {
    config: OnDemandTls,
    http: wafi_http::client::Client,
    refused: DashMap<String, Instant>,
    locks: DashMap<String, Arc<tokio::sync::Mutex<()>>>,
    minute: Mutex<(Instant, u32)>,
}

pub struct Acme {
    directory: String,
    ca_file: Option<PathBuf>,
    contact: Option<String>,
    cache_dir: PathBuf,
    challenge: AcmeChallenge,
    dns: Option<Dns>,
    resolvers: Vec<String>,
    propagation: Duration,
    on_demand: Option<OnDemand>,
    /// Groups of names configured to get one certificate each.
    groups: Vec<Vec<String>>,
    provider: Arc<CryptoProvider>,
    account: tokio::sync::OnceCell<Account>,
    /// Certificates by name (wildcards as `*.example.com`).
    certs: DashMap<String, Arc<CertifiedKey>>,
    /// Issued certificates, by their first name.
    managed: DashMap<String, Managed>,
    /// TLS-ALPN-01 challenge certificates, by name.
    alpn: DashMap<String, Arc<CertifiedKey>>,
    /// HTTP-01 key authorizations, by token.
    tokens: DashMap<String, String>,
    default: Option<String>,
}

impl std::fmt::Debug for Acme {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Acme")
            .field("directory", &self.directory)
            .finish()
    }
}

/// Whether `name` is a host name a certificate can be issued for.
pub fn valid_hostname(name: &str) -> bool {
    let name = name.strip_prefix("*.").unwrap_or(name);
    name.len() <= 253
        && name.contains('.')
        && name.parse::<std::net::IpAddr>().is_err()
        && name.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
}

/// Whether `name` matches `pattern` (`*.example.com` matches one label).
fn matches(pattern: &str, name: &str) -> bool {
    match pattern.strip_prefix("*.") {
        Some(suffix) => name
            .split_once('.')
            .is_some_and(|(label, rest)| !label.is_empty() && rest == suffix),
        None => pattern == name,
    }
}

impl Acme {
    /// Set up certificate management for `[tls] mode = "acme"` with these
    /// certificate groups; cached certificates are loaded.
    pub fn new(
        tls: &Tls,
        groups: Vec<Vec<String>>,
        http: wafi_http::client::Client,
        imds: wafi_http::client::Client,
    ) -> anyhow::Result<Arc<Self>> {
        let Tls::Acme {
            contact,
            cache_dir,
            production,
            directory_url,
            directory_ca_file,
            challenge,
            dns,
            dns_resolvers,
            dns_propagation_timeout_secs,
            on_demand,
            ..
        } = tls
        else {
            bail!("not ACME");
        };
        let directory = directory_url.clone().unwrap_or_else(|| {
            if *production {
                LetsEncrypt::Production.url().into()
            } else {
                LetsEncrypt::Staging.url().into()
            }
        });
        std::fs::create_dir_all(cache_dir.join("certs"))
            .with_context(|| format!("creating {}", cache_dir.display()))?;
        let acme = Self {
            directory,
            ca_file: directory_ca_file.clone(),
            contact: contact.clone(),
            cache_dir: cache_dir.clone(),
            challenge: *challenge,
            dns: dns
                .as_deref()
                .map(|d| Dns::new(d, http.clone(), imds.clone())),
            resolvers: dns_resolvers.clone(),
            propagation: Duration::from_secs(*dns_propagation_timeout_secs),
            on_demand: on_demand.as_ref().map(|config| OnDemand {
                config: config.clone(),
                http: http.clone(),
                refused: DashMap::new(),
                locks: DashMap::new(),
                minute: Mutex::new((Instant::now(), 0)),
            }),
            default: groups.first().and_then(|g| g.first()).cloned(),
            groups,
            provider: Arc::new(rustls::crypto::aws_lc_rs::default_provider()),
            account: tokio::sync::OnceCell::new(),
            certs: DashMap::new(),
            managed: DashMap::new(),
            alpn: DashMap::new(),
            tokens: DashMap::new(),
        };
        acme.load_cache();
        Ok(Arc::new(acme))
    }

    fn load_cache(&self) {
        let Ok(entries) = std::fs::read_dir(self.cache_dir.join("certs")) else {
            return;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().is_none_or(|e| e != "pem") {
                continue;
            }
            match std::fs::read(&path)
                .map_err(anyhow::Error::from)
                .and_then(|pem| self.install(&pem))
            {
                Ok(names) => {
                    tracing::info!(names = %names.join(","), "certificate loaded from cache")
                }
                Err(e) => {
                    tracing::warn!(file = %path.display(), error = %format!("{e:#}"), "ignoring a cached certificate")
                }
            }
        }
    }

    /// Install a PEM bundle (key and chain); returns its names.
    fn install(&self, pem: &[u8]) -> anyhow::Result<Vec<String>> {
        let chain: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(pem)
            .collect::<Result<_, _>>()
            .context("certificate PEM")?;
        let key = PrivateKeyDer::from_pem_slice(pem).context("private key PEM")?;
        let leaf = chain.first().context("no certificate")?;
        let (_, parsed) = x509_parser::parse_x509_certificate(leaf).context("certificate")?;
        let names: Vec<String> = parsed
            .subject_alternative_name()
            .ok()
            .flatten()
            .map(|san| {
                san.value
                    .general_names
                    .iter()
                    .filter_map(|n| match n {
                        x509_parser::extensions::GeneralName::DNSName(d) => {
                            Some(d.to_ascii_lowercase())
                        }
                        _ => None,
                    })
                    .collect()
            })
            .unwrap_or_default();
        ensure!(!names.is_empty(), "certificate without DNS names");
        let validity = parsed.validity();
        let managed = Managed {
            names: names.clone(),
            not_before: validity.not_before.timestamp(),
            not_after: validity.not_after.timestamp(),
        };
        let certified = Arc::new(CertifiedKey::from_der(chain, key, &self.provider)?);
        for name in &names {
            self.certs.insert(name.clone(), certified.clone());
        }
        self.managed.insert(group_key(&names), managed);
        Ok(names)
    }

    /// The certificate for a name: exact, then a wildcard one.
    pub fn lookup(&self, name: &str) -> Option<Arc<CertifiedKey>> {
        if let Some(cert) = self.certs.get(name) {
            return Some(cert.clone());
        }
        let (_, rest) = name.split_once('.')?;
        self.certs.get(&format!("*.{rest}")).map(|c| c.clone())
    }

    /// Where a certificate for `names` is cached.
    fn cache_file(&self, names: &[String]) -> PathBuf {
        let first = names.iter().min().map_or("", String::as_str);
        self.cache_dir
            .join("certs")
            .join(format!("{}.pem", file_name(first)))
    }

    /// Drop a certificate (memory and cache).
    fn forget(&self, names: &[String]) {
        self.managed.remove(&group_key(names));
        for name in names {
            self.certs.remove(name);
        }
        let _ = std::fs::remove_file(self.cache_file(names));
    }

    pub fn on_demand(&self) -> bool {
        self.on_demand.is_some()
    }

    /// The HTTP-01 answer for a token.
    pub fn http01(&self, token: &str) -> Option<String> {
        self.tokens.get(token).map(|k| k.clone())
    }

    async fn account(&self) -> anyhow::Result<&Account> {
        self.account
            .get_or_try_init(|| async {
                let builder =
                    Account::builder_with_http(Box::new(AcmeHttp::new(self.ca_file.as_deref())?));
                use sha2::Digest;
                let digest =
                    wafi_common::hex::encode(&sha2::Sha256::digest(self.directory.as_bytes())[..8]);
                let file = self.cache_dir.join(format!("account-{digest}.json"));
                if let Ok(text) = std::fs::read_to_string(&file) {
                    let credentials: AccountCredentials =
                        serde_json::from_str(&text).context("cached ACME account")?;
                    return Ok(builder.from_credentials(credentials).await?);
                }
                let contact = self.contact.as_ref().map(|c| format!("mailto:{c}"));
                let contacts: Vec<&str> = contact.iter().map(String::as_str).collect();
                let (account, credentials) = builder
                    .create(
                        &NewAccount {
                            contact: &contacts,
                            terms_of_service_agreed: true,
                            only_return_existing: false,
                        },
                        self.directory.clone(),
                        None,
                    )
                    .await
                    .with_context(|| format!("creating an ACME account at {}", self.directory))?;
                wafi_common::util::atomic_write(
                    &file,
                    serde_json::to_string(&credentials)?.as_bytes(),
                    0o600,
                )?;
                tracing::info!(directory = %self.directory, "ACME account created");
                Ok(account)
            })
            .await
    }

    /// Order, validate and install one certificate for `names`.
    pub async fn issue(&self, names: &[String]) -> anyhow::Result<()> {
        let account = self.account().await?;
        let identifiers: Vec<Identifier> =
            names.iter().map(|n| Identifier::Dns(n.clone())).collect();
        let mut order = account.new_order(&NewOrder::new(&identifiers)).await?;
        let mut cleanup = Cleanup::default();
        // The answers stay up until the CA has checked them.
        let outcome = match self.validate(&mut order, &mut cleanup).await {
            Ok(()) => order
                .poll_ready(&RetryPolicy::new().timeout(Duration::from_secs(180)))
                .await
                .map_err(anyhow::Error::from),
            Err(e) => Err(e),
        };
        cleanup.run(self).await;
        let status = outcome?;
        if status != OrderStatus::Ready {
            let mut reasons = Vec::new();
            let mut authorizations = order.authorizations();
            while let Some(Ok(authz)) = authorizations.next().await {
                for challenge in &authz.challenges {
                    if let Some(problem) = &challenge.error {
                        reasons.push(format!("{}: {problem}", authz.identifier()));
                    }
                }
            }
            bail!("order {status:?}: {}", reasons.join("; "));
        }
        let key = order.finalize().await?;
        let chain = order
            .poll_certificate(&RetryPolicy::new().timeout(Duration::from_secs(120)))
            .await?;
        let pem = format!("{key}\n{chain}");
        self.install(pem.as_bytes())?;
        wafi_common::util::atomic_write(&self.cache_file(names), pem.as_bytes(), 0o600)?;
        tracing::info!(names = %names.join(","), "certificate issued");
        Ok(())
    }

    /// Answer every pending authorization's challenge.
    async fn validate(
        &self,
        order: &mut instant_acme::Order,
        cleanup: &mut Cleanup,
    ) -> anyhow::Result<()> {
        let mut authorizations = order.authorizations();
        while let Some(authz) = authorizations.next().await {
            let mut authz = authz?;
            match authz.status {
                AuthorizationStatus::Pending => {}
                AuthorizationStatus::Valid => continue,
                other => bail!("authorization for {} is {other:?}", authz.identifier()),
            }
            let wildcard = authz.wildcard;
            let Identifier::Dns(domain) = authz.identifier().identifier.clone() else {
                bail!("only DNS names are supported");
            };
            let kind = if wildcard {
                AcmeChallenge::Dns01
            } else {
                self.challenge
            };
            let challenge_type = match kind {
                AcmeChallenge::TlsAlpn01 => ChallengeType::TlsAlpn01,
                AcmeChallenge::Http01 => ChallengeType::Http01,
                AcmeChallenge::Dns01 => ChallengeType::Dns01,
            };
            let mut challenge = authz.challenge(challenge_type.clone()).with_context(|| {
                format!("the CA offers no {challenge_type:?} challenge for {domain}")
            })?;
            let key_authorization = challenge.key_authorization();
            match kind {
                AcmeChallenge::TlsAlpn01 => {
                    let cert =
                        self.alpn_certificate(&domain, key_authorization.digest().as_ref())?;
                    self.alpn.insert(domain.clone(), cert);
                    cleanup.alpn.push(domain.clone());
                }
                AcmeChallenge::Http01 => {
                    self.tokens.insert(
                        challenge.token.clone(),
                        key_authorization.as_str().to_string(),
                    );
                    cleanup.tokens.push(challenge.token.clone());
                }
                AcmeChallenge::Dns01 => {
                    let dns = self.dns.as_ref().context("dns-01 needs [tls] dns")?;
                    let fqdn = format!("_acme-challenge.{domain}");
                    let value = key_authorization.dns_value();
                    dns.present(&fqdn, &value)
                        .await
                        .with_context(|| format!("writing TXT {fqdn}"))?;
                    cleanup.records.push((fqdn.clone(), value.clone()));
                    self.wait_for_txt(&fqdn, &value).await?;
                }
            }
            challenge.set_ready().await?;
        }
        Ok(())
    }

    /// A TLS-ALPN-01 certificate: the name, and the acmeIdentifier
    /// extension with the key authorization's digest (RFC 8737).
    fn alpn_certificate(&self, name: &str, digest: &[u8]) -> anyhow::Result<Arc<CertifiedKey>> {
        let mut params = rcgen::CertificateParams::new(vec![name.to_string()])?;
        params.custom_extensions = vec![rcgen::CustomExtension::new_acme_identifier(digest)];
        let key = rcgen::KeyPair::generate()?;
        let cert = params.self_signed(&key)?;
        let key_der = PrivateKeyDer::Pkcs8(key.serialize_der().into());
        // Not CertifiedKey::from_der: its key check parses the certificate
        // with webpki, which refuses the critical acmeIdentifier extension
        // that RFC 8737 requires. The pair is ours, made just above.
        let signing_key = self.provider.key_provider.load_private_key(key_der)?;
        Ok(Arc::new(CertifiedKey::new(
            vec![cert.der().clone()],
            signing_key,
        )))
    }

    /// Wait until the resolvers see the TXT value (DNS propagation).
    async fn wait_for_txt(&self, fqdn: &str, value: &str) -> anyhow::Result<()> {
        let resolver = self.resolver()?;
        let deadline = Instant::now() + self.propagation;
        loop {
            if let Ok(records) = resolver.txt(fqdn).await
                && records.iter().any(|txt| txt == value.as_bytes())
            {
                return Ok(());
            }
            if Instant::now() > deadline {
                bail!(
                    "TXT {fqdn} not visible after {} s",
                    self.propagation.as_secs()
                );
            }
            tokio::time::sleep(Duration::from_secs(2)).await;
        }
    }

    /// The configured resolvers, else the system's (no cache: every check
    /// asks again).
    fn resolver(&self) -> anyhow::Result<crate::dns::Resolver> {
        let resolver = if self.resolvers.is_empty() {
            crate::dns::Resolver::system()?
        } else {
            let servers = self
                .resolvers
                .iter()
                .map(|r| {
                    r.parse::<std::net::SocketAddr>()
                        .or_else(|_| format!("{r}:53").parse())
                        .or_else(|_| format!("[{r}]:53").parse())
                        .with_context(|| format!("dns_resolvers: {r} is not an address"))
                })
                .collect::<anyhow::Result<Vec<_>>>()?;
            crate::dns::Resolver::new(servers)
        };
        Ok(resolver.with_timeout(Duration::from_secs(3)))
    }

    /// Issue missing certificates and renew those due, then every hour.
    pub fn spawn(self: &Arc<Self>) {
        let acme = self.clone();
        tokio::spawn(async move {
            let mut failures: HashMap<String, u32> = HashMap::new();
            loop {
                let now = wafi_common::util::unix_now() as i64;
                // Configured groups, and certificates obtained on demand
                // (one name each). Others in the cache are left over from
                // an earlier configuration: served until they expire, not
                // renewed.
                let mut wanted: Vec<Vec<String>> = acme.groups.clone();
                let configured: std::collections::HashSet<String> =
                    acme.groups.iter().map(|g| group_key(g)).collect();
                if acme.on_demand.is_some() {
                    for entry in acme.managed.iter() {
                        if entry.names.len() == 1 && !configured.contains(entry.key()) {
                            wanted.push(entry.names.clone());
                        }
                    }
                }
                let mut next = Duration::from_secs(3600);
                for names in wanted {
                    let key = group_key(&names);
                    let due = acme.managed.get(&key).is_none_or(|m| m.due(now));
                    if !due {
                        continue;
                    }
                    // A certificate obtained on demand is renewed while the
                    // name is still allowed (a customer may have left).
                    if !configured.contains(&key)
                        && let Some(on_demand) = &acme.on_demand
                    {
                        match acme.allowed(on_demand, &names[0]).await {
                            Ok(true) => {}
                            Ok(false) => {
                                // Served until it expires; asked again
                                // every hour meanwhile.
                                let expired =
                                    acme.managed.get(&key).is_none_or(|m| now >= m.not_after);
                                if expired {
                                    tracing::info!(name = %names[0], "no longer allowed on demand; certificate dropped");
                                    acme.forget(&names);
                                } else {
                                    tracing::info!(name = %names[0], "no longer allowed on demand; not renewed");
                                }
                                continue;
                            }
                            Err(e) => {
                                tracing::warn!(name = %names[0], error = %format!("{e:#}"), "on_demand check failed; renewal postponed");
                                next = next.min(Duration::from_secs(600));
                                continue;
                            }
                        }
                    }
                    match acme.issue(&names).await {
                        Ok(()) => {
                            failures.remove(&names[0]);
                        }
                        Err(e) => {
                            let n = failures.entry(names[0].clone()).or_insert(0);
                            *n += 1;
                            // 1 min, 2, 4, ... up to an hour.
                            next = next.min(Duration::from_secs(60 << (*n - 1).min(6)));
                            tracing::error!(names = %names.join(","), error = %format!("{e:#}"), "certificate issuance failed");
                        }
                    }
                }
                tokio::time::sleep(next).await;
            }
        });
    }

    /// Make sure `name` has a certificate, issuing one on demand if
    /// allowed. Concurrent handshakes for one name share one issuance.
    pub async fn ensure(self: &Arc<Self>, name: &str) -> anyhow::Result<()> {
        if self.lookup(name).is_some() {
            return Ok(());
        }
        let on_demand = self
            .on_demand
            .as_ref()
            .context("no on-demand certificates")?;
        ensure!(
            valid_hostname(name) && !name.starts_with("*."),
            "not a host name"
        );
        if let Some(at) = on_demand.refused.get(name)
            && at.elapsed() < ON_DEMAND_RETRY
        {
            bail!("refused recently");
        }
        let lock = on_demand.locks.entry(name.to_string()).or_default().clone();
        let _turn = lock.lock().await;
        if self.lookup(name).is_some() {
            return Ok(());
        }
        let outcome = async {
            ensure!(
                self.allowed(on_demand, name).await?,
                "{name} is not allowed on demand"
            );
            {
                let mut minute = on_demand.minute.lock().unwrap();
                if minute.0.elapsed() > Duration::from_secs(60) {
                    *minute = (Instant::now(), 0);
                }
                if minute.1 >= on_demand.config.per_minute {
                    // Not a refusal: the next handshake may try again.
                    return Ok(Err(anyhow::anyhow!("on-demand issuance rate reached")));
                }
                minute.1 += 1;
            }
            self.issue(&[name.to_string()]).await.map(Ok)
        }
        .await;
        on_demand.locks.remove(name);
        match outcome {
            Ok(Ok(())) => Ok(()),
            Ok(Err(e)) => {
                tracing::warn!(%name, error = %e, "no on-demand certificate yet");
                Err(e)
            }
            Err(e) => {
                tracing::warn!(%name, error = %format!("{e:#}"), "no on-demand certificate");
                let refused = &on_demand.refused;
                if refused.len() >= ON_DEMAND_REFUSED_MAX {
                    refused.retain(|_, at| at.elapsed() < ON_DEMAND_RETRY);
                    if refused.len() >= ON_DEMAND_REFUSED_MAX {
                        refused.clear();
                    }
                }
                refused.insert(name.to_string(), Instant::now());
                Err(e)
            }
        }
    }

    async fn allowed(&self, on_demand: &OnDemand, name: &str) -> anyhow::Result<bool> {
        if on_demand.config.allow.iter().any(|p| matches(p, name)) {
            return Ok(true);
        }
        let Some(ask) = &on_demand.config.ask else {
            return Ok(false);
        };
        let response = on_demand
            .http
            .get(ask)
            .query(&[("domain", name)])
            .timeout(Duration::from_secs(5))
            .send()
            .await
            .context("on_demand.ask")?;
        Ok(response.status().is_success())
    }
}

/// instant-acme's requests, through wafi-http's client: the platform's
/// roots, or only the CA in `ca_file` (a test CA such as Pebble's); no
/// redirects, as the ACME protocol has none.
struct AcmeHttp(wafi_http::client::Client);

impl AcmeHttp {
    fn new(ca_file: Option<&std::path::Path>) -> anyhow::Result<Self> {
        let builder = wafi_http::client::Client::builder()
            .redirect(wafi_http::client::Redirect::none())
            .timeout(Duration::from_secs(30));
        let builder = match ca_file {
            Some(ca) => {
                let mut roots = rustls::RootCertStore::empty();
                for cert in CertificateDer::pem_file_iter(ca)
                    .with_context(|| format!("ACME CA {}", ca.display()))?
                {
                    roots.add(cert.with_context(|| format!("ACME CA {}", ca.display()))?)?;
                }
                let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
                let tls = rustls::ClientConfig::builder_with_provider(provider)
                    .with_safe_default_protocol_versions()?
                    .with_root_certificates(roots)
                    .with_no_client_auth();
                builder.use_preconfigured_tls(tls)
            }
            None => builder,
        };
        Ok(Self(builder.build()?))
    }
}

impl instant_acme::HttpClient for AcmeHttp {
    fn request(
        &self,
        request: http::Request<instant_acme::BodyWrapper<bytes::Bytes>>,
    ) -> std::pin::Pin<
        Box<dyn Future<Output = Result<instant_acme::BytesResponse, instant_acme::Error>> + Send>,
    > {
        let client = self.0.clone();
        Box::pin(async move {
            let other = |e: Box<dyn std::error::Error + Send + Sync>| instant_acme::Error::Other(e);
            let (parts, body) = request.into_parts();
            let Ok(body) = http_body_util::BodyExt::collect(body).await;
            let body = body.to_bytes();
            let response = client
                .request(parts.method, parts.uri)
                .headers(parts.headers)
                .body(body)
                .send()
                .await
                .map_err(|e| other(Box::new(e)))?;
            let (mut head, ()) = http::Response::new(()).into_parts();
            head.status = response.status();
            head.headers = response.headers().clone();
            let body = response.bytes().await.map_err(|e| other(Box::new(e)))?;
            Ok(instant_acme::BytesResponse {
                parts: head,
                body: Box::new(body),
            })
        })
    }
}

impl rustls::server::ResolvesServerCert for Acme {
    fn resolve(&self, hello: rustls::server::ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let name = hello.server_name().map(str::to_ascii_lowercase);
        // A CA validating TLS-ALPN-01 gets the challenge certificate only.
        if hello
            .alpn()
            .is_some_and(|mut protocols| protocols.any(|p| p == ACME_TLS_ALPN))
        {
            return name.and_then(|n| self.alpn.get(&n).map(|c| c.clone()));
        }
        name.as_deref()
            .and_then(|n| self.lookup(n))
            .or_else(|| self.default.as_deref().and_then(|d| self.lookup(d)))
    }
}

/// What a validation left to remove.
#[derive(Default)]
struct Cleanup {
    alpn: Vec<String>,
    tokens: Vec<String>,
    records: Vec<(String, String)>,
}

impl Cleanup {
    async fn run(self, acme: &Acme) {
        for name in self.alpn {
            acme.alpn.remove(&name);
        }
        for token in self.tokens {
            acme.tokens.remove(&token);
        }
        if let Some(dns) = &acme.dns {
            for (fqdn, value) in self.records {
                if let Err(e) = dns.cleanup(&fqdn, &value).await {
                    tracing::warn!(%fqdn, error = %format!("{e:#}"), "could not remove a challenge TXT record");
                }
            }
        }
    }
}

/// A certificate's identity: its names in any order (CAs need not keep the
/// order of the request).
fn group_key(names: &[String]) -> String {
    let mut names = names.to_vec();
    names.sort();
    names.dedup();
    names.join(",")
}

fn file_name(name: &str) -> String {
    name.replace('*', "_wildcard_")
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
        .collect()
}

/// A DNS provider for dns-01 TXT records.
pub struct Dns {
    config: DnsProvider,
    http: wafi_http::client::Client,
    imds: wafi_http::client::Client,
    token: tokio::sync::Mutex<Option<(String, Instant)>>,
    /// Cloudflare record IDs, by (name, value).
    created: DashMap<(String, String), String>,
}

impl Dns {
    fn new(
        config: &DnsProvider,
        http: wafi_http::client::Client,
        imds: wafi_http::client::Client,
    ) -> Self {
        Self {
            config: config.clone(),
            http,
            imds,
            token: tokio::sync::Mutex::new(None),
            created: DashMap::new(),
        }
    }

    pub async fn present(&self, fqdn: &str, value: &str) -> anyhow::Result<()> {
        match &self.config {
            DnsProvider::Azure { .. } => self.azure(fqdn, value, true).await,
            DnsProvider::Cloudflare {
                zone_id,
                api_token_file,
                api_url,
            } => {
                let token = wafi_common::util::read_secret(api_token_file)?;
                let base = api_url
                    .as_deref()
                    .unwrap_or("https://api.cloudflare.com/client/v4");
                let body: serde_json::Value = self
                    .http
                    .post(format!("{base}/zones/{zone_id}/dns_records"))
                    .bearer_auth(token)
                    .json(&serde_json::json!({"type": "TXT", "name": fqdn, "content": value, "ttl": 60}))
                    .timeout(Duration::from_secs(30))
                    .send()
                    .await?
                    .error_for_status()?
                    .json()
                    .await?;
                let id = body["result"]["id"]
                    .as_str()
                    .context("Cloudflare returned no record id")?;
                self.created.insert((fqdn.into(), value.into()), id.into());
                Ok(())
            }
            DnsProvider::Exec { command } => exec(command, "present", fqdn, value).await,
        }
    }

    pub async fn cleanup(&self, fqdn: &str, value: &str) -> anyhow::Result<()> {
        match &self.config {
            DnsProvider::Azure { .. } => self.azure(fqdn, value, false).await,
            DnsProvider::Cloudflare {
                zone_id,
                api_token_file,
                api_url,
            } => {
                let Some((_, id)) = self.created.remove(&(fqdn.to_string(), value.to_string()))
                else {
                    return Ok(());
                };
                let token = wafi_common::util::read_secret(api_token_file)?;
                let base = api_url
                    .as_deref()
                    .unwrap_or("https://api.cloudflare.com/client/v4");
                self.http
                    .delete(format!("{base}/zones/{zone_id}/dns_records/{id}"))
                    .bearer_auth(token)
                    .timeout(Duration::from_secs(30))
                    .send()
                    .await?
                    .error_for_status()?;
                Ok(())
            }
            DnsProvider::Exec { command } => exec(command, "cleanup", fqdn, value).await,
        }
    }

    /// Add (or remove) a value of an Azure DNS TXT record set, keeping its
    /// other values (a name and its wildcard share `_acme-challenge`).
    async fn azure(&self, fqdn: &str, value: &str, add: bool) -> anyhow::Result<()> {
        let DnsProvider::Azure {
            subscription,
            resource_group,
            zone,
            managed_identity_client_id,
            token_file,
            management_url,
        } = &self.config
        else {
            unreachable!()
        };
        let relative = fqdn
            .strip_suffix(&format!(".{zone}"))
            .with_context(|| format!("{fqdn} is not in zone {zone}"))?;
        let base = management_url
            .as_deref()
            .unwrap_or("https://management.azure.com");
        let url = format!(
            "{base}/subscriptions/{subscription}/resourceGroups/{resource_group}/providers/Microsoft.Network/dnsZones/{zone}/TXT/{relative}?api-version=2018-05-01"
        );
        let token = match token_file {
            Some(file) => wafi_common::util::read_secret(file)?,
            None => {
                crate::azure::managed_identity_token(
                    &self.imds,
                    "https://management.azure.com/",
                    managed_identity_client_id.as_deref(),
                    &self.token,
                )
                .await?
            }
        };
        let current = self
            .http
            .get(&url)
            .bearer_auth(&token)
            .timeout(Duration::from_secs(30))
            .send()
            .await?;
        let mut values: Vec<String> = if current.status() == http::StatusCode::NOT_FOUND {
            Vec::new()
        } else {
            let body: serde_json::Value = current.error_for_status()?.json().await?;
            body["properties"]["TXTRecords"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|r| {
                    r["value"]
                        .as_array()
                        .and_then(|v| v.first())
                        .and_then(|v| v.as_str())
                })
                .map(String::from)
                .collect()
        };
        values.retain(|v| v != value);
        if add {
            values.push(value.to_string());
        }
        if values.is_empty() {
            self.http
                .delete(&url)
                .bearer_auth(&token)
                .timeout(Duration::from_secs(30))
                .send()
                .await?
                .error_for_status()?;
        } else {
            let records: Vec<serde_json::Value> = values
                .iter()
                .map(|v| serde_json::json!({"value": [v]}))
                .collect();
            self.http
                .put(&url)
                .bearer_auth(&token)
                .json(&serde_json::json!({"properties": {"TTL": 60, "TXTRecords": records}}))
                .timeout(Duration::from_secs(30))
                .send()
                .await?
                .error_for_status()?;
        }
        Ok(())
    }
}

/// Run a DNS hook: `<command...> <action> <fqdn> <value>`.
async fn exec(command: &[String], action: &str, fqdn: &str, value: &str) -> anyhow::Result<()> {
    let (program, args) = command.split_first().context("empty dns command")?;
    let output = tokio::time::timeout(
        Duration::from_secs(120),
        tokio::process::Command::new(program)
            .args(args)
            .args([action, fqdn, value])
            .kill_on_drop(true)
            .output(),
    )
    .await
    .context("dns command timed out")??;
    ensure!(
        output.status.success(),
        "dns command {action} failed ({}): {}",
        output.status,
        String::from_utf8_lossy(&output.stderr).trim()
    );
    Ok(())
}

/// The certificate groups: one per site with hostnames, plus `[tls]
/// domains`.
pub fn domain_groups(config: &crate::config::Config, extra: &[String]) -> Vec<Vec<String>> {
    let mut groups: Vec<Vec<String>> = config
        .sites
        .iter()
        .filter(|s| !s.hosts.is_empty())
        .map(|s| s.hosts.clone())
        .chain(
            // TCP listeners that terminate TLS.
            config
                .tcp
                .iter()
                .filter(|t| t.tls == crate::config::TcpTls::Terminate && !t.hosts.is_empty())
                .map(|t| t.hosts.clone()),
        )
        .collect();
    let extra: Vec<String> = extra
        .iter()
        .map(|d| d.to_ascii_lowercase())
        .filter(|d| !groups.iter().flatten().any(|g| g == d))
        .collect();
    if !extra.is_empty() {
        groups.push(extra);
    }
    groups
}

/// The path a CA fetches for an HTTP-01 token.
pub fn http01_token(path: &str) -> Option<&str> {
    path.strip_prefix("/.well-known/acme-challenge/")
        .filter(|t| {
            !t.is_empty()
                && t.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_and_patterns() {
        assert!(valid_hostname("app.example.com"));
        assert!(valid_hostname("*.example.com"));
        assert!(!valid_hostname("localhost"));
        assert!(!valid_hostname("10.0.0.1"));
        assert!(!valid_hostname("bad_name.example.com"));
        assert!(!valid_hostname("-x.example.com"));
        assert!(!valid_hostname("APP.example.com"));
        assert!(matches("*.example.com", "a.example.com"));
        assert!(!matches("*.example.com", "a.b.example.com"));
        assert!(!matches("*.example.com", "example.com"));
        assert!(matches("shop.example.com", "shop.example.com"));
        assert_eq!(
            http01_token("/.well-known/acme-challenge/abc-_9"),
            Some("abc-_9")
        );
        assert_eq!(http01_token("/.well-known/acme-challenge/../x"), None);
        assert_eq!(file_name("*.example.com"), "_wildcard_.example.com");
        let names = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert_eq!(
            group_key(&names(&["wild.example.com", "*.wild.example.com"])),
            group_key(&names(&["*.wild.example.com", "wild.example.com"]))
        );
    }
}

#[cfg(test)]
mod handshake_tests {
    use super::*;

    /// A CA validating TLS-ALPN-01 (ALPN acme-tls/1, the name as SNI) gets
    /// the challenge certificate.
    #[tokio::test]
    async fn tls_alpn_01_challenge_is_served() {
        let dir = std::env::temp_dir().join(format!("wafi-acme-{}", std::process::id()));
        let tls: Tls = toml::from_str(&format!(
            "mode = \"acme\"\ncache_dir = \"{}\"\n",
            dir.display()
        ))
        .unwrap();
        let acme = Acme::new(
            &tls,
            vec![vec!["a.example.com".into()]],
            wafi_http::client::Client::new(),
            wafi_http::client::Client::new(),
        )
        .unwrap();
        let cert = acme.alpn_certificate("a.example.com", &[7u8; 32]).unwrap();
        acme.alpn.insert("a.example.com".into(), cert);
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let mut server = rustls::ServerConfig::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_cert_resolver(acme.clone());
        server.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec(), ACME_TLS_ALPN.to_vec()];
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server));
        tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let result = acceptor.accept(tcp).await;
            eprintln!("server side: {:?}", result.as_ref().err());
        });
        #[derive(Debug)]
        struct AcceptAll;
        impl rustls::client::danger::ServerCertVerifier for AcceptAll {
            fn verify_server_cert(
                &self,
                _: &CertificateDer<'_>,
                _: &[CertificateDer<'_>],
                _: &rustls::pki_types::ServerName<'_>,
                _: &[u8],
                _: rustls::pki_types::UnixTime,
            ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
                Ok(rustls::client::danger::ServerCertVerified::assertion())
            }
            fn verify_tls12_signature(
                &self,
                _: &[u8],
                _: &CertificateDer<'_>,
                _: &rustls::DigitallySignedStruct,
            ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error>
            {
                Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
            }
            fn verify_tls13_signature(
                &self,
                _: &[u8],
                _: &CertificateDer<'_>,
                _: &rustls::DigitallySignedStruct,
            ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error>
            {
                Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
            }
            fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
                rustls::crypto::aws_lc_rs::default_provider()
                    .signature_verification_algorithms
                    .supported_schemes()
            }
        }
        let mut client = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AcceptAll))
            .with_no_client_auth();
        client.alpn_protocols = vec![ACME_TLS_ALPN.to_vec()];
        let connector = tokio_rustls::TlsConnector::from(Arc::new(client));
        let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
        let tls = connector
            .connect("a.example.com".try_into().unwrap(), tcp)
            .await
            .expect("challenge handshake");
        let (_, session) = tls.get_ref();
        assert_eq!(session.alpn_protocol(), Some(ACME_TLS_ALPN));
        let presented = &session.peer_certificates().unwrap()[0];
        let (_, parsed) = x509_parser::parse_x509_certificate(presented).unwrap();
        assert!(
            parsed
                .extensions()
                .iter()
                .any(|e| e.oid.to_id_string() == "1.3.6.1.5.5.7.1.31")
        );
        std::fs::remove_dir_all(dir).ok();
    }
}

#[cfg(test)]
mod dns_tests {
    use super::*;
    use std::sync::Mutex as StdMutex;
    use wafi_http::router::IntoResponse;
    use wafi_http::router::{Path as UrlPath, State};
    use wafi_http::router::{delete, get, post};

    type Records = Arc<StdMutex<HashMap<String, serde_json::Value>>>;

    async fn serve(router: wafi_http::router::Router) -> String {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { wafi_http::router::serve(listener, router).await });
        format!("http://{addr}")
    }

    fn token_file(test: &str) -> PathBuf {
        let file = std::env::temp_dir().join(format!("wafi-dns-{test}-{}", std::process::id()));
        std::fs::write(&file, "t0ken").unwrap();
        file
    }

    /// Azure DNS: a name and its wildcard share one TXT record set, so
    /// values are merged in and taken out one by one.
    #[tokio::test]
    async fn azure_dns_merges_txt_values() {
        let records: Records = Default::default();
        let path = "/subscriptions/sub/resourceGroups/rg/providers/Microsoft.Network/dnsZones/example.com/TXT/{name}";
        let router =
            wafi_http::router::Router::new()
                .route(
                    path,
                    get(
                        |State(r): State<Records>,
                         UrlPath(name): UrlPath<String>,
                         headers: http::HeaderMap| async move {
                            assert_eq!(headers["authorization"], "Bearer t0ken");
                            match r.lock().unwrap().get(&name) {
                                Some(v) => wafi_http::router::Json(v.clone()).into_response(),
                                None => http::StatusCode::NOT_FOUND.into_response(),
                            }
                        },
                    )
                    .put(
                        |State(r): State<Records>,
                         UrlPath(name): UrlPath<String>,
                         wafi_http::router::Json(body): wafi_http::router::Json<
                            serde_json::Value,
                        >| async move {
                            r.lock().unwrap().insert(name, body);
                        },
                    )
                    .delete(
                        |State(r): State<Records>, UrlPath(name): UrlPath<String>| async move {
                            r.lock().unwrap().remove(&name);
                        },
                    ),
                )
                .with_state(records.clone());
        let base = serve(router).await;
        let dns = Dns::new(
            &DnsProvider::Azure {
                subscription: "sub".into(),
                resource_group: "rg".into(),
                zone: "example.com".into(),
                managed_identity_client_id: None,
                token_file: Some(token_file("azure")),
                management_url: Some(base),
            },
            wafi_http::client::Client::new(),
            wafi_http::client::Client::new(),
        );
        let fqdn = "_acme-challenge.wild.example.com";
        dns.present(fqdn, "one").await.unwrap();
        dns.present(fqdn, "two").await.unwrap();
        let values = |r: &Records| -> Vec<String> {
            r.lock()
                .unwrap()
                .get("_acme-challenge.wild")
                .map_or(Vec::new(), |v| {
                    v["properties"]["TXTRecords"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .map(|r| r["value"][0].as_str().unwrap().to_string())
                        .collect()
                })
        };
        assert_eq!(values(&records), ["one", "two"]);
        dns.cleanup(fqdn, "one").await.unwrap();
        assert_eq!(values(&records), ["two"]);
        dns.cleanup(fqdn, "two").await.unwrap();
        assert!(records.lock().unwrap().is_empty());
        assert!(dns.present("_acme-challenge.other.org", "x").await.is_err());
    }

    #[tokio::test]
    async fn cloudflare_dns_creates_and_deletes_records() {
        let records: Records = Default::default();
        let router =
            wafi_http::router::Router::new()
                .route(
                    "/zones/z1/dns_records",
                    post(
                        |State(r): State<Records>,
                         headers: http::HeaderMap,
                         wafi_http::router::Json(body): wafi_http::router::Json<
                            serde_json::Value,
                        >| async move {
                            assert_eq!(headers["authorization"], "Bearer t0ken");
                            assert_eq!(body["type"], "TXT");
                            let id = format!("id{}", r.lock().unwrap().len());
                            r.lock().unwrap().insert(id.clone(), body);
                            wafi_http::router::Json(
                                serde_json::json!({"success": true, "result": {"id": id}}),
                            )
                        },
                    ),
                )
                .route(
                    "/zones/z1/dns_records/{id}",
                    delete(
                        |State(r): State<Records>, UrlPath(id): UrlPath<String>| async move {
                            r.lock().unwrap().remove(&id);
                        },
                    ),
                )
                .with_state(records.clone());
        let base = serve(router).await;
        let dns = Dns::new(
            &DnsProvider::Cloudflare {
                zone_id: "z1".into(),
                api_token_file: token_file("cloudflare"),
                api_url: Some(base),
            },
            wafi_http::client::Client::new(),
            wafi_http::client::Client::new(),
        );
        let fqdn = "_acme-challenge.example.com";
        dns.present(fqdn, "one").await.unwrap();
        dns.present(fqdn, "two").await.unwrap();
        assert_eq!(records.lock().unwrap().len(), 2);
        assert_eq!(records.lock().unwrap()["id0"]["content"], "one");
        dns.cleanup(fqdn, "one").await.unwrap();
        dns.cleanup(fqdn, "two").await.unwrap();
        assert!(records.lock().unwrap().is_empty());
    }
}
