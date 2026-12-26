//! OAuth 2.0 bearer tokens from any identity provider. JWT access tokens
//! are validated locally: the signature against the provider's published
//! keys (found by OpenID Connect discovery or a JWKS URL; RSA, RSA-PSS,
//! ECDSA and Ed25519), then expiry, issuer, audience, scopes, roles and
//! required claims. Opaque tokens are checked with the provider's
//! introspection endpoint (RFC 7662), with the same claim checks on the
//! answer. Microsoft Entra ID is a preset (`[entra]`).

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::Context;
use arc_swap::ArcSwap;
use aws_lc_rs::signature::{self, UnparsedPublicKey, VerificationAlgorithm};
use serde::Deserialize;
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::config::{Entra, Introspection, OAuth};

/// Accepted clock skew for `exp` / `nbf`.
const SKEW_SECS: i64 = 300;
/// Minimum interval between key refreshes triggered by unknown key IDs.
const REFRESH_COOLDOWN: Duration = Duration::from_secs(60);
/// How long a refused opaque token is remembered.
const NEGATIVE_CACHE: Duration = Duration::from_secs(10);
/// Opaque tokens remembered at most.
const CACHE_ENTRIES: usize = 10_000;

/// An authenticated caller.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Principal {
    /// `provider:subject`: the caller's quota identity.
    pub id: String,
    pub provider: String,
    pub subject: String,
    /// User name, e-mail, client ID or subject — for logs.
    pub name: String,
    /// The roles claim's values.
    pub roles: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TokenError {
    Malformed,
    UnsupportedAlgorithm,
    UnknownKey,
    BadSignature,
    Expired,
    NotYetValid,
    /// No provider accepts tokens from this issuer.
    Issuer,
    Audience,
    MissingScope,
    MissingRole,
    /// A `required_claims` value did not match.
    Claim,
    SubjectNotAllowed,
    /// Introspection says the token is not active.
    Inactive,
    /// The introspection endpoint could not be asked.
    Unavailable,
}

/// One provider, as the validator applies it (from `[[oauth]]` or the
/// Entra preset).
#[derive(Clone, Debug)]
pub struct Provider {
    pub name: String,
    /// Accepted `iss` values (JWT); empty for introspection-only providers.
    pub issuers: Vec<String>,
    /// Where signing keys are published; discovered under the issuer when
    /// absent.
    pub jwks_url: Option<String>,
    pub introspection: Option<Introspection>,
    pub audiences: Vec<String>,
    pub subject_claim: String,
    pub name_claims: Vec<String>,
    pub required_scopes: Vec<String>,
    pub required_roles: Vec<String>,
    pub roles_claim: String,
    pub allowed_subjects: Vec<String>,
    pub required_claims: BTreeMap<String, Vec<String>>,
    pub models: Option<Vec<String>>,
    pub rpm: u32,
    pub tpm: u64,
    pub max_concurrency: u32,
}

impl Provider {
    pub fn from_config(c: &OAuth) -> Self {
        Self {
            name: c.name.clone(),
            issuers: c.issuer.iter().cloned().collect(),
            jwks_url: c.jwks_url.clone(),
            introspection: c.introspection.clone(),
            audiences: c.audiences.clone(),
            subject_claim: c.subject_claim.clone(),
            name_claims: c.name_claims.clone(),
            required_scopes: c.required_scopes.clone(),
            required_roles: c.required_roles.clone(),
            roles_claim: c.roles_claim.clone(),
            allowed_subjects: c.allowed_subjects.clone(),
            required_claims: c.required_claims.clone(),
            models: c.models.clone(),
            rpm: c.rpm,
            tpm: c.tpm,
            max_concurrency: c.max_concurrency,
        }
    }

    /// Microsoft Entra ID, as Azure OpenAI accepts it: v1 and v2 tokens of
    /// the listed tenants, the principal's object ID as subject (principal
    /// IDs `entra:<oid>`).
    pub fn entra(c: &Entra) -> Self {
        let tenants: Vec<String> = c.tenants.iter().map(|t| t.to_ascii_lowercase()).collect();
        Self {
            name: "entra".into(),
            issuers: tenants
                .iter()
                .flat_map(|t| {
                    [
                        format!("https://sts.windows.net/{t}/"),
                        format!("https://login.microsoftonline.com/{t}/v2.0"),
                    ]
                })
                .collect(),
            jwks_url: Some(c.jwks_url.clone()),
            introspection: None,
            audiences: c.audiences.clone(),
            subject_claim: "oid".into(),
            name_claims: ["upn", "preferred_username", "unique_name", "appid", "azp"]
                .map(String::from)
                .to_vec(),
            required_scopes: vec![],
            required_roles: c.required_roles.clone(),
            roles_claim: "roles".into(),
            allowed_subjects: c
                .allowed_object_ids
                .iter()
                .map(|o| o.to_ascii_lowercase())
                .collect(),
            required_claims: BTreeMap::from([("tid".to_string(), tenants)]),
            models: c.models.clone(),
            rpm: c.rpm,
            tpm: c.tpm,
            max_concurrency: c.max_concurrency,
        }
    }

    /// The claim checks shared by JWTs and introspection answers; `exp` is
    /// required for JWTs only.
    fn check_claims(&self, claims: &Value, require_exp: bool) -> Result<Principal, TokenError> {
        let now = wafi_common::util::unix_now() as i64;
        match claims.get("exp").and_then(Value::as_i64) {
            Some(exp) if exp + SKEW_SECS < now => return Err(TokenError::Expired),
            None if require_exp => return Err(TokenError::Malformed),
            _ => {}
        }
        if claims
            .get("nbf")
            .and_then(Value::as_i64)
            .is_some_and(|nbf| nbf - SKEW_SECS > now)
        {
            return Err(TokenError::NotYetValid);
        }
        if !self.issuers.is_empty()
            && let Some(iss) = claims.get("iss").and_then(Value::as_str)
            && !self.issuers.iter().any(|i| i == iss)
        {
            return Err(TokenError::Issuer);
        }
        if !self.audiences.is_empty()
            && !strings(claims.get("aud"))
                .iter()
                .any(|a| self.audiences.contains(a))
        {
            return Err(TokenError::Audience);
        }
        if !self.required_scopes.is_empty() {
            // `scope` (RFC 9068, space-separated) or `scp` (Entra, Okta;
            // a string or a list).
            let mut granted = strings(claims.get("scope"));
            granted.extend(strings(claims.get("scp")));
            let granted: Vec<&str> = granted.iter().flat_map(|s| s.split_whitespace()).collect();
            if !self
                .required_scopes
                .iter()
                .all(|s| granted.contains(&s.as_str()))
            {
                return Err(TokenError::MissingScope);
            }
        }
        if !self.required_roles.is_empty() {
            let roles = strings(claim(claims, &self.roles_claim));
            if !self.required_roles.iter().any(|r| roles.contains(r)) {
                return Err(TokenError::MissingRole);
            }
        }
        for (path, accepted) in &self.required_claims {
            if !strings(claim(claims, path))
                .iter()
                .any(|v| accepted.contains(v))
            {
                return Err(TokenError::Claim);
            }
        }
        let subject = claim(claims, &self.subject_claim)
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .ok_or(TokenError::Malformed)?;
        if !self.allowed_subjects.is_empty() && !self.allowed_subjects.iter().any(|s| s == subject)
        {
            return Err(TokenError::SubjectNotAllowed);
        }
        let name = self
            .name_claims
            .iter()
            .find_map(|c| claim(claims, c).and_then(Value::as_str))
            .unwrap_or(subject);
        Ok(Principal {
            id: format!("{}:{subject}", self.name),
            provider: self.name.clone(),
            subject: subject.to_string(),
            name: name.to_string(),
            roles: strings(claim(claims, &self.roles_claim)),
        })
    }
}

/// A claim by dotted path (`realm_access.roles`); a claim whose own name
/// contains dots is found too.
fn claim<'a>(claims: &'a Value, path: &str) -> Option<&'a Value> {
    claims.get(path).or_else(|| {
        let mut value = claims;
        for part in path.split('.') {
            value = value.get(part)?;
        }
        Some(value)
    })
}

/// A string, or the strings of a list.
fn strings(value: Option<&Value>) -> Vec<String> {
    match value {
        Some(Value::String(s)) => vec![s.clone()],
        Some(Value::Array(list)) => list
            .iter()
            .filter_map(Value::as_str)
            .map(String::from)
            .collect(),
        _ => vec![],
    }
}

fn b64(part: &str) -> Result<Vec<u8>, TokenError> {
    wafi_common::base64::decode_url(part.trim_end_matches('=')).map_err(|_| TokenError::Malformed)
}

/// Quick shape test used to tell JWTs from API keys and opaque tokens.
pub fn looks_like_jwt(token: &str) -> bool {
    token.starts_with("eyJ") && token.bytes().filter(|b| *b == b'.').count() == 2
}

#[derive(Deserialize)]
struct Jwks {
    keys: Vec<Value>,
}

#[derive(Debug)]
enum KeyKind {
    Rsa {
        n: Vec<u8>,
        e: Vec<u8>,
    },
    /// Uncompressed point (0x04 ‖ x ‖ y).
    P256(Vec<u8>),
    P384(Vec<u8>),
    Ed25519(Vec<u8>),
}

#[derive(Debug)]
struct Key {
    kid: Option<String>,
    /// The JWK's `alg`, when it pins one.
    alg: Option<String>,
    kind: KeyKind,
}

impl Key {
    /// A signing key from a JWK; encryption keys and unknown types are
    /// skipped.
    fn from_jwk(jwk: &Value) -> Option<Self> {
        let field = |name: &str| jwk.get(name).and_then(Value::as_str);
        if field("use").is_some_and(|u| u != "sig") {
            return None;
        }
        let bytes = |name: &str| field(name).and_then(|v| b64(v).ok());
        let kind = match (field("kty")?, field("crv")) {
            ("RSA", _) => KeyKind::Rsa {
                n: bytes("n")?,
                e: bytes("e")?,
            },
            ("EC", Some(curve @ ("P-256" | "P-384"))) => {
                let (x, y) = (bytes("x")?, bytes("y")?);
                let size = if curve == "P-256" { 32 } else { 48 };
                if x.len() != size || y.len() != size {
                    return None;
                }
                let point = [&[4u8][..], &x, &y].concat();
                if curve == "P-256" {
                    KeyKind::P256(point)
                } else {
                    KeyKind::P384(point)
                }
            }
            ("OKP", Some("Ed25519")) => KeyKind::Ed25519(bytes("x")?),
            _ => return None,
        };
        Some(Self {
            kid: field("kid").map(String::from),
            alg: field("alg").map(String::from),
            kind,
        })
    }

    /// Verify with this key, if it can make signatures of `alg` (a key is
    /// never used with another algorithm than its type and `alg` allow).
    fn verify(&self, alg: &str, input: &[u8], sig: &[u8]) -> Option<bool> {
        if self.alg.as_deref().is_some_and(|a| a != alg) {
            return None;
        }
        let rsa = |algorithm: &'static signature::RsaParameters| match &self.kind {
            KeyKind::Rsa { n, e } => Some(
                signature::RsaPublicKeyComponents { n, e }
                    .verify(algorithm, input, sig)
                    .is_ok(),
            ),
            _ => None,
        };
        let point = |key: &[u8], algorithm: &'static dyn VerificationAlgorithm| {
            Some(
                UnparsedPublicKey::new(algorithm, key)
                    .verify(input, sig)
                    .is_ok(),
            )
        };
        match (alg, &self.kind) {
            ("RS256", _) => rsa(&signature::RSA_PKCS1_2048_8192_SHA256),
            ("RS384", _) => rsa(&signature::RSA_PKCS1_2048_8192_SHA384),
            ("RS512", _) => rsa(&signature::RSA_PKCS1_2048_8192_SHA512),
            ("PS256", _) => rsa(&signature::RSA_PSS_2048_8192_SHA256),
            ("PS384", _) => rsa(&signature::RSA_PSS_2048_8192_SHA384),
            ("PS512", _) => rsa(&signature::RSA_PSS_2048_8192_SHA512),
            ("ES256", KeyKind::P256(key)) => point(key, &signature::ECDSA_P256_SHA256_FIXED),
            ("ES384", KeyKind::P384(key)) => point(key, &signature::ECDSA_P384_SHA384_FIXED),
            ("EdDSA", KeyKind::Ed25519(key)) => point(key, &signature::ED25519),
            _ => None,
        }
    }
}

const ALGORITHMS: &[&str] = &[
    "RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "EdDSA",
];

/// Signing keys of one JWT provider.
struct KeySet {
    keys: ArcSwap<Vec<Key>>,
    last_refresh: Mutex<Option<Instant>>,
    refresh_lock: tokio::sync::Mutex<()>,
}

struct Cached {
    result: Result<Principal, TokenError>,
    until: Instant,
}

/// Introspection state of one provider.
struct Introspector {
    config: Introspection,
    secret: String,
    cache: Mutex<HashMap<[u8; 32], Cached>>,
}

struct Entry {
    provider: Provider,
    keys: Option<KeySet>,
    introspector: Option<Introspector>,
}

pub struct Validator {
    entries: Vec<Entry>,
    http: wafi_http::client::Client,
}

impl Validator {
    /// Introspection client secrets are read here.
    pub fn new(
        providers: Vec<Provider>,
        http: wafi_http::client::Client,
    ) -> anyhow::Result<Arc<Self>> {
        let mut entries = Vec::with_capacity(providers.len());
        for provider in providers {
            let introspector = match &provider.introspection {
                Some(config) => {
                    let secret = std::fs::read_to_string(&config.client_secret_file)
                        .with_context(|| {
                            format!(
                                "oauth {}: reading {}",
                                provider.name,
                                config.client_secret_file.display()
                            )
                        })?
                        .trim()
                        .to_string();
                    Some(Introspector {
                        config: config.clone(),
                        secret,
                        cache: Mutex::new(HashMap::new()),
                    })
                }
                None => None,
            };
            let keys = (!provider.issuers.is_empty()).then(|| KeySet {
                keys: ArcSwap::from_pointee(Vec::new()),
                last_refresh: Mutex::new(None),
                refresh_lock: tokio::sync::Mutex::new(()),
            });
            entries.push(Entry {
                provider,
                keys,
                introspector,
            });
        }
        Ok(Arc::new(Self { entries, http }))
    }

    pub fn providers(&self) -> impl Iterator<Item = &Provider> {
        self.entries.iter().map(|e| &e.provider)
    }

    pub fn provider(&self, name: &str) -> Option<&Provider> {
        self.providers().find(|p| p.name == name)
    }

    /// Fetch every JWT provider's signing keys (keeping the previous set of
    /// a provider that fails).
    pub async fn refresh_all(&self) {
        for entry in &self.entries {
            if let Some(keys) = &entry.keys
                && let Err(e) = self.refresh(&entry.provider, keys).await
            {
                tracing::warn!(provider = %entry.provider.name, error = %format!("{e:#}"), "OAuth signing key refresh failed");
            }
        }
    }

    async fn jwks_url(&self, provider: &Provider) -> anyhow::Result<String> {
        if let Some(url) = &provider.jwks_url {
            return Ok(url.clone());
        }
        // OpenID Connect discovery: the document must name the configured
        // issuer, so a look-alike document cannot redirect key lookups.
        let issuer = &provider.issuers[0];
        let url = format!(
            "{}/.well-known/openid-configuration",
            issuer.trim_end_matches('/')
        );
        let doc: Value = self
            .http
            .get(&url)
            .timeout(Duration::from_secs(10))
            .send()
            .await?
            .error_for_status()?
            .json()
            .await
            .with_context(|| format!("discovery document {url}"))?;
        anyhow::ensure!(
            doc.get("issuer").and_then(Value::as_str) == Some(issuer.as_str()),
            "{url} is for issuer {:?}, not {issuer}",
            doc.get("issuer")
        );
        let jwks_uri = doc
            .get("jwks_uri")
            .and_then(Value::as_str)
            .with_context(|| format!("{url} has no jwks_uri"))?;
        crate::config::validate_auth_url(jwks_uri, "discovered jwks_uri")?;
        Ok(jwks_uri.to_string())
    }

    async fn refresh(&self, provider: &Provider, set: &KeySet) -> anyhow::Result<usize> {
        let _guard = set.refresh_lock.lock().await;
        *set.last_refresh.lock().unwrap() = Some(Instant::now());
        let url = self.jwks_url(provider).await?;
        let jwks: Jwks = self
            .http
            .get(&url)
            .timeout(Duration::from_secs(10))
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?;
        let keys: Vec<Key> = jwks.keys.iter().filter_map(Key::from_jwk).collect();
        anyhow::ensure!(!keys.is_empty(), "no usable signing keys at {url}");
        let count = keys.len();
        set.keys.store(Arc::new(keys));
        Ok(count)
    }

    async fn refresh_if_due(&self, provider: &Provider, set: &KeySet) {
        {
            // Whoever waited behind a refresh in progress sees it as recent.
            let _turn = set.refresh_lock.lock().await;
            let due = set
                .last_refresh
                .lock()
                .unwrap()
                .is_none_or(|t| t.elapsed() > REFRESH_COOLDOWN);
            if !due {
                return;
            }
        }
        if let Err(e) = self.refresh(provider, set).await {
            tracing::warn!(provider = %provider.name, error = %format!("{e:#}"), "OAuth signing key refresh failed");
        }
    }

    pub fn spawn_refresher(self: &Arc<Self>) {
        if self.entries.iter().all(|e| e.keys.is_none()) {
            return;
        }
        let validator = self.clone();
        tokio::spawn(async move {
            loop {
                validator.refresh_all().await;
                tokio::time::sleep(Duration::from_secs(3600)).await;
            }
        });
    }

    fn verify_signature(
        set: &KeySet,
        kid: Option<&str>,
        alg: &str,
        input: &[u8],
        sig: &[u8],
    ) -> Result<(), TokenError> {
        let keys = set.keys.load();
        let mut tried = false;
        for key in keys
            .iter()
            .filter(|k| kid.is_none() || k.kid.as_deref() == kid)
        {
            match key.verify(alg, input, sig) {
                Some(true) => return Ok(()),
                Some(false) => tried = true,
                None => {}
            }
        }
        Err(if tried {
            TokenError::BadSignature
        } else {
            TokenError::UnknownKey
        })
    }

    /// Validate a bearer token: JWTs with the provider of their issuer,
    /// opaque tokens by introspection.
    pub async fn validate(&self, token: &str) -> Result<Principal, TokenError> {
        self.validate_for(token, None).await
    }

    /// Validate a bearer token restricting verification and outbound
    /// introspection strictly to `allowed_providers` (when `Some`).
    pub async fn validate_for(
        &self,
        token: &str,
        allowed_providers: Option<&[String]>,
    ) -> Result<Principal, TokenError> {
        if looks_like_jwt(token) {
            self.validate_jwt(token, allowed_providers).await
        } else {
            self.introspect(token, allowed_providers).await
        }
    }

    fn entry_allowed(entry: &Entry, allowed: Option<&[String]>) -> bool {
        match allowed {
            Some(list) => list.iter().any(|name| name == &entry.provider.name),
            None => true,
        }
    }

    async fn validate_jwt(
        &self,
        token: &str,
        allowed_providers: Option<&[String]>,
    ) -> Result<Principal, TokenError> {
        let mut parts = token.split('.');
        let (Some(h), Some(p), Some(s), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err(TokenError::Malformed);
        };
        let header: Value = serde_json::from_slice(&b64(h)?).map_err(|_| TokenError::Malformed)?;
        let alg = header
            .get("alg")
            .and_then(Value::as_str)
            .unwrap_or_default();
        if !ALGORITHMS.contains(&alg) {
            return Err(TokenError::UnsupportedAlgorithm);
        }
        let kid = header.get("kid").and_then(Value::as_str);
        let claims: Value = serde_json::from_slice(&b64(p)?).map_err(|_| TokenError::Malformed)?;
        // The issuer picks the provider; nothing is trusted until the
        // signature has been checked with that provider's keys.
        let iss = claims
            .get("iss")
            .and_then(Value::as_str)
            .ok_or(TokenError::Malformed)?;
        let signature = b64(s)?;
        let input = &token.as_bytes()[..h.len() + 1 + p.len()];
        let mut result = Err(TokenError::Issuer);
        for entry in self.entries.iter().filter(|e| {
            Self::entry_allowed(e, allowed_providers) && e.provider.issuers.iter().any(|i| i == iss)
        }) {
            let Some(set) = &entry.keys else { continue };
            let verified = match Self::verify_signature(set, kid, alg, input, &signature) {
                Err(TokenError::UnknownKey) => {
                    // Keys rotate; refresh on demand at most once a minute,
                    // even when many requests see the new key at once.
                    self.refresh_if_due(&entry.provider, set).await;
                    Self::verify_signature(set, kid, alg, input, &signature)
                }
                other => other,
            };
            result = verified.and_then(|()| entry.provider.check_claims(&claims, true));
            if result.is_ok() {
                break;
            }
        }
        result
    }

    async fn introspect(
        &self,
        token: &str,
        allowed_providers: Option<&[String]>,
    ) -> Result<Principal, TokenError> {
        let key: [u8; 32] = Sha256::digest(token.as_bytes()).into();
        let mut result = Err(TokenError::Malformed);
        for entry in self
            .entries
            .iter()
            .filter(|e| Self::entry_allowed(e, allowed_providers))
        {
            let Some(introspector) = &entry.introspector else {
                continue;
            };
            let cached = introspector
                .cache
                .lock()
                .unwrap()
                .get(&key)
                .filter(|c| c.until > Instant::now())
                .map(|c| c.result.clone());
            result = match cached {
                Some(result) => result,
                None => self.ask(&entry.provider, introspector, token, key).await,
            };
            if result.is_ok() {
                break;
            }
        }
        result
    }

    /// Ask the provider's introspection endpoint, and remember the answer:
    /// an active token for `cache_secs` (never past its expiry), a refused
    /// one briefly. Failures to ask are not remembered.
    async fn ask(
        &self,
        provider: &Provider,
        introspector: &Introspector,
        token: &str,
        key: [u8; 32],
    ) -> Result<Principal, TokenError> {
        let config = &introspector.config;
        let response = self
            .http
            .post(&config.url)
            .basic_auth(&config.client_id, Some(&introspector.secret))
            .header("content-type", "application/x-www-form-urlencoded")
            .header("accept", "application/json")
            .body(
                wafi_common::form::to_string([
                    ("token", token),
                    ("token_type_hint", "access_token"),
                ])
                .map_err(|_| TokenError::Malformed)?,
            )
            .timeout(Duration::from_secs(5))
            .send()
            .await
            .and_then(|r| r.error_for_status());
        let answer: Value = match response {
            Ok(r) => r.json().await.map_err(|_| TokenError::Unavailable)?,
            Err(e) => {
                tracing::warn!(provider = %provider.name, error = %e, "OAuth introspection failed");
                return Err(TokenError::Unavailable);
            }
        };
        let result = if answer.get("active").and_then(Value::as_bool) == Some(true) {
            provider.check_claims(&answer, false)
        } else {
            Err(TokenError::Inactive)
        };
        let mut ttl = if result.is_ok() {
            Duration::from_secs(config.cache_secs)
        } else {
            NEGATIVE_CACHE
        };
        if let Some(exp) = answer.get("exp").and_then(Value::as_i64) {
            let left = exp - wafi_common::util::unix_now() as i64;
            ttl = ttl.min(Duration::from_secs(left.max(0) as u64));
        }
        let mut cache = introspector.cache.lock().unwrap();
        if cache.len() >= CACHE_ENTRIES {
            let now = Instant::now();
            cache.retain(|_, c| c.until > now);
            if cache.len() >= CACHE_ENTRIES {
                cache.clear();
            }
        }
        cache.insert(
            key,
            Cached {
                result: result.clone(),
                until: Instant::now() + ttl,
            },
        );
        result
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use aws_lc_rs::rand::SystemRandom;
    use aws_lc_rs::rsa::KeySize;
    use aws_lc_rs::signature::{EcdsaKeyPair, Ed25519KeyPair, KeyPair, RsaKeyPair};
    use serde_json::json;

    use super::*;

    const TENANT: &str = "11111111-1111-1111-1111-111111111111";
    const AUD: &str = "api://wafi";

    enum Signer {
        Rsa(RsaKeyPair),
        P256(EcdsaKeyPair),
        Ed25519(Ed25519KeyPair),
    }

    struct TestKey {
        kid: String,
        signer: Signer,
    }

    impl TestKey {
        fn rsa(kid: &str) -> Self {
            Self {
                kid: kid.into(),
                signer: Signer::Rsa(RsaKeyPair::generate(KeySize::Rsa2048).unwrap()),
            }
        }
        fn p256(kid: &str) -> Self {
            let key = EcdsaKeyPair::generate(&signature::ECDSA_P256_SHA256_FIXED_SIGNING).unwrap();
            Self {
                kid: kid.into(),
                signer: Signer::P256(key),
            }
        }
        fn ed25519(kid: &str) -> Self {
            Self {
                kid: kid.into(),
                signer: Signer::Ed25519(Ed25519KeyPair::generate().unwrap()),
            }
        }

        fn jwk(&self) -> Value {
            let e = |b: &[u8]| wafi_common::base64::encode_url(b);
            match &self.signer {
                Signer::Rsa(key) => {
                    let public =
                        aws_lc_rs::rsa::PublicKeyComponents::<Vec<u8>>::from(key.public_key());
                    json!({"kty": "RSA", "use": "sig", "kid": self.kid, "n": e(&public.n), "e": e(&public.e)})
                }
                Signer::P256(key) => {
                    let point = key.public_key().as_ref();
                    json!({"kty": "EC", "crv": "P-256", "kid": self.kid, "x": e(&point[1..33]), "y": e(&point[33..65])})
                }
                Signer::Ed25519(key) => {
                    json!({"kty": "OKP", "crv": "Ed25519", "kid": self.kid, "x": e(key.public_key().as_ref())})
                }
            }
        }

        fn sign_as(&self, alg: &str, kid: Option<&str>, claims: &Value) -> String {
            let mut header = json!({"typ": "JWT", "alg": alg});
            if let Some(kid) = kid {
                header["kid"] = kid.into();
            }
            let input = format!(
                "{}.{}",
                wafi_common::base64::encode_url(header.to_string()),
                wafi_common::base64::encode_url(claims.to_string())
            );
            let rng = SystemRandom::new();
            let sig = match &self.signer {
                Signer::Rsa(key) => {
                    let padding: &'static dyn signature::RsaEncoding = match alg {
                        "PS256" => &signature::RSA_PSS_SHA256,
                        "RS384" => &signature::RSA_PKCS1_SHA384,
                        _ => &signature::RSA_PKCS1_SHA256,
                    };
                    let mut sig = vec![0; key.public_modulus_len()];
                    key.sign(padding, &rng, input.as_bytes(), &mut sig).unwrap();
                    sig
                }
                Signer::P256(key) => key.sign(&rng, input.as_bytes()).unwrap().as_ref().to_vec(),
                Signer::Ed25519(key) => key.sign(input.as_bytes()).as_ref().to_vec(),
            };
            format!("{input}.{}", wafi_common::base64::encode_url(sig))
        }

        fn sign(&self, claims: &Value) -> String {
            let alg = match self.signer {
                Signer::Rsa(_) => "RS256",
                Signer::P256(_) => "ES256",
                Signer::Ed25519(_) => "EdDSA",
            };
            self.sign_as(alg, Some(&self.kid), claims)
        }
    }

    /// A fake identity provider: discovery, keys and introspection (`good`
    /// is active, anything else is not).
    struct Idp {
        base: String,
        introspections: Arc<AtomicUsize>,
    }

    async fn idp(keys: &[&TestKey], advertised_issuer: Option<&str>) -> Idp {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let jwks = json!({"keys": keys.iter().map(|k| k.jwk()).collect::<Vec<_>>()});
        let discovery = json!({"issuer": advertised_issuer.unwrap_or(&base), "jwks_uri": format!("{base}/keys")});
        let introspections = Arc::new(AtomicUsize::new(0));
        let calls = introspections.clone();
        let app = wafi_http::router::Router::new()
            .route(
                "/.well-known/openid-configuration",
                wafi_http::router::get(move || async move { wafi_http::router::Json(discovery) }),
            )
            .route(
                "/keys",
                wafi_http::router::get(move || async move { wafi_http::router::Json(jwks) }),
            )
            .route(
                "/introspect",
                wafi_http::router::post(move |headers: http::HeaderMap, body: String| {
                    let calls = calls.clone();
                    async move {
                        calls.fetch_add(1, Ordering::SeqCst);
                        // client_secret_basic: "client:secret".
                        assert_eq!(headers["authorization"], "Basic Y2xpZW50OnNlY3JldA==");
                        let now = wafi_common::util::unix_now() as i64;
                        wafi_http::router::Json(if body.contains("token=good&") {
                            json!({"active": true, "sub": "u-1", "username": "ann", "aud": AUD,
                                   "scope": "openid wafi.invoke", "exp": now + 600})
                        } else {
                            json!({"active": false})
                        })
                    }
                }),
            );
        tokio::spawn(async move { wafi_http::router::serve(listener, app).await.unwrap() });
        Idp {
            base,
            introspections,
        }
    }

    fn generic(name: &str, issuer: &str) -> Provider {
        Provider::from_config(
            &toml::from_str::<OAuth>(&format!(
                "name = \"{name}\"\nissuer = \"{issuer}\"\naudiences = [\"{AUD}\"]\n"
            ))
            .unwrap(),
        )
    }

    fn claims(iss: &str, sub: &str) -> Value {
        let now = wafi_common::util::unix_now() as i64;
        json!({"iss": iss, "aud": AUD, "sub": sub, "preferred_username": "ann@example.com",
               "iat": now, "nbf": now - 10, "exp": now + 3600})
    }

    fn entra(jwks_url: String) -> Provider {
        Provider::entra(&Entra {
            tenants: vec![TENANT.to_uppercase()],
            audiences: vec!["https://cognitiveservices.azure.com".into()],
            required_roles: vec![],
            allowed_object_ids: vec![],
            models: None,
            rpm: 60,
            tpm: 1000,
            max_concurrency: 4,
            jwks_url,
        })
    }

    fn entra_claims(tid: &str, oid: &str) -> Value {
        let now = wafi_common::util::unix_now() as i64;
        json!({"aud": "https://cognitiveservices.azure.com", "iss": format!("https://sts.windows.net/{tid}/"),
               "tid": tid, "oid": oid, "upn": "user@example.com", "nbf": now - 10, "exp": now + 3600})
    }

    #[tokio::test]
    async fn entra_preset_validates_like_azure_openai() {
        let key = TestKey::rsa("k1");
        let server = idp(&[&key], None).await;
        let v = Validator::new(
            vec![entra(format!("{}/keys", server.base))],
            wafi_http::client::Client::new(),
        )
        .unwrap();
        // Keys are fetched on demand.
        let principal = v
            .validate(&key.sign(&entra_claims(TENANT, "oid-1")))
            .await
            .unwrap();
        assert_eq!(principal.id, "entra:oid-1");
        assert_eq!(principal.name, "user@example.com");
        let mut v2 = entra_claims(TENANT, "oid-1");
        v2["iss"] = format!("https://login.microsoftonline.com/{TENANT}/v2.0").into();
        assert!(v.validate(&key.sign(&v2)).await.is_ok());

        let other = "22222222-2222-2222-2222-222222222222";
        assert_eq!(
            v.validate(&key.sign(&entra_claims(other, "o"))).await,
            Err(TokenError::Issuer)
        );
        let mut c = entra_claims(TENANT, "o");
        c["tid"] = other.into();
        assert_eq!(v.validate(&key.sign(&c)).await, Err(TokenError::Claim));
        c = entra_claims(TENANT, "o");
        c["aud"] = "api://other".into();
        assert_eq!(v.validate(&key.sign(&c)).await, Err(TokenError::Audience));
        c = entra_claims(TENANT, "o");
        c["exp"] = (wafi_common::util::unix_now() as i64 - 3600).into();
        assert_eq!(v.validate(&key.sign(&c)).await, Err(TokenError::Expired));

        let mut roles = entra(format!("{}/keys", server.base));
        roles.required_roles = vec!["WaFi.User".into()];
        roles.allowed_subjects = vec!["oid-ok".into()];
        let v = Validator::new(vec![roles], wafi_http::client::Client::new()).unwrap();
        let mut c = entra_claims(TENANT, "oid-ok");
        assert_eq!(
            v.validate(&key.sign(&c)).await,
            Err(TokenError::MissingRole)
        );
        c["roles"] = json!(["WaFi.User"]);
        assert!(v.validate(&key.sign(&c)).await.is_ok());
        c["oid"] = "oid-other".into();
        assert_eq!(
            v.validate(&key.sign(&c)).await,
            Err(TokenError::SubjectNotAllowed)
        );
    }

    #[tokio::test]
    async fn forged_tampered_and_confused_tokens_are_refused() {
        let key = TestKey::rsa("k1");
        let server = idp(&[&key], None).await;
        let v = Validator::new(
            vec![generic("idp", &server.base)],
            wafi_http::client::Client::new(),
        )
        .unwrap();
        let c = claims(&server.base, "u");
        assert!(v.validate(&key.sign(&c)).await.is_ok());
        // Same key ID, another key.
        assert_eq!(
            v.validate(&TestKey::rsa("k1").sign(&c)).await,
            Err(TokenError::BadSignature)
        );
        let token = key.sign(&c);
        let mut parts: Vec<&str> = token.split('.').collect();
        let tampered = wafi_common::base64::encode_url(claims(&server.base, "admin").to_string());
        parts[1] = &tampered;
        assert_eq!(
            v.validate(&parts.join(".")).await,
            Err(TokenError::BadSignature)
        );
        // alg=none, HMAC (e.g. keyed with the public key) and an algorithm
        // the key is not for.
        let none = format!(
            "{}.{}.",
            wafi_common::base64::encode_url(r#"{"alg":"none"}"#),
            wafi_common::base64::encode_url(c.to_string())
        );
        assert_eq!(
            v.validate(&none).await,
            Err(TokenError::UnsupportedAlgorithm)
        );
        let hs = format!(
            "{}.{}.c2ln",
            wafi_common::base64::encode_url(r#"{"alg":"HS256","kid":"k1"}"#),
            wafi_common::base64::encode_url(c.to_string())
        );
        assert_eq!(v.validate(&hs).await, Err(TokenError::UnsupportedAlgorithm));
        let ec = TestKey::p256("k1");
        assert_eq!(v.validate(&ec.sign(&c)).await, Err(TokenError::UnknownKey));
        // Unknown key IDs and issuers nobody configured.
        assert_eq!(
            v.validate(&TestKey::rsa("k9").sign(&c)).await,
            Err(TokenError::UnknownKey)
        );
        assert_eq!(
            v.validate(&key.sign(&claims("https://evil.example", "u")))
                .await,
            Err(TokenError::Issuer)
        );
    }

    #[tokio::test]
    async fn discovery_finds_keys_of_every_type() {
        let (rsa, ec, ed) = (TestKey::rsa("r"), TestKey::p256("e"), TestKey::ed25519("d"));
        let server = idp(&[&rsa, &ec, &ed], None).await;
        let v = Validator::new(
            vec![generic("idp", &server.base)],
            wafi_http::client::Client::new(),
        )
        .unwrap();
        let c = claims(&server.base, "u-1");
        for token in [
            rsa.sign(&c),
            rsa.sign_as("PS256", Some("r"), &c),
            rsa.sign_as("RS384", Some("r"), &c),
            ec.sign(&c),
            ed.sign(&c),
            // No key ID: every key of the right type is tried.
            ed.sign_as("EdDSA", None, &c),
        ] {
            let principal = v.validate(&token).await.unwrap();
            assert_eq!(principal.id, "idp:u-1");
            assert_eq!(principal.name, "ann@example.com");
        }

        // A discovery document for another issuer is not trusted.
        let server = idp(&[&rsa], Some("https://someone-else.example")).await;
        let v = Validator::new(
            vec![generic("idp", &server.base)],
            wafi_http::client::Client::new(),
        )
        .unwrap();
        assert_eq!(
            v.validate(&rsa.sign(&claims(&server.base, "u"))).await,
            Err(TokenError::UnknownKey)
        );
    }

    #[tokio::test]
    async fn scopes_roles_and_required_claims() {
        let key = TestKey::p256("k");
        let server = idp(&[&key], None).await;
        let provider: OAuth = toml::from_str(&format!(
            r#"
            name = "keycloak"
            issuer = "{}"
            audiences = ["{AUD}"]
            subject_claim = "client_id"
            required_scopes = ["wafi.invoke"]
            required_roles = ["llm-user"]
            roles_claim = "realm_access.roles"
            required_claims = {{ org = ["acme", "globex"] }}
            "#,
            server.base
        ))
        .unwrap();
        let v = Validator::new(
            vec![Provider::from_config(&provider)],
            wafi_http::client::Client::new(),
        )
        .unwrap();
        let mut c = claims(&server.base, "u");
        c["client_id"] = "batch-job".into();
        c["scope"] = "openid wafi.invoke".into();
        c["realm_access"] = json!({"roles": ["offline_access", "llm-user"]});
        c["org"] = "acme".into();
        let principal = v.validate(&key.sign(&c)).await.unwrap();
        assert_eq!(principal.id, "keycloak:batch-job");

        let mut missing = c.clone();
        missing["scope"] = "openid".into();
        assert_eq!(
            v.validate(&key.sign(&missing)).await,
            Err(TokenError::MissingScope)
        );
        // `scp` as a list (Okta) counts too.
        missing["scp"] = json!(["wafi.invoke"]);
        assert!(v.validate(&key.sign(&missing)).await.is_ok());
        let mut no_role = c.clone();
        no_role["realm_access"] = json!({"roles": ["offline_access"]});
        assert_eq!(
            v.validate(&key.sign(&no_role)).await,
            Err(TokenError::MissingRole)
        );
        let mut other_org = c.clone();
        other_org["org"] = "initech".into();
        assert_eq!(
            v.validate(&key.sign(&other_org)).await,
            Err(TokenError::Claim)
        );
        let mut no_subject = c;
        no_subject.as_object_mut().unwrap().remove("client_id");
        assert_eq!(
            v.validate(&key.sign(&no_subject)).await,
            Err(TokenError::Malformed)
        );
    }

    #[tokio::test]
    async fn opaque_tokens_are_introspected_and_cached() {
        let server = idp(&[], None).await;
        let dir = std::env::temp_dir().join(format!("wafi-oauth-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("secret"), "secret\n").unwrap();
        let config = |url: &str, scopes: &str| -> Provider {
            Provider::from_config(
                &toml::from_str::<OAuth>(&format!(
                    "name = \"corp\"\naudiences = [\"{AUD}\"]\nrequired_scopes = [{scopes}]\n\
                     introspection = {{ url = \"{url}\", client_id = \"client\", client_secret_file = \"{}\" }}\n",
                    dir.join("secret").display()
                ))
                .unwrap(),
            )
        };
        let v = Validator::new(
            vec![config(
                &format!("{}/introspect", server.base),
                "\"wafi.invoke\"",
            )],
            wafi_http::client::Client::new(),
        )
        .unwrap();
        let principal = v.validate("good").await.unwrap();
        assert_eq!(
            (principal.id.as_str(), principal.name.as_str()),
            ("corp:u-1", "ann")
        );
        assert!(v.validate("good").await.is_ok());
        assert_eq!(
            server.introspections.load(Ordering::SeqCst),
            1,
            "answers are cached"
        );
        assert_eq!(v.validate("revoked").await, Err(TokenError::Inactive));
        assert_eq!(v.validate("revoked").await, Err(TokenError::Inactive));
        assert_eq!(
            server.introspections.load(Ordering::SeqCst),
            2,
            "refusals are cached briefly"
        );

        // Claim checks apply to the answer.
        let v = Validator::new(
            vec![config(&format!("{}/introspect", server.base), "\"admin\"")],
            wafi_http::client::Client::new(),
        )
        .unwrap();
        assert_eq!(v.validate("good").await, Err(TokenError::MissingScope));

        // An endpoint that cannot be reached gives no verdict.
        let v = Validator::new(
            vec![config("http://127.0.0.1:1/introspect", "")],
            wafi_http::client::Client::new(),
        )
        .unwrap();
        assert_eq!(v.validate("good").await, Err(TokenError::Unavailable));

        // Pass 5 Alert 7: validate_for restricts introspection strictly to the
        // site's allowed providers so opaque tokens never leak to earlier ones.
        let srv_a = idp(&[], None).await;
        let srv_b = idp(&[], None).await;
        let make = |name: &str, url: &str| -> Provider {
            Provider::from_config(
                &toml::from_str::<OAuth>(&format!(
                    "name = \"{name}\"\naudiences = [\"{AUD}\"]\n\
                     introspection = {{ url = \"{url}\", client_id = \"client\", client_secret_file = \"{}\" }}\n",
                    dir.join("secret").display()
                ))
                .unwrap(),
            )
        };
        let multi = Validator::new(
            vec![
                make("provider_a", &format!("{}/introspect", srv_a.base)),
                make("provider_b", &format!("{}/introspect", srv_b.base)),
            ],
            wafi_http::client::Client::new(),
        )
        .unwrap();
        let allowed = vec!["provider_b".to_string()];
        let principal = multi.validate_for("good", Some(&allowed)).await.unwrap();
        assert_eq!(principal.provider, "provider_b");
        assert_eq!(
            srv_a.introspections.load(Ordering::SeqCst),
            0,
            "disallowed provider_a must NEVER receive provider_b's opaque token"
        );
        assert_eq!(srv_b.introspections.load(Ordering::SeqCst), 1);

        std::fs::remove_dir_all(dir).unwrap();
    }
}
