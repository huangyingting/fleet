//! Microsoft Entra ID access tokens (RS256 JWTs), validated the way Azure
//! OpenAI does: signature against Entra's published keys, expiry, tenant,
//! issuer and audience; optionally app roles and an object-ID allow-list.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use arc_swap::ArcSwap;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::Deserialize;
use serde_json::Value;

use crate::config::Entra;

/// Accepted clock skew for `exp` / `nbf`.
const SKEW_SECS: i64 = 300;
/// Minimum interval between key refreshes triggered by unknown key IDs.
const REFRESH_COOLDOWN: Duration = Duration::from_secs(60);

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Principal {
    pub object_id: String,
    pub tenant_id: String,
    /// UPN, app ID, or object ID — for logs.
    pub name: String,
}

#[derive(Debug, PartialEq, Eq)]
pub enum EntraError {
    Malformed,
    UnsupportedAlgorithm,
    UnknownKey,
    BadSignature,
    Expired,
    NotYetValid,
    Tenant,
    Issuer,
    Audience,
    MissingRole,
    PrincipalNotAllowed,
}

#[derive(Deserialize)]
struct Jwks {
    keys: Vec<Jwk>,
}

#[derive(Deserialize)]
struct Jwk {
    kid: Option<String>,
    kty: String,
    n: Option<String>,
    e: Option<String>,
}

struct RsaKey {
    n: Vec<u8>,
    e: Vec<u8>,
}

pub struct EntraValidator {
    config: Entra,
    http: reqwest::Client,
    keys: ArcSwap<HashMap<String, RsaKey>>,
    last_refresh: Mutex<Option<Instant>>,
    refresh_lock: tokio::sync::Mutex<()>,
}

fn b64(part: &str) -> Result<Vec<u8>, EntraError> {
    URL_SAFE_NO_PAD
        .decode(part.trim_end_matches('='))
        .map_err(|_| EntraError::Malformed)
}

/// Quick shape test used to tell Entra tokens from Fleet API keys.
pub fn looks_like_jwt(token: &str) -> bool {
    token.starts_with("eyJ") && token.bytes().filter(|b| *b == b'.').count() == 2
}

impl EntraValidator {
    pub fn new(config: Entra, http: reqwest::Client) -> Arc<Self> {
        Arc::new(Self {
            config,
            http,
            keys: ArcSwap::from_pointee(HashMap::new()),
            last_refresh: Mutex::new(None),
            refresh_lock: tokio::sync::Mutex::new(()),
        })
    }

    pub fn config(&self) -> &Entra {
        &self.config
    }

    /// Fetch the signing keys. Keeps the previous set on failure.
    pub async fn refresh(&self) -> anyhow::Result<usize> {
        let _guard = self.refresh_lock.lock().await;
        *self.last_refresh.lock().unwrap() = Some(Instant::now());
        let jwks: Jwks = self
            .http
            .get(&self.config.jwks_url)
            .timeout(Duration::from_secs(10))
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?;
        let mut keys = HashMap::new();
        for key in jwks.keys {
            if key.kty != "RSA" {
                continue;
            }
            if let (Some(kid), Some(n), Some(e)) = (key.kid, key.n, key.e)
                && let (Ok(n), Ok(e)) = (b64(&n), b64(&e))
            {
                keys.insert(kid, RsaKey { n, e });
            }
        }
        anyhow::ensure!(!keys.is_empty(), "no RSA keys at {}", self.config.jwks_url);
        let count = keys.len();
        self.keys.store(Arc::new(keys));
        Ok(count)
    }

    async fn refresh_if_due(&self) {
        {
            // Whoever waited behind a refresh in progress sees it as recent.
            let _turn = self.refresh_lock.lock().await;
            let due = self
                .last_refresh
                .lock()
                .unwrap()
                .is_none_or(|t| t.elapsed() > REFRESH_COOLDOWN);
            if !due {
                return;
            }
        }
        if let Err(e) = self.refresh().await {
            tracing::warn!(error = %format!("{e:#}"), "Entra signing key refresh failed");
        }
    }

    pub fn spawn_refresher(self: &Arc<Self>) {
        let validator = self.clone();
        tokio::spawn(async move {
            loop {
                match validator.refresh().await {
                    Ok(n) => tracing::debug!(keys = n, "Entra signing keys refreshed"),
                    Err(e) => {
                        tracing::warn!(error = %format!("{e:#}"), "Entra signing key refresh failed")
                    }
                }
                tokio::time::sleep(Duration::from_secs(3600)).await;
            }
        });
    }

    fn verify_signature(
        &self,
        kid: &str,
        input: &[u8],
        signature: &[u8],
    ) -> Result<(), EntraError> {
        let keys = self.keys.load();
        let key = keys.get(kid).ok_or(EntraError::UnknownKey)?;
        let public = aws_lc_rs::signature::RsaPublicKeyComponents {
            n: &key.n,
            e: &key.e,
        };
        public
            .verify(
                &aws_lc_rs::signature::RSA_PKCS1_2048_8192_SHA256,
                input,
                signature,
            )
            .map_err(|_| EntraError::BadSignature)
    }

    pub async fn validate(&self, token: &str) -> Result<Principal, EntraError> {
        let mut parts = token.split('.');
        let (Some(h), Some(p), Some(s), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err(EntraError::Malformed);
        };
        let header: Value = serde_json::from_slice(&b64(h)?).map_err(|_| EntraError::Malformed)?;
        if header.get("alg").and_then(Value::as_str) != Some("RS256") {
            return Err(EntraError::UnsupportedAlgorithm);
        }
        let kid = header
            .get("kid")
            .and_then(Value::as_str)
            .ok_or(EntraError::Malformed)?
            .to_string();
        let signature = b64(s)?;
        let input = &token.as_bytes()[..h.len() + 1 + p.len()];
        match self.verify_signature(&kid, input, &signature) {
            Err(EntraError::UnknownKey) => {
                // Keys rotate; refresh on demand at most once a minute, even
                // when many requests see the new key at the same time.
                self.refresh_if_due().await;
                self.verify_signature(&kid, input, &signature)?;
            }
            other => other?,
        }

        let claims: Value = serde_json::from_slice(&b64(p)?).map_err(|_| EntraError::Malformed)?;
        let now = fleet_common::util::unix_now() as i64;
        let exp = claims
            .get("exp")
            .and_then(Value::as_i64)
            .ok_or(EntraError::Malformed)?;
        if exp + SKEW_SECS < now {
            return Err(EntraError::Expired);
        }
        if claims
            .get("nbf")
            .and_then(Value::as_i64)
            .is_some_and(|nbf| nbf - SKEW_SECS > now)
        {
            return Err(EntraError::NotYetValid);
        }
        let tid = claims
            .get("tid")
            .and_then(Value::as_str)
            .ok_or(EntraError::Malformed)?;
        if !self
            .config
            .tenants
            .iter()
            .any(|t| t.eq_ignore_ascii_case(tid))
        {
            return Err(EntraError::Tenant);
        }
        let iss = claims
            .get("iss")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let v1 = format!("https://sts.windows.net/{tid}/");
        let v2 = format!("https://login.microsoftonline.com/{tid}/v2.0");
        if iss != v1 && iss != v2 {
            return Err(EntraError::Issuer);
        }
        let aud_ok = match claims.get("aud") {
            Some(Value::String(a)) => self.config.audiences.iter().any(|x| x == a),
            Some(Value::Array(list)) => list
                .iter()
                .filter_map(Value::as_str)
                .any(|a| self.config.audiences.iter().any(|x| x == a)),
            _ => false,
        };
        if !aud_ok {
            return Err(EntraError::Audience);
        }
        if !self.config.required_roles.is_empty() {
            let roles: Vec<&str> = claims
                .get("roles")
                .and_then(Value::as_array)
                .map(|r| r.iter().filter_map(Value::as_str).collect())
                .unwrap_or_default();
            if !self
                .config
                .required_roles
                .iter()
                .any(|r| roles.contains(&r.as_str()))
            {
                return Err(EntraError::MissingRole);
            }
        }
        let oid = claims
            .get("oid")
            .and_then(Value::as_str)
            .ok_or(EntraError::Malformed)?;
        if !self.config.allowed_object_ids.is_empty()
            && !self
                .config
                .allowed_object_ids
                .iter()
                .any(|o| o.eq_ignore_ascii_case(oid))
        {
            return Err(EntraError::PrincipalNotAllowed);
        }
        let name = ["upn", "preferred_username", "unique_name", "appid", "azp"]
            .iter()
            .find_map(|k| claims.get(*k).and_then(Value::as_str))
            .unwrap_or(oid);
        Ok(Principal {
            object_id: oid.to_string(),
            tenant_id: tid.to_string(),
            name: name.to_string(),
        })
    }
}

#[cfg(test)]
pub mod testing {
    //! Test helpers: an RSA key pair, a JWKS document and token signing.
    use super::*;
    use aws_lc_rs::rsa::KeySize;
    use aws_lc_rs::signature::{KeyPair, RsaKeyPair};

    pub struct TestIssuer {
        pub key: RsaKeyPair,
        pub kid: String,
    }

    impl TestIssuer {
        pub fn new(kid: &str) -> Self {
            Self {
                key: RsaKeyPair::generate(KeySize::Rsa2048).unwrap(),
                kid: kid.into(),
            }
        }

        pub fn jwks(&self) -> Value {
            let public =
                aws_lc_rs::rsa::PublicKeyComponents::<Vec<u8>>::from(self.key.public_key());
            serde_json::json!({"keys": [{
                "kty": "RSA", "use": "sig", "kid": self.kid,
                "n": URL_SAFE_NO_PAD.encode(&public.n), "e": URL_SAFE_NO_PAD.encode(&public.e),
            }]})
        }

        pub fn sign(&self, claims: &Value) -> String {
            let header = serde_json::json!({"typ": "JWT", "alg": "RS256", "kid": self.kid});
            let input = format!(
                "{}.{}",
                URL_SAFE_NO_PAD.encode(header.to_string()),
                URL_SAFE_NO_PAD.encode(claims.to_string())
            );
            let mut sig = vec![0; self.key.public_modulus_len()];
            self.key
                .sign(
                    &aws_lc_rs::signature::RSA_PKCS1_SHA256,
                    &aws_lc_rs::rand::SystemRandom::new(),
                    input.as_bytes(),
                    &mut sig,
                )
                .unwrap();
            format!("{input}.{}", URL_SAFE_NO_PAD.encode(sig))
        }
    }

    pub fn claims(tid: &str, aud: &str, oid: &str) -> Value {
        let now = fleet_common::util::unix_now() as i64;
        serde_json::json!({
            "aud": aud, "iss": format!("https://sts.windows.net/{tid}/"), "tid": tid, "oid": oid,
            "upn": "user@example.com", "iat": now, "nbf": now - 10, "exp": now + 3600,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::testing::*;
    use super::*;

    const TENANT: &str = "11111111-1111-1111-1111-111111111111";
    const AUD: &str = "https://cognitiveservices.azure.com";

    async fn validator(issuer: &TestIssuer, tweak: impl FnOnce(&mut Entra)) -> Arc<EntraValidator> {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/keys", listener.local_addr().unwrap());
        let jwks = issuer.jwks();
        let app = axum::Router::new().route(
            "/keys",
            axum::routing::get(move || async move { axum::Json(jwks) }),
        );
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let mut config = Entra {
            tenants: vec![TENANT.into()],
            audiences: vec![AUD.into()],
            required_roles: vec![],
            allowed_object_ids: vec![],
            models: None,
            rpm: 60,
            tpm: 1000,
            max_concurrency: 4,
            jwks_url: url,
        };
        tweak(&mut config);
        EntraValidator::new(config, reqwest::Client::new())
    }

    #[tokio::test]
    async fn accepts_valid_tokens_and_fetches_keys_on_demand() {
        let issuer = TestIssuer::new("k1");
        let v = validator(&issuer, |_| {}).await;
        let token = issuer.sign(&claims(TENANT, AUD, "oid-1"));
        assert!(looks_like_jwt(&token));
        let principal = v.validate(&token).await.unwrap();
        assert_eq!(principal.object_id, "oid-1");
        assert_eq!(principal.name, "user@example.com");
    }

    #[tokio::test]
    async fn rejects_wrong_tenant_audience_issuer_and_expiry() {
        let issuer = TestIssuer::new("k1");
        let v = validator(&issuer, |_| {}).await;
        v.refresh().await.unwrap();
        let mut c = claims("22222222-2222-2222-2222-222222222222", AUD, "o");
        assert_eq!(v.validate(&issuer.sign(&c)).await, Err(EntraError::Tenant));
        c = claims(TENANT, "api://other", "o");
        assert_eq!(
            v.validate(&issuer.sign(&c)).await,
            Err(EntraError::Audience)
        );
        c = claims(TENANT, AUD, "o");
        c["iss"] = "https://evil.example/".into();
        assert_eq!(v.validate(&issuer.sign(&c)).await, Err(EntraError::Issuer));
        c = claims(TENANT, AUD, "o");
        c["exp"] = (fleet_common::util::unix_now() as i64 - 3600).into();
        assert_eq!(v.validate(&issuer.sign(&c)).await, Err(EntraError::Expired));
    }

    #[tokio::test]
    async fn rejects_forged_and_tampered_tokens() {
        let issuer = TestIssuer::new("k1");
        let forger = TestIssuer::new("k1"); // same kid, different key
        let v = validator(&issuer, |_| {}).await;
        v.refresh().await.unwrap();
        let c = claims(TENANT, AUD, "o");
        assert_eq!(
            v.validate(&forger.sign(&c)).await,
            Err(EntraError::BadSignature)
        );
        let token = issuer.sign(&c);
        let mut parts: Vec<&str> = token.split('.').collect();
        let tampered = URL_SAFE_NO_PAD.encode(claims(TENANT, AUD, "admin").to_string());
        parts[1] = &tampered;
        assert_eq!(
            v.validate(&parts.join(".")).await,
            Err(EntraError::BadSignature)
        );
        // alg=none and unknown key IDs are refused.
        let none = format!(
            "{}.{}.",
            URL_SAFE_NO_PAD.encode(r#"{"alg":"none"}"#),
            URL_SAFE_NO_PAD.encode(c.to_string())
        );
        assert_eq!(
            v.validate(&none).await,
            Err(EntraError::UnsupportedAlgorithm)
        );
        assert_eq!(
            v.validate(&TestIssuer::new("k9").sign(&c)).await,
            Err(EntraError::UnknownKey)
        );
    }

    #[tokio::test]
    async fn enforces_roles_and_object_ids() {
        let issuer = TestIssuer::new("k1");
        let v = validator(&issuer, |c| {
            c.required_roles = vec!["Fleet.User".into()];
            c.allowed_object_ids = vec!["oid-ok".into()];
        })
        .await;
        let mut c = claims(TENANT, AUD, "oid-ok");
        assert_eq!(
            v.validate(&issuer.sign(&c)).await,
            Err(EntraError::MissingRole)
        );
        c["roles"] = serde_json::json!(["Fleet.User"]);
        assert!(v.validate(&issuer.sign(&c)).await.is_ok());
        c["oid"] = "oid-other".into();
        assert_eq!(
            v.validate(&issuer.sign(&c)).await,
            Err(EntraError::PrincipalNotAllowed)
        );
    }
}
