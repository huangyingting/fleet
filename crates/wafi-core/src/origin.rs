//! Origin lockdown: every request WaFi sends to a site's upstream carries
//! proof that it came through WaFi, so an origin can refuse anything that
//! did not (an attacker going around the WAF and the firewall).
//!
//! - `hmac` (default): `X-WaFi-Origin: t=<unix seconds>,sig=<hex>` where
//!   `sig = HMAC-SHA256(secret, "<t>|<METHOD>|<host>|<path and query>")`,
//!   over the request as the upstream receives it. Origins accept it within
//!   `max_age` seconds; during a rotation they accept the new and the
//!   previous secret. `wafi-gateway origin verify` and [`verify`] check one.
//! - `static`: the secret itself in the header, for origins that can only
//!   compare a header to a value (nginx: `if ($http_x_wafi_origin != ...)`).
//!
//! A client's own value for the header never reaches the upstream: WaFi's
//! replaces it.

use std::path::PathBuf;

use aws_lc_rs::hmac;
use axum::http::{HeaderName, HeaderValue};
use serde::Deserialize;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OriginMode {
    #[default]
    Hmac,
    Static,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OriginAuthConfig {
    #[serde(default)]
    pub mode: OriginMode,
    /// The shared secret (32 characters or more).
    pub secret_file: PathBuf,
    #[serde(default = "default_header")]
    pub header: String,
}

fn default_header() -> String {
    "x-wafi-origin".into()
}

/// A site's origin proof, ready to sign.
pub struct OriginAuth {
    mode: OriginMode,
    secret: String,
    key: hmac::Key,
    pub header: HeaderName,
}

impl OriginAuth {
    pub fn new(config: &OriginAuthConfig) -> anyhow::Result<Self> {
        let secret = wafi_common::util::read_secret(&config.secret_file)?;
        anyhow::ensure!(
            secret.len() >= 32,
            "origin_auth: the secret in {} needs 32 characters or more",
            config.secret_file.display()
        );
        Ok(Self {
            mode: config.mode,
            key: hmac::Key::new(hmac::HMAC_SHA256, secret.as_bytes()),
            secret,
            header: HeaderName::try_from(config.header.to_ascii_lowercase())?,
        })
    }

    /// The header's value for a request to the upstream.
    pub fn value(&self, method: &str, host: &str, path: &str, now: u64) -> HeaderValue {
        let text = match self.mode {
            OriginMode::Static => self.secret.clone(),
            OriginMode::Hmac => format!(
                "t={now},sig={}",
                sign_with(&self.key, now, method, host, path)
            ),
        };
        HeaderValue::from_str(&text).unwrap_or_else(|_| HeaderValue::from_static("invalid"))
    }
}

fn sign_with(key: &hmac::Key, t: u64, method: &str, host: &str, path: &str) -> String {
    let message = format!(
        "{t}|{}|{}|{path}",
        method.to_ascii_uppercase(),
        host.to_ascii_lowercase()
    );
    wafi_common::hex::encode(hmac::sign(key, message.as_bytes()).as_ref())
}

/// The signature for a request (`HMAC-SHA256(secret, "t|METHOD|host|path")`).
pub fn signature(secret: &str, t: u64, method: &str, host: &str, path: &str) -> String {
    sign_with(
        &hmac::Key::new(hmac::HMAC_SHA256, secret.as_bytes()),
        t,
        method,
        host,
        path,
    )
}

/// Whether a header value proves the request came through WaFi: signed
/// with one of `secrets`, `max_age` seconds old at most (either way).
pub fn verify(
    secrets: &[&str],
    value: &str,
    method: &str,
    host: &str,
    path: &str,
    now: u64,
    max_age: u64,
) -> bool {
    let mut t = None;
    let mut sig = None;
    for part in value.split(',') {
        match part.trim().split_once('=') {
            Some(("t", v)) => t = v.parse::<u64>().ok(),
            Some(("sig", v)) => sig = Some(v),
            _ => {}
        }
    }
    let (Some(t), Some(sig)) = (t, sig) else {
        return false;
    };
    if t.abs_diff(now) > max_age {
        return false;
    }
    secrets.iter().any(|secret| {
        let expected = signature(secret, t, method, host, path);
        aws_lc_rs::constant_time::verify_slices_are_equal(expected.as_bytes(), sig.as_bytes())
            .is_ok()
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECRET: &str = "0123456789abcdef0123456789abcdef";

    #[test]
    fn test_vector() {
        // Computed independently (Python's hmac); docs/origin-lockdown.md
        // gives it for implementations in other languages. Method and host
        // are normalized (upper, lower case).
        const EXPECTED: &str = "73bff22c02a15c438c01cf75559fec1c71794c957ec8c238e45eb3f378a72d00";
        assert_eq!(
            signature(
                SECRET,
                1_700_000_000,
                "GET",
                "shop.example.com",
                "/cart?id=7"
            ),
            EXPECTED
        );
        assert_eq!(
            signature(
                SECRET,
                1_700_000_000,
                "get",
                "SHOP.example.com",
                "/cart?id=7"
            ),
            EXPECTED
        );
    }

    #[test]
    fn signatures_verify_within_their_age() {
        let value = format!(
            "t=1000,sig={}",
            signature(SECRET, 1000, "POST", "api.test", "/v1/orders")
        );
        assert!(verify(
            &[SECRET],
            &value,
            "POST",
            "api.test",
            "/v1/orders",
            1010,
            300
        ));
        // Another request, too old, another secret, garbage.
        assert!(!verify(
            &[SECRET],
            &value,
            "POST",
            "api.test",
            "/v1/orders?x=1",
            1010,
            300
        ));
        assert!(!verify(
            &[SECRET],
            &value,
            "GET",
            "api.test",
            "/v1/orders",
            1010,
            300
        ));
        assert!(!verify(
            &[SECRET],
            &value,
            "POST",
            "api.test",
            "/v1/orders",
            2000,
            300
        ));
        assert!(!verify(
            &["another-secret-another-secret-xx"],
            &value,
            "POST",
            "api.test",
            "/v1/orders",
            1010,
            300
        ));
        assert!(!verify(
            &[SECRET],
            "t=1000",
            "POST",
            "api.test",
            "/v1/orders",
            1010,
            300
        ));
        // During a rotation: either secret.
        assert!(verify(
            &["new-secret-new-secret-new-secret!", SECRET],
            &value,
            "POST",
            "api.test",
            "/v1/orders",
            1010,
            300
        ));
    }
}
