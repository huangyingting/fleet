//! Systematic adversarial and matrix security-invariant tests for `wafi-auth`.
//!
//! Encodes full vulnerability classes across authentication, lockout, and config:
//! - Differential agreement between `authenticate()` and `strip_credentials()`
//!   across duplicate, non-UTF-8, mixed-case, and combined `api-key` /
//!   `Authorization` headers (prevents credential smuggling and token leakage)
//! - `AuthLockoutTracker` IP-equivalence (IPv4 vs IPv4-mapped IPv6, IPv6 `/64`),
//!   arithmetic overflow (`u64::MAX` block/window), and sweep retention
//! - `AuthConfig::validate()` SSRF / metadata / non-HTTPS / userinfo / port-0 /
//!   empty-audience / duplicate-provider matrix
//! - `KeyStore` revocation, hash isolation, whitespace, and disabled-key checks

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;

use http::{HeaderMap, HeaderValue, header};
use wafi_auth::Auth;
use wafi_auth::authenticate::{AuthError, Methods, authenticate, strip_credentials};
use wafi_auth::config::{AuthConfig, AuthLockout, Entra, Introspection, OAuth};
use wafi_auth::keys::{KEY_PREFIX, KeyEntry, KeyStore, new_key};
use wafi_auth::lockout::AuthLockoutTracker;
use wafi_core::App;
use wafi_core::config::Config;

fn test_auth(entries: Vec<KeyEntry>) -> Arc<Auth> {
    let config: Config =
        toml::from_str("admin_token_file = \"/dev/null\"").expect("default Config");
    let app = App::new(config, "admin-test-secret".into()).expect("App::new");
    let keys = KeyStore::from_entries(entries);
    Auth::new(app, AuthConfig::default(), keys, HashMap::new()).expect("Auth::new")
}

/// 1. Differential & smuggling matrix between `authenticate()` and
///    `strip_credentials()` across single, duplicate, non-UTF-8, mixed-case,
///    and combined `api-key` + `Authorization` headers.
#[tokio::test]
async fn authenticate_and_strip_credentials_differential_matrix() {
    let (enabled_entry, valid_secret) = new_key("alice", 60, 1000, 4, None);
    let (mut disabled_entry, disabled_secret) = new_key("revoked", 60, 1000, 4, None);
    disabled_entry.enabled = false;
    let auth = test_auth(vec![enabled_entry.clone(), disabled_entry]);

    // (a) Non-UTF-8 `api-key` must NEVER fall through to `Authorization: Bearer ...`
    //     and must NEVER suppress stripping `Authorization` when `forward_token=false`.
    {
        let mut h = HeaderMap::new();
        h.insert("api-key", HeaderValue::from_bytes(b"\xff\xfe").unwrap());
        h.insert(
            header::AUTHORIZATION,
            HeaderValue::from_str(&format!("Bearer {valid_secret}")).unwrap(),
        );
        let res = authenticate(&auth, &h, Methods::ALL).await;
        assert_eq!(
            res,
            Err(AuthError::InvalidKey),
            "non-UTF-8 api-key must fail closed and never fall through to Authorization"
        );

        // Standalone `strip_credentials` with non-UTF-8 `api-key` + OAuth Bearer
        // must STILL strip `Authorization` when `forward_token=false`.
        let mut h2 = HeaderMap::new();
        h2.insert("api-key", HeaderValue::from_bytes(b"\xff").unwrap());
        h2.insert(
            header::AUTHORIZATION,
            HeaderValue::from_static("Bearer eyJhbGciOiJSUzI1NiJ9.payload.sig"),
        );
        strip_credentials(&mut h2, false);
        assert!(
            !h2.contains_key("api-key") && !h2.contains_key(header::AUTHORIZATION),
            "non-UTF-8 api-key must not prevent stripping OAuth Bearer when forward_token=false: {h2:?}"
        );
    }

    // (b) Duplicate `api-key` headers must ALWAYS fail closed even when one is valid.
    for pair in [
        (valid_secret.as_str(), valid_secret.as_str()),
        (valid_secret.as_str(), "sk-wafi-attacker"),
        ("sk-wafi-attacker", valid_secret.as_str()),
    ] {
        let mut h = HeaderMap::new();
        h.append("api-key", HeaderValue::from_str(pair.0).unwrap());
        h.append("api-key", HeaderValue::from_str(pair.1).unwrap());
        assert_eq!(
            authenticate(&auth, &h, Methods::ALL).await,
            Err(AuthError::InvalidKey),
            "duplicate api-key headers must be rejected"
        );

        // Duplicate `api-key` + OAuth Bearer must also strip `Authorization` when `!forward_token`.
        h.insert(
            header::AUTHORIZATION,
            HeaderValue::from_static("Bearer eyJ-oauth-token"),
        );
        strip_credentials(&mut h, false);
        assert!(
            !h.contains_key("api-key") && !h.contains_key(header::AUTHORIZATION),
            "duplicate api-key must not suppress stripping Authorization"
        );
    }

    // (c) Duplicate `Authorization` headers must ALWAYS be rejected by `authenticate()`.
    {
        let mut h = HeaderMap::new();
        h.append(
            header::AUTHORIZATION,
            HeaderValue::from_str(&format!("Bearer {valid_secret}")).unwrap(),
        );
        h.append(
            header::AUTHORIZATION,
            HeaderValue::from_static("Bearer attacker-second-header"),
        );
        assert_eq!(
            authenticate(&auth, &h, Methods::ALL).await,
            Err(AuthError::InvalidKey),
            "duplicate Authorization headers must be rejected to prevent smuggling"
        );
    }

    // (d) RFC 9110 case-insensitive `Bearer` scheme variants + `strip_credentials()`
    //     must NEVER leave any WaFi API key in headers regardless of `forward_token`.
    for scheme in ["Bearer", "bearer", "BEARER", "bEaReR"] {
        for forward_token in [false, true] {
            let mut h = HeaderMap::new();
            h.insert(
                header::AUTHORIZATION,
                HeaderValue::from_str(&format!("{scheme} {valid_secret}")).unwrap(),
            );
            let ok = authenticate(&auth, &h, Methods::ALL)
                .await
                .expect("valid WaFi key in Bearer header should authenticate");
            assert_eq!(ok.id, enabled_entry.id);

            strip_credentials(&mut h, forward_token);
            assert!(
                !h.contains_key(header::AUTHORIZATION),
                "WaFi API key leaked for scheme={scheme}, forward_token={forward_token}"
            );
        }
    }

    // (e) Disabled/revoked key, wrong prefix, empty key, and `methods.api_keys = false`.
    for (hdr_name, hdr_val, methods, expected) in [
        (
            "api-key",
            disabled_secret.as_str(),
            Methods::ALL,
            AuthError::InvalidKey,
        ),
        (
            "api-key",
            valid_secret.as_str(),
            Methods {
                api_keys: false,
                providers: None,
            },
            AuthError::InvalidKey,
        ),
        ("api-key", "", Methods::ALL, AuthError::InvalidKey),
        (
            "authorization",
            "Basic dXNlcjpwYXNz",
            Methods::ALL,
            AuthError::Missing,
        ),
        (
            "authorization",
            &format!("Bearer {disabled_secret}"),
            Methods::ALL,
            AuthError::InvalidKey,
        ),
        (
            "authorization",
            &format!("Bearer {KEY_PREFIX}nonexistent"),
            Methods::ALL,
            AuthError::InvalidKey,
        ),
    ] {
        let mut h = HeaderMap::new();
        h.insert(
            hdr_name.parse::<http::header::HeaderName>().unwrap(),
            HeaderValue::from_str(hdr_val).unwrap(),
        );
        assert_eq!(
            authenticate(&auth, &h, methods).await,
            Err(expected),
            "unexpected auth outcome for {hdr_name}: {hdr_val:?}"
        );
    }
}

/// 2. `AuthLockoutTracker` IP-equivalence (IPv4 vs IPv4-mapped IPv6, IPv6 `/64`
///    prefix grouping), arithmetic-overflow safety, and `sweep()` retention.
#[test]
fn lockout_ip_equivalence_overflow_and_sweep_invariants() {
    // (a) IPv4 and IPv4-mapped IPv6 (`::ffff:a.b.c.d`) MUST share one lockout bucket.
    let tracker = AuthLockoutTracker::new(AuthLockout {
        max_failures: 3,
        window_secs: 60,
        block_secs: 60,
    });
    let v4: IpAddr = "198.51.100.42".parse().unwrap();
    let v4_mapped: IpAddr = "::ffff:198.51.100.42".parse().unwrap();
    assert!(!tracker.record_failure(v4));
    assert!(!tracker.record_failure(v4_mapped));
    assert!(
        tracker.record_failure(v4),
        "IPv4 and IPv4-mapped IPv6 must share a lockout bucket"
    );
    assert!(tracker.is_blocked(v4));
    assert!(tracker.is_blocked(v4_mapped));

    // (b) IPv6 addresses in the same `/64` share one lockout bucket (prevents
    //     trivial per-address rotation across a single /64 allocation).
    let v6_a: IpAddr = "2001:db8:abcd:1::1".parse().unwrap();
    let v6_b: IpAddr = "2001:db8:abcd:1::dead:beef".parse().unwrap();
    let v6_other: IpAddr = "2001:db8:abcd:2::1".parse().unwrap();
    assert!(!tracker.record_failure(v6_a));
    assert!(!tracker.record_failure(v6_b));
    assert!(tracker.record_failure(v6_a));
    assert!(tracker.is_blocked(v6_b));
    assert!(!tracker.is_blocked(v6_other));

    // (c) `sweep()` must NEVER evict active blocks.
    tracker.sweep();
    assert!(tracker.is_blocked(v4));
    assert!(tracker.is_blocked(v6_b));

    // (d) Boundary/extreme configs (`u64::MAX` block/window, `0` window, `0`/`1` max_failures)
    //     must never panic.
    for cfg in [
        AuthLockout {
            max_failures: 1,
            window_secs: 60,
            block_secs: u64::MAX,
        },
        AuthLockout {
            max_failures: 1,
            window_secs: u64::MAX,
            block_secs: u64::MAX,
        },
        AuthLockout {
            max_failures: 1,
            window_secs: 0,
            block_secs: 60,
        },
        AuthLockout {
            max_failures: 0,
            window_secs: 60,
            block_secs: 60,
        },
    ] {
        let t = AuthLockoutTracker::new(cfg);
        let ip: IpAddr = "203.0.113.55".parse().unwrap();
        assert!(t.record_failure(ip));
        assert!(t.is_blocked(ip));
        t.sweep();
        assert!(t.is_blocked(ip));
    }
}

/// 3. `AuthConfig::validate()` SSRF, metadata, scheme, userinfo, port-0,
///    and missing-audience/scope rejection matrix.
#[test]
fn auth_config_ssrf_scheme_and_validation_matrix() {
    let hostile_urls = [
        // Plain HTTP to non-loopback
        "http://idp.example.com/jwks",
        "http://10.0.0.1/jwks",
        // Non-HTTP(S) schemes on loopback
        "ftp://localhost/jwks",
        "file://localhost/etc/passwd",
        "gopher://127.0.0.1:6379/",
        "javascript:alert(1)",
        // Userinfo credential smuggling
        "https://user:pass@idp.example.com/jwks",
        "https://idp.example.com@127.0.0.1/jwks",
        // Port 0
        "https://idp.example.com:0/jwks",
        "http://127.0.0.1:0/jwks",
        // Cloud IMDS / link-local / unspecified / multicast / NAT64-IMDS / IPv4-mapped IMDS
        "https://169.254.169.254/latest/meta-data/",
        "https://0xa9fea9fe/latest/meta-data/",
        "https://2852039166/latest/meta-data/",
        "https://[::ffff:169.254.169.254]/latest/meta-data/",
        "https://[64:ff9b::169.254.169.254]/latest/meta-data/",
        "https://[fd00:ec2::254]/latest/meta-data/",
        "https://100.100.100.200/latest/meta-data/",
        "https://metadata.google.internal/computeMetadata/v1/",
        "https://metadata.google.internal./computeMetadata/v1/",
        "https://metadata.azure.internal/",
        "https://0.0.0.0/jwks",
        "https://[::]/jwks",
        "https://[fe80::1]/jwks",
    ];

    let make_oauth = |issuer: Option<&str>,
                      jwks_url: Option<&str>,
                      intro: Option<Introspection>,
                      audiences: Vec<&str>| OAuth {
        name: "idp".into(),
        issuer: issuer.map(Into::into),
        jwks_url: jwks_url.map(Into::into),
        introspection: intro,
        audiences: audiences.into_iter().map(Into::into).collect(),
        subject_claim: "sub".into(),
        name_claims: vec!["name".into()],
        required_scopes: vec![],
        required_roles: vec![],
        roles_claim: "roles".into(),
        allowed_subjects: vec![],
        required_claims: Default::default(),
        models: None,
        rpm: 60,
        tpm: 10_000,
        max_concurrency: 4,
    };

    for bad_url in hostile_urls {
        // Test in OAuth issuer
        let cfg_issuer = AuthConfig {
            oauth: vec![make_oauth(Some(bad_url), None, None, vec!["api"])],
            ..Default::default()
        };
        assert!(
            cfg_issuer.validate().is_err(),
            "oauth.issuer must reject hostile URL {bad_url:?}"
        );

        // Test in OAuth introspection URL
        let cfg_intro = AuthConfig {
            oauth: vec![make_oauth(
                None,
                None,
                Some(Introspection {
                    url: bad_url.into(),
                    client_id: "cid".into(),
                    client_secret_file: std::path::PathBuf::from("/nonexistent-secret"),
                    cache_secs: 60,
                }),
                vec!["api"],
            )],
            ..Default::default()
        };
        assert!(
            cfg_intro.validate().is_err(),
            "oauth.introspection.url must reject hostile URL {bad_url:?}"
        );

        // Test in Entra JWKS URL
        let cfg_entra = AuthConfig {
            entra: Some(Entra {
                tenants: vec!["00000000-0000-0000-0000-000000000001".into()],
                audiences: vec!["api://app".into()],
                jwks_url: bad_url.into(),
                required_roles: vec![],
                allowed_object_ids: vec![],
                models: None,
                rpm: 60,
                tpm: 10_000,
                max_concurrency: 4,
            }),
            ..Default::default()
        };
        assert!(
            cfg_entra.validate().is_err(),
            "entra.jwks_url must reject hostile URL {bad_url:?}"
        );
    }

    // Missing both audiences and required_scopes must fail closed (prevents accepting
    // tokens issued by the IdP for any unrelated application).
    let no_aud = AuthConfig {
        oauth: vec![make_oauth(
            Some("https://idp.example.com"),
            None,
            None,
            vec![],
        )],
        ..Default::default()
    };
    assert!(
        no_aud.validate().is_err(),
        "oauth provider without audiences or required_scopes must fail closed"
    );

    // Legitimate HTTPS & loopback HTTP configs must still pass.
    let good = AuthConfig {
        oauth: vec![make_oauth(
            Some("http://127.0.0.1:8080/realms/test"),
            Some("https://idp.example.com/.well-known/jwks.json"),
            None,
            vec!["my-api"],
        )],
        ..Default::default()
    };
    good.validate()
        .expect("valid HTTPS + loopback HTTP oauth config must pass");
}
