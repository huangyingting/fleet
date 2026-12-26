//! Authentication configuration: top-level `keys_file`, `auth_lockout`,
//! `[entra]` and `[[oauth]]`, and per site `[sites.auth]`.

use std::collections::{BTreeMap, HashSet};
use std::path::PathBuf;

use anyhow::ensure;
use serde::Deserialize;

/// The top-level keys this module owns in the gateway configuration.
pub const CONFIG_KEYS: &[&str] = &["keys_file", "auth_lockout", "entra", "oauth", "admin_auth"];

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthConfig {
    /// API keys (`wafi-gateway keys`); reloaded when the file changes.
    pub keys_file: Option<PathBuf>,
    #[serde(default)]
    pub auth_lockout: AuthLockout,
    /// Microsoft Entra ID bearer tokens (a preset of `[[oauth]]`).
    pub entra: Option<Entra>,
    /// OAuth 2.0 / OpenID Connect providers whose bearer tokens are
    /// accepted, next to API keys.
    #[serde(default)]
    pub oauth: Vec<OAuth>,
    /// Operators of the admin API and console, signed in with an identity
    /// provider.
    pub admin_auth: Option<crate::admin::AdminAuthConfig>,
}

/// `[sites.auth]`: authentication on a proxy or static site. LLM sites
/// always authenticate, with every method.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SiteAuth {
    /// Accept API keys from `keys_file`.
    #[serde(default = "default_true")]
    pub api_keys: bool,
    /// OAuth providers accepted (`[[oauth]]` names, `entra`); all when
    /// absent, none when empty.
    pub oauth: Option<Vec<String>>,
    /// Paths that need no authentication (and their subpaths), compared
    /// normalized.
    #[serde(default)]
    pub exclude_paths: Vec<String>,
    /// Name the caller to upstreams in `X-WaFi-Principal` and
    /// `X-WaFi-Principal-Name`.
    #[serde(default = "default_true")]
    pub identity_headers: bool,
    /// Pass a verified OAuth token on to the upstream (which checks it
    /// again). Off by default, as Envoy's `jwt_authn` and Istio: the
    /// upstream learns the caller from the identity headers. WaFi API keys
    /// are never passed on.
    #[serde(default)]
    pub forward_token: bool,
}

fn default_true() -> bool {
    true
}

/// Validate an OAuth/OIDC/admin URL: must parse via WHATWG `Url`, have no
/// userinfo or port 0, never target forbidden cloud-metadata/internal hosts
/// or forbidden backend IPs, and use `https://` (or `http://` strictly on
/// exact loopback `localhost` / `127.0.0.0/8` / `::1`).
pub(crate) fn validate_auth_url(raw: &str, label: &str) -> anyhow::Result<wafi_http::url::Url> {
    let parsed =
        wafi_http::url::Url::parse(raw).map_err(|e| anyhow::anyhow!("{label} is invalid: {e}"))?;
    ensure!(
        parsed.username().is_empty() && parsed.password().is_none(),
        "{label} must not contain userinfo"
    );
    ensure!(parsed.port() != Some(0), "{label} has invalid port 0");
    let is_loopback = match parsed.host() {
        wafi_http::url::Host::Domain(d) => {
            ensure!(
                !wafi_core::is_forbidden_metadata_host(d),
                "{label} cannot target metadata host {d}"
            );
            d == "localhost"
        }
        wafi_http::url::Host::Ipv4(v4) => {
            ensure!(
                !wafi_core::is_forbidden_backend_ip(std::net::IpAddr::V4(*v4)),
                "{label} cannot target forbidden IP {v4}"
            );
            v4.is_loopback()
        }
        wafi_http::url::Host::Ipv6(v6) => {
            ensure!(
                !wafi_core::is_forbidden_backend_ip(std::net::IpAddr::V6(*v6)),
                "{label} cannot target forbidden IP {v6}"
            );
            v6.is_loopback()
        }
    };
    ensure!(
        parsed.scheme() == "https" || (parsed.scheme() == "http" && is_loopback),
        "{label} must be https (or http on loopback)"
    );
    Ok(parsed)
}

impl AuthConfig {
    pub fn validate(&self) -> anyhow::Result<()> {
        if let Some(entra) = &self.entra {
            ensure!(!entra.tenants.is_empty(), "entra.tenants must not be empty");
            ensure!(
                !entra.audiences.is_empty(),
                "entra.audiences must not be empty"
            );
            validate_auth_url(&entra.jwks_url, "entra.jwks_url")?;
        }
        let mut names: HashSet<&str> = HashSet::new();
        if self.entra.is_some() {
            names.insert("entra");
        }
        for o in &self.oauth {
            ensure!(
                !o.name.is_empty()
                    && o.name
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_'),
                "oauth.name {:?}: letters, digits, - and _ only",
                o.name
            );
            ensure!(
                names.insert(&o.name),
                "oauth provider {} is defined twice (entra is taken by [entra])",
                o.name
            );
            ensure!(
                o.issuer.is_some() || o.introspection.is_some(),
                "oauth {}: set issuer (JWT access tokens) or introspection (opaque tokens)",
                o.name
            );
            ensure!(
                o.jwks_url.is_none() || o.issuer.is_some(),
                "oauth {}: jwks_url needs issuer",
                o.name
            );
            // Without an audience or scope, tokens the provider issued for
            // any other application would be accepted.
            ensure!(
                !o.audiences.is_empty() || !o.required_scopes.is_empty(),
                "oauth {}: set audiences or required_scopes",
                o.name
            );
            for url in o
                .issuer
                .iter()
                .chain(&o.jwks_url)
                .chain(o.introspection.as_ref().map(|i| &i.url))
            {
                validate_auth_url(url, &format!("oauth {} url", o.name))?;
            }
        }
        if let Some(admin) = &self.admin_auth {
            admin.validate()?;
        }
        Ok(())
    }

    /// Provider names (`entra` included).
    pub fn provider_names(&self) -> Vec<&str> {
        self.entra
            .iter()
            .map(|_| "entra")
            .chain(self.oauth.iter().map(|o| o.name.as_str()))
            .collect()
    }
}

impl SiteAuth {
    pub fn validate(&self, auth: &AuthConfig, site: &str) -> anyhow::Result<()> {
        let providers = auth.provider_names();
        for name in self.oauth.iter().flatten() {
            ensure!(
                providers.contains(&name.as_str()),
                "site {site}: auth.oauth names unknown provider {name}"
            );
        }
        let any_oauth = self
            .oauth
            .as_ref()
            .map_or(!providers.is_empty(), |o| !o.is_empty());
        ensure!(
            (self.api_keys && auth.keys_file.is_some()) || any_oauth,
            "site {site}: auth accepts no credentials (set keys_file, or [[oauth]] providers)"
        );
        for path in &self.exclude_paths {
            ensure!(
                path.starts_with('/') && !path.trim_end_matches('/').is_empty(),
                "site {site}: auth.exclude_paths: {path} must be a path below /"
            );
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Entra {
    /// Tenant IDs whose tokens are accepted.
    pub tenants: Vec<String>,
    /// Accepted `aud` values. Include https://cognitiveservices.azure.com to
    /// accept the tokens Azure OpenAI SDKs request.
    pub audiences: Vec<String>,
    /// When set, the token's `roles` must contain at least one of these.
    #[serde(default)]
    pub required_roles: Vec<String>,
    /// When set, only these object IDs (users, service principals) are allowed.
    #[serde(default)]
    pub allowed_object_ids: Vec<String>,
    /// Models Entra principals may use; all when absent.
    pub models: Option<Vec<String>>,
    #[serde(default = "default_rpm")]
    pub rpm: u32,
    #[serde(default = "default_tpm")]
    pub tpm: u64,
    #[serde(default = "default_principal_concurrency")]
    pub max_concurrency: u32,
    #[serde(default = "default_jwks_url")]
    pub jwks_url: String,
}

/// An OAuth 2.0 / OpenID Connect provider (Okta, Auth0, Keycloak, Amazon
/// Cognito, Google, Authing, ...). JWT access tokens are verified with the
/// provider's published keys; opaque tokens with its introspection endpoint.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OAuth {
    /// Names the provider in principal IDs (`name:subject`), logs and
    /// metrics.
    pub name: String,
    /// The `iss` of its JWT access tokens. Signing keys are found by OpenID
    /// Connect discovery under it, unless `jwks_url` is set.
    pub issuer: Option<String>,
    pub jwks_url: Option<String>,
    /// For opaque (non-JWT) access tokens.
    pub introspection: Option<Introspection>,
    /// Accepted `aud` values (any of them).
    #[serde(default)]
    pub audiences: Vec<String>,
    /// The claim naming the caller (dotted paths reach nested claims).
    #[serde(default = "default_subject_claim")]
    pub subject_claim: String,
    /// Claims tried, in order, for the name shown in logs.
    #[serde(default = "default_name_claims")]
    pub name_claims: Vec<String>,
    /// Scopes the token must all carry (`scope` or `scp`).
    #[serde(default)]
    pub required_scopes: Vec<String>,
    /// When set, the roles claim must contain at least one of these.
    #[serde(default)]
    pub required_roles: Vec<String>,
    /// Where roles are: `roles`, or e.g. `realm_access.roles` (Keycloak),
    /// `groups`, `cognito:groups`.
    #[serde(default = "default_roles_claim")]
    pub roles_claim: String,
    /// When set, only these subjects are allowed.
    #[serde(default)]
    pub allowed_subjects: Vec<String>,
    /// Claims that must have one of the listed values (e.g. a tenant or
    /// organisation ID).
    #[serde(default)]
    pub required_claims: BTreeMap<String, Vec<String>>,
    /// Models this provider's callers may use; all when absent.
    pub models: Option<Vec<String>>,
    /// Limits per caller.
    #[serde(default = "default_rpm")]
    pub rpm: u32,
    #[serde(default = "default_tpm")]
    pub tpm: u64,
    #[serde(default = "default_principal_concurrency")]
    pub max_concurrency: u32,
}

/// RFC 7662 token introspection, authenticated with client_secret_basic.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Introspection {
    pub url: String,
    pub client_id: String,
    pub client_secret_file: PathBuf,
    /// How long an active token's answer is reused (never past its expiry).
    #[serde(default = "default_introspection_cache")]
    pub cache_secs: u64,
}

/// Temporarily block client IPs that repeatedly fail authentication.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct AuthLockout {
    pub max_failures: u32,
    pub window_secs: u64,
    pub block_secs: u64,
}

impl Default for AuthLockout {
    fn default() -> Self {
        Self {
            max_failures: 20,
            window_secs: 60,
            block_secs: 600,
        }
    }
}

fn default_subject_claim() -> String {
    "sub".into()
}

fn default_name_claims() -> Vec<String> {
    [
        "preferred_username",
        "email",
        "upn",
        "username",
        "client_id",
        "azp",
    ]
    .map(String::from)
    .to_vec()
}

fn default_roles_claim() -> String {
    "roles".into()
}

fn default_introspection_cache() -> u64 {
    60
}

fn default_rpm() -> u32 {
    600
}

fn default_tpm() -> u64 {
    1_000_000
}

fn default_principal_concurrency() -> u32 {
    32
}

fn default_jwks_url() -> String {
    "https://login.microsoftonline.com/common/discovery/v2.0/keys".into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn oauth_providers_are_checked() {
        let check = |text: &str| {
            let auth: AuthConfig = toml::from_str(text).unwrap();
            auth.validate().map_err(|e| e.to_string())
        };
        let ok = "[[oauth]]\nname = \"okta\"\nissuer = \"https://example.okta.com\"\naudiences = [\"api://wafi\"]\n";
        assert_eq!(check(ok), Ok(()));
        assert!(
            check(&ok.replace("audiences = [\"api://wafi\"]", ""))
                .unwrap_err()
                .contains("audiences or required_scopes")
        );
        assert!(
            check(&ok.replace("https://example", "http://example"))
                .unwrap_err()
                .contains("https")
        );
        assert!(check(&format!("{ok}{ok}")).unwrap_err().contains("twice"));
        assert!(
            check("[[oauth]]\nname = \"x\"\naudiences = [\"a\"]\n")
                .unwrap_err()
                .contains("issuer")
        );
        let entra = "[entra]\ntenants = [\"t\"]\naudiences = [\"a\"]\n";
        assert!(
            check(&format!("{entra}{}", ok.replace("okta", "entra")))
                .unwrap_err()
                .contains("twice")
        );
    }

    #[test]
    fn site_auth_is_checked() {
        let auth: AuthConfig = toml::from_str(
            "keys_file = \"/k\"\n[[oauth]]\nname = \"okta\"\nissuer = \"https://o\"\naudiences = [\"a\"]\n",
        )
        .unwrap();
        let site = |text: &str| -> Result<(), String> {
            let s: SiteAuth = toml::from_str(text).unwrap();
            s.validate(&auth, "app").map_err(|e| e.to_string())
        };
        assert_eq!(site(""), Ok(()));
        assert_eq!(site("oauth = [\"okta\"]"), Ok(()));
        assert!(
            site("oauth = [\"nope\"]")
                .unwrap_err()
                .contains("unknown provider")
        );
        assert!(
            site("api_keys = false\noauth = []")
                .unwrap_err()
                .contains("accepts no credentials")
        );
        assert!(
            site("exclude_paths = [\"/\"]")
                .unwrap_err()
                .contains("below /")
        );
    }

    #[test]
    fn auth_urls_reject_ssrf_userinfo_and_localhost_prefix_confusion() {
        assert!(validate_auth_url("https://idp.example.com/jwks", "jwks_url").is_ok());
        assert!(validate_auth_url("http://127.0.0.1:8080/jwks", "jwks_url").is_ok());
        assert!(validate_auth_url("http://localhost:8080/jwks", "jwks_url").is_ok());
        for bad in [
            "http://localhost.evil.com/jwks",
            "http://127.0.0.1.evil.com/jwks",
            "https://169.254.169.254/latest/meta-data/",
            "https://metadata.google.internal/jwks",
            "https://user:pass@idp.example.com/jwks",
            "https://idp.example.com:0/jwks",
            "http://idp.example.com/jwks",
        ] {
            assert!(
                validate_auth_url(bad, "jwks_url").is_err(),
                "expected auth URL rejection: {bad}"
            );
        }

        let bad_admin: AuthConfig =
            toml::from_str("[admin_auth]\nentra_tenant = \"../evil\"\nclient_id = \"c\"\n")
                .unwrap();
        assert!(bad_admin.validate().is_err());

        let bad_entra_jwks: AuthConfig = toml::from_str(
            "[entra]\ntenants = [\"t\"]\naudiences = [\"a\"]\njwks_url = \"http://169.254.169.254/keys\"\n",
        )
        .unwrap();
        assert!(bad_entra_jwks.validate().is_err());
    }
}
