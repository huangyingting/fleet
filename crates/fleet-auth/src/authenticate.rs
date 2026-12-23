//! Who is calling: Fleet API keys (`Authorization: Bearer` or the
//! Azure-style `api-key` header) and OAuth bearer tokens (`[[oauth]]`
//! providers and the `[entra]` preset).

use std::sync::Arc;

use axum::http::{HeaderMap, header};

use crate::Auth;
use crate::keys::{KEY_PREFIX, KeyEntry};
use crate::oauth::{Principal, TokenError};

#[derive(Debug, PartialEq, Eq)]
pub enum AuthError {
    Missing,
    InvalidKey,
    InvalidToken(TokenError),
    /// The token could not be checked (introspection endpoint down).
    Unavailable,
}

/// The credentials a site accepts.
#[derive(Clone, Copy)]
pub struct Methods<'a> {
    pub api_keys: bool,
    /// OAuth providers by name; all when None.
    pub providers: Option<&'a [String]>,
}

impl Methods<'_> {
    pub const ALL: Methods<'static> = Methods {
        api_keys: true,
        providers: None,
    };

    fn allows_provider(&self, name: &str) -> bool {
        self.providers
            .is_none_or(|list| list.iter().any(|p| p == name))
    }
}

/// Quotas and model access of an OAuth principal come from its provider.
fn principal_entry(auth: &Auth, principal: &Principal) -> Arc<KeyEntry> {
    if let Some(entry) = auth.principals.get(&principal.id) {
        return entry.clone();
    }
    let oauth = auth.oauth.as_ref().expect("oauth configured");
    let provider = oauth
        .provider(&principal.provider)
        .expect("principal of a configured provider");
    let entry = Arc::new(KeyEntry {
        id: principal.id.clone(),
        name: principal.name.clone(),
        hash: String::new(),
        enabled: true,
        models: provider.models.clone(),
        rpm: provider.rpm,
        tpm: provider.tpm,
        max_concurrency: provider.max_concurrency,
        created_at: fleet_common::util::unix_now(),
    });
    auth.principals.insert(principal.id.clone(), entry.clone());
    entry
}

pub async fn authenticate(
    auth: &Auth,
    headers: &HeaderMap,
    methods: Methods<'_>,
) -> Result<Arc<KeyEntry>, AuthError> {
    if let Some(key) = headers.get("api-key").and_then(|v| v.to_str().ok()) {
        if !methods.api_keys {
            return Err(AuthError::InvalidKey);
        }
        return auth
            .keys
            .authenticate(key.trim())
            .ok_or(AuthError::InvalidKey);
    }
    let token = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| {
            v.strip_prefix("Bearer ")
                .or_else(|| v.strip_prefix("bearer "))
        })
        .map(str::trim)
        .ok_or(AuthError::Missing)?;
    // Fleet keys are recognisable by their prefix; any other bearer token
    // belongs to an OAuth provider.
    if token.starts_with(KEY_PREFIX) {
        if !methods.api_keys {
            return Err(AuthError::InvalidKey);
        }
        return auth.keys.authenticate(token).ok_or(AuthError::InvalidKey);
    }
    let Some(oauth) = &auth.oauth else {
        return Err(AuthError::InvalidKey);
    };
    if methods.providers.is_some_and(|p| p.is_empty()) {
        return Err(AuthError::InvalidKey);
    }
    match oauth.validate(token).await {
        Ok(principal) if methods.allows_provider(&principal.provider) => {
            Ok(principal_entry(auth, &principal))
        }
        // A provider this site does not accept: as unknown.
        Ok(_) => Err(AuthError::InvalidToken(TokenError::Issuer)),
        Err(TokenError::Unavailable) => Err(AuthError::Unavailable),
        Err(e) => Err(AuthError::InvalidToken(e)),
    }
}
