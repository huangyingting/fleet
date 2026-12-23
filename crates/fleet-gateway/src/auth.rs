//! Caller identity for LLM requests: Fleet API keys (`Authorization: Bearer`
//! or Azure-style `api-key` header) and OAuth bearer tokens (`[[oauth]]`
//! providers and the `[entra]` preset).

use std::sync::Arc;

use axum::http::{HeaderMap, header};

use crate::App;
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

/// Quotas and model access of an OAuth principal come from its provider.
fn principal_entry(app: &App, principal: &Principal) -> Arc<KeyEntry> {
    if let Some(entry) = app.principals.get(&principal.id) {
        return entry.clone();
    }
    let oauth = app.oauth.as_ref().expect("oauth configured");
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
    app.principals.insert(principal.id.clone(), entry.clone());
    entry
}

pub async fn authenticate(app: &App, headers: &HeaderMap) -> Result<Arc<KeyEntry>, AuthError> {
    if let Some(key) = headers.get("api-key").and_then(|v| v.to_str().ok()) {
        return app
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
        return app.keys.authenticate(token).ok_or(AuthError::InvalidKey);
    }
    let Some(oauth) = &app.oauth else {
        return Err(AuthError::InvalidKey);
    };
    match oauth.validate(token).await {
        Ok(principal) => Ok(principal_entry(app, &principal)),
        Err(TokenError::Unavailable) => Err(AuthError::Unavailable),
        Err(e) => Err(AuthError::InvalidToken(e)),
    }
}
