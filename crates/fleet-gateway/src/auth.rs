//! Caller identity for LLM requests: Fleet API keys (`Authorization: Bearer`
//! or Azure-style `api-key` header) and Microsoft Entra ID bearer tokens.

use std::sync::Arc;

use axum::http::{HeaderMap, header};

use crate::App;
use crate::entra::{EntraError, Principal, looks_like_jwt};
use crate::keys::KeyEntry;

#[derive(Debug, PartialEq, Eq)]
pub enum AuthError {
    Missing,
    InvalidKey,
    InvalidToken(EntraError),
}

/// Quotas and model access for an Entra principal come from `[entra]`.
fn principal_entry(app: &App, principal: &Principal) -> Arc<KeyEntry> {
    if let Some(entry) = app.principals.get(&principal.object_id) {
        return entry.clone();
    }
    let config = app.entra.as_ref().expect("entra configured").config();
    let entry = Arc::new(KeyEntry {
        id: format!("entra:{}", principal.object_id),
        name: principal.name.clone(),
        hash: String::new(),
        enabled: true,
        models: config.models.clone(),
        rpm: config.rpm,
        tpm: config.tpm,
        max_concurrency: config.max_concurrency,
        created_at: fleet_common::util::unix_now(),
    });
    app.principals
        .insert(principal.object_id.clone(), entry.clone());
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
    if let Some(entra) = &app.entra
        && looks_like_jwt(token)
    {
        let principal = entra
            .validate(token)
            .await
            .map_err(AuthError::InvalidToken)?;
        return Ok(principal_entry(app, &principal));
    }
    app.keys.authenticate(token).ok_or(AuthError::InvalidKey)
}
