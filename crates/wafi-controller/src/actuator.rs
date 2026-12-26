//! HTTP client for the per-tenant actuator Functions.

use std::time::Duration;

use anyhow::Context;
use http::header::HeaderValue;
use wafi_common::actuator::{ActuatorError, DesiredRequest, StatesResponse};

use crate::config::validate_service_url;

/// Maximum error-body bytes included in diagnostic error messages.
const MAX_ERROR_BODY_BYTES: usize = 512;

pub struct ActuatorClient {
    pub name: String,
    base: String,
    key: HeaderValue,
    http: wafi_http::client::Client,
}

#[derive(Debug)]
pub enum PushError {
    /// The actuator has seen a newer controller epoch/generation.
    Fenced(ActuatorError),
    Other(anyhow::Error),
}

impl std::fmt::Display for PushError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PushError::Fenced(e) => write!(f, "fenced: {} ({})", e.error, e.message),
            PushError::Other(e) => write!(f, "{e:#}"),
        }
    }
}

async fn bounded_error_body(mut resp: wafi_http::client::Response) -> String {
    let mut buf = Vec::with_capacity(MAX_ERROR_BODY_BYTES);
    let mut truncated = false;
    while let Ok(Some(chunk)) = resp.chunk().await {
        let remaining = MAX_ERROR_BODY_BYTES.saturating_sub(buf.len());
        if chunk.len() > remaining {
            buf.extend_from_slice(&chunk[..remaining]);
            truncated = true;
            break;
        }
        buf.extend_from_slice(&chunk);
    }
    let mut text = String::from_utf8_lossy(&buf).into_owned();
    if truncated {
        text.push_str("...[truncated]");
    }
    text
}

impl ActuatorClient {
    pub fn new(name: String, base: String, key: String) -> anyhow::Result<Self> {
        let is_loopback = validate_service_url(&format!("actuator {name}"), &base)?;
        let mut key_header =
            HeaderValue::from_str(&key).context("actuator key contains invalid header bytes")?;
        key_header.set_sensitive(true);
        // Generous timeout: a cold Function start plus a batched ARM list.
        // Disable redirects and ambient proxy env vars so credentials cannot be
        // exfiltrated to an unexpected host.
        let http = wafi_http::client::Client::builder()
            .https_only(!is_loopback)
            .redirect(wafi_http::client::Redirect::none())
            .no_proxy()
            .timeout(Duration::from_secs(60))
            .build()?;
        Ok(Self {
            name,
            base: base.trim_end_matches('/').to_string(),
            key: key_header,
            http,
        })
    }

    pub async fn states(&self) -> anyhow::Result<StatesResponse> {
        let resp = self
            .http
            .get(format!("{}/v1/states", self.base))
            .header("x-functions-key", self.key.clone())
            .send()
            .await
            .context("GET states")?;
        let status = resp.status();
        if !status.is_success() {
            let body = bounded_error_body(resp).await;
            anyhow::bail!("GET states returned {status}: {body}");
        }
        Ok(resp.json().await?)
    }

    pub async fn put_desired(&self, request: &DesiredRequest) -> Result<StatesResponse, PushError> {
        let resp = self
            .http
            .put(format!("{}/v1/desired", self.base))
            .header("x-functions-key", self.key.clone())
            .json(request)
            .send()
            .await
            .map_err(|e| PushError::Other(e.into()))?;
        let status = resp.status();
        if status == http::StatusCode::CONFLICT {
            let body = resp
                .json::<ActuatorError>()
                .await
                .map_err(|e| PushError::Other(e.into()))?;
            return Err(PushError::Fenced(body));
        }
        if !status.is_success() {
            let text = bounded_error_body(resp).await;
            return Err(PushError::Other(anyhow::anyhow!(
                "PUT desired returned {status}: {text}"
            )));
        }
        resp.json().await.map_err(|e| PushError::Other(e.into()))
    }
}
