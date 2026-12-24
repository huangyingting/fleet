//! HTTP client for the per-tenant actuator Functions.

use std::time::Duration;

use anyhow::Context;
use fleet_common::actuator::{ActuatorError, DesiredRequest, StatesResponse};

pub struct ActuatorClient {
    pub name: String,
    base: String,
    key: String,
    http: reqwest::Client,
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

impl ActuatorClient {
    pub fn new(name: String, base: String, key: String) -> anyhow::Result<Self> {
        // Generous timeout: a cold Function start plus a batched ARM list.
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(60))
            .build()?;
        Ok(Self {
            name,
            base: base.trim_end_matches('/').to_string(),
            key,
            http,
        })
    }

    pub async fn states(&self) -> anyhow::Result<StatesResponse> {
        let resp = self
            .http
            .get(format!("{}/v1/states", self.base))
            .header("x-functions-key", &self.key)
            .send()
            .await
            .context("GET states")?;
        let status = resp.status();
        anyhow::ensure!(
            status.is_success(),
            "GET states returned {status}: {}",
            resp.text().await.unwrap_or_default()
        );
        Ok(resp.json().await?)
    }

    pub async fn put_desired(&self, request: &DesiredRequest) -> Result<StatesResponse, PushError> {
        let resp = self
            .http
            .put(format!("{}/v1/desired", self.base))
            .header("x-functions-key", &self.key)
            .json(request)
            .send()
            .await
            .map_err(|e| PushError::Other(e.into()))?;
        let status = resp.status();
        if status == reqwest::StatusCode::CONFLICT {
            let body = resp
                .json::<ActuatorError>()
                .await
                .map_err(|e| PushError::Other(e.into()))?;
            return Err(PushError::Fenced(body));
        }
        if !status.is_success() {
            let text = resp.text().await.unwrap_or_default();
            return Err(PushError::Other(anyhow::anyhow!(
                "PUT desired returned {status}: {text}"
            )));
        }
        resp.json().await.map_err(|e| PushError::Other(e.into()))
    }
}
