//! Azure: Entra tokens of the VM's managed identity (Instance Metadata
//! Service), for Azure DNS, Redis, SIEM exporters and LLM providers.

use std::time::{Duration, Instant};

use anyhow::Context;

/// Token from the VM's managed identity (IMDS), cached until 5 minutes
/// before expiry.
pub async fn managed_identity_token(
    imds: &reqwest::Client,
    resource: &str,
    client_id: Option<&str>,
    cached: &tokio::sync::Mutex<Option<(String, Instant)>>,
) -> anyhow::Result<String> {
    // IMDS throttles around 5 requests/s per VM: only one caller fetches.
    let mut cached = cached.lock().await;
    if let Some((token, expires)) = cached.as_ref()
        && Instant::now() + Duration::from_secs(300) < *expires
    {
        return Ok(token.clone());
    }
    let (token, lifetime) = imds_token(imds, resource, client_id).await?;
    *cached = Some((token.clone(), Instant::now() + lifetime));
    Ok(token)
}

/// A token of the VM's managed identity for `resource`, and its lifetime.
pub async fn imds_token(
    imds: &reqwest::Client,
    resource: &str,
    client_id: Option<&str>,
) -> anyhow::Result<(String, Duration)> {
    let mut query = vec![("api-version", "2018-02-01"), ("resource", resource)];
    if let Some(id) = client_id {
        query.push(("client_id", id));
    }
    // Overridable for tests; the default is the Azure Instance Metadata Service.
    let endpoint = std::env::var("FLEET_IMDS_ENDPOINT")
        .unwrap_or_else(|_| "http://169.254.169.254/metadata/identity/oauth2/token".into());
    let url = reqwest::Url::parse_with_params(&endpoint, &query)?;
    let body: serde_json::Value = imds
        .get(url)
        .header("Metadata", "true")
        .timeout(Duration::from_secs(10))
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    let token = body["access_token"]
        .as_str()
        .context("IMDS returned no access_token")?
        .to_string();
    let lifetime = body["expires_in"]
        .as_str()
        .and_then(|s| s.parse::<u64>().ok())
        .or_else(|| body["expires_in"].as_u64())
        .unwrap_or(3600);
    Ok((token, Duration::from_secs(lifetime)))
}
