//! Azure AI Content Safety: Prompt Shields (direct and indirect prompt
//! attacks) and harm-category analysis (hate, sexual, violence, self-harm).

use std::net::IpAddr;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use anyhow::Context;
use http::header::{AUTHORIZATION, HeaderName, HeaderValue};
use serde::Deserialize;
use serde_json::{Value, json};

use super::Mode;
use crate::nodes::{is_forbidden_backend_ip, is_forbidden_metadata_host};

/// Text per analyze call (service limit 10k characters).
const ANALYZE_CHARS: usize = 10_000;
const MAX_ANALYZE_CALLS: usize = 10;
const SHIELD_PROMPT_CHARS: usize = 10_000;
const SHIELD_DOCUMENT_CHARS: usize = 10_000;
const MAX_DOCUMENTS: usize = 5;
const MAX_SHIELD_CALLS: usize = 32;

/// Returned when input/output text exceeds the configured Content Safety batch
/// or chunk limits. Callers MUST treat this as a client/payload limit violation
/// (fail closed under `Mode::Block`) rather than a transient backend outage
/// eligible for `fail_open`.
#[derive(Debug)]
pub struct ContentSafetyLimitExceeded(pub String);

impl std::fmt::Display for ContentSafetyLimitExceeded {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for ContentSafetyLimitExceeded {}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContentSafetyConfig {
    /// https://<resource>.cognitiveservices.azure.com
    pub endpoint: String,
    #[serde(default)]
    pub auth: ContentSafetyAuth,
    /// Prompt Shields on user prompts and documents (tool results).
    #[serde(default = "block")]
    pub prompt_shields: Mode,
    /// Harm-category analysis of prompts.
    #[serde(default = "block")]
    pub harm: Mode,
    /// Severity (0, 2, 4, 6) at which a category counts as harmful.
    #[serde(default = "default_threshold")]
    pub harm_threshold: u8,
    #[serde(default = "default_categories")]
    pub categories: Vec<String>,
    /// Also analyze completions; harmful ones are withheld (finish_reason
    /// "content_filter"). Streams are held back and analyzed a window at
    /// a time, so nothing reaches the client unchecked.
    #[serde(default)]
    pub check_output: bool,
    /// Streamed text analyzed at once (characters): larger windows mean
    /// fewer calls, smaller ones text that arrives sooner.
    #[serde(default = "default_window")]
    pub output_window_chars: usize,
    /// Allow requests when the service cannot be reached.
    #[serde(default = "yes")]
    pub fail_open: bool,
    #[serde(default = "default_timeout")]
    pub timeout_ms: u64,
    #[serde(default = "default_api_version")]
    pub api_version: String,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields, tag = "kind", rename_all = "snake_case")]
pub enum ContentSafetyAuth {
    /// The VM's managed identity (needs the Cognitive Services User role);
    /// `client_id` selects a user-assigned identity.
    ManagedIdentity {
        #[serde(default)]
        client_id: Option<String>,
    },
    ApiKey {
        key_file: PathBuf,
    },
}

impl Default for ContentSafetyAuth {
    fn default() -> Self {
        Self::ManagedIdentity { client_id: None }
    }
}

fn block() -> Mode {
    Mode::Block
}
fn yes() -> bool {
    true
}
fn default_threshold() -> u8 {
    4
}
fn default_categories() -> Vec<String> {
    ["Hate", "Sexual", "Violence", "SelfHarm"]
        .map(String::from)
        .to_vec()
}
fn default_window() -> usize {
    500
}

fn default_timeout() -> u64 {
    3_000
}
fn default_api_version() -> String {
    "2024-09-01".into()
}

pub struct ContentSafety {
    pub config: ContentSafetyConfig,
    key: Option<String>,
    token: tokio::sync::Mutex<Option<(String, Instant)>>,
    client: wafi_http::client::Client,
}

/// Split at character boundaries into pieces of at most `size` characters.
fn pieces(text: &str, size: usize) -> Vec<&str> {
    let mut out = Vec::new();
    let mut rest = text;
    while !rest.is_empty() {
        let end = rest.char_indices().nth(size).map_or(rest.len(), |(i, _)| i);
        out.push(&rest[..end]);
        rest = &rest[end..];
    }
    out
}

fn clip(text: &str, size: usize) -> &str {
    pieces(text, size).first().copied().unwrap_or("")
}

fn is_loopback_host(host: &str) -> bool {
    let unbracketed = host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host);
    if let Ok(ip) = unbracketed.parse::<IpAddr>() {
        return ip.is_loopback();
    }
    unbracketed
        .trim_end_matches('.')
        .eq_ignore_ascii_case("localhost")
}

fn validate_endpoint(raw: &str) -> anyhow::Result<String> {
    let url = wafi_http::url::Url::parse(raw)
        .map_err(anyhow::Error::msg)
        .context("content_safety.endpoint must be a valid URL")?;
    anyhow::ensure!(
        url.username().is_empty() && url.password().is_none(),
        "content_safety.endpoint must not contain userinfo"
    );
    anyhow::ensure!(
        url.query().is_none() && url.fragment().is_none(),
        "content_safety.endpoint must not contain query or fragment"
    );
    let host_str = url.host_str();
    let host_str = host_str.as_str();
    let unbracketed = host_str
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host_str);
    if let Ok(ip) = unbracketed.parse::<IpAddr>() {
        anyhow::ensure!(
            !is_forbidden_backend_ip(ip),
            "content_safety.endpoint targets a forbidden IP range"
        );
    } else {
        anyhow::ensure!(
            !is_forbidden_metadata_host(unbracketed),
            "content_safety.endpoint targets a forbidden metadata host"
        );
    }
    match url.scheme() {
        "https" => {}
        "http" if is_loopback_host(host_str) => {}
        "http" => {
            anyhow::bail!("content_safety.endpoint must use https:// for non-loopback hosts");
        }
        _ => anyhow::bail!("content_safety.endpoint must use https://"),
    }
    Ok(url.to_string().trim_end_matches('/').to_string())
}

impl ContentSafety {
    pub fn new(mut config: ContentSafetyConfig) -> anyhow::Result<Self> {
        config.endpoint = validate_endpoint(&config.endpoint)?;
        anyhow::ensure!(
            !config.api_version.is_empty()
                && config.api_version.len() <= 64
                && config
                    .api_version
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.')),
            "content_safety.api_version contains invalid characters"
        );
        anyhow::ensure!(
            matches!(config.harm_threshold, 0..=7),
            "content_safety.harm_threshold must be 0-7"
        );
        anyhow::ensure!(
            !matches!(config.prompt_shields, Mode::Redact) && !matches!(config.harm, Mode::Redact),
            "content safety checks cannot redact; use log or block"
        );
        let key = match &config.auth {
            ContentSafetyAuth::ApiKey { key_file } => {
                Some(wafi_common::util::read_secret(key_file)?)
            }
            _ => None,
        };
        Ok(Self {
            client: wafi_http::client::Client::builder()
                .timeout(Duration::from_millis(config.timeout_ms))
                .no_proxy()
                .redirect(wafi_http::client::Redirect::none())
                .dns_resolver(std::sync::Arc::new(wafi_core::SafeBackendDnsResolver))
                .build()?,
            config,
            key,
            token: tokio::sync::Mutex::new(None),
        })
    }

    async fn post(
        &self,
        imds: &wafi_http::client::Client,
        operation: &str,
        body: Value,
    ) -> anyhow::Result<Value> {
        let url = format!(
            "{}/contentsafety/text:{operation}?api-version={}",
            self.config.endpoint.trim_end_matches('/'),
            self.config.api_version
        );
        let mut request = self.client.post(url).json(&body);
        request = match (&self.key, &self.config.auth) {
            (Some(key), _) => {
                let mut hv = HeaderValue::from_str(key)
                    .context("invalid Content Safety API key header value")?;
                hv.set_sensitive(true);
                request.header(HeaderName::from_static("ocp-apim-subscription-key"), hv)
            }
            (None, auth) => {
                let client_id = match auth {
                    ContentSafetyAuth::ManagedIdentity { client_id } => client_id.as_deref(),
                    ContentSafetyAuth::ApiKey { .. } => None,
                };
                let token = wafi_core::azure::managed_identity_token(
                    imds,
                    "https://cognitiveservices.azure.com",
                    client_id,
                    &self.token,
                )
                .await?;
                let mut hv = HeaderValue::from_str(&format!("Bearer {token}"))
                    .context("invalid Content Safety bearer token header value")?;
                hv.set_sensitive(true);
                request.header(AUTHORIZATION, hv)
            }
        };
        let response = request.send().await.context("calling Content Safety")?;
        let status = response.status();
        if !status.is_success() {
            let text = response.text().await.unwrap_or_default();
            anyhow::bail!("Content Safety returned {status}: {}", clip(&text, 300));
        }
        Ok(response.json().await?)
    }

    /// Prompt Shields; Some(description) when an attack is detected.
    /// Splits oversized prompts/documents at character boundaries and batches
    /// documents in groups of `MAX_DOCUMENTS` so nothing is silently skipped.
    pub async fn shield(
        &self,
        imds: &wafi_http::client::Client,
        prompt: &str,
        documents: &[&str],
    ) -> anyhow::Result<Option<String>> {
        let prompt_parts: Vec<&str> = if prompt.is_empty() {
            Vec::new()
        } else {
            pieces(prompt, SHIELD_PROMPT_CHARS)
        };
        let mut doc_parts: Vec<&str> = Vec::new();
        for doc in documents {
            if !doc.is_empty() {
                doc_parts.extend(pieces(doc, SHIELD_DOCUMENT_CHARS));
            }
        }
        if prompt_parts.is_empty() && doc_parts.is_empty() {
            return Ok(None);
        }

        let prompt_first = prompt_parts.first().copied().unwrap_or("");
        let extra_prompts = if prompt_parts.len() > 1 {
            &prompt_parts[1..]
        } else {
            &[]
        };

        let mut batches: Vec<(&str, &[&str])> = Vec::new();
        let doc_chunks: Vec<&[&str]> = if doc_parts.is_empty() {
            vec![&[]]
        } else {
            doc_parts.chunks(MAX_DOCUMENTS).collect()
        };
        batches.push((prompt_first, doc_chunks[0]));
        for chunk in &doc_chunks[1..] {
            batches.push(("", chunk));
        }
        for extra in extra_prompts {
            batches.push((extra, &[]));
        }
        if batches.len() > MAX_SHIELD_CALLS {
            return Err(anyhow::Error::new(ContentSafetyLimitExceeded(format!(
                "request exceeds Prompt Shields batch limit ({} > {MAX_SHIELD_CALLS})",
                batches.len()
            ))));
        }

        for (batch_prompt, batch_docs) in batches {
            let result = self
                .post(
                    imds,
                    "shieldPrompt",
                    json!({"userPrompt": batch_prompt, "documents": batch_docs}),
                )
                .await?;
            if result
                .pointer("/userPromptAnalysis/attackDetected")
                .and_then(Value::as_bool)
                == Some(true)
            {
                return Ok(Some("prompt attack".into()));
            }
            let document_attack = result
                .get("documentsAnalysis")
                .and_then(Value::as_array)
                .is_some_and(|docs| {
                    docs.iter()
                        .any(|d| d["attackDetected"].as_bool() == Some(true))
                });
            if document_attack {
                return Ok(Some("document attack".into()));
            }
        }
        Ok(None)
    }

    /// Harm analysis; Some("Category:severity") at or above the threshold.
    pub async fn harm(
        &self,
        imds: &wafi_http::client::Client,
        text: &str,
    ) -> anyhow::Result<Option<String>> {
        if text.trim().is_empty() {
            return Ok(None);
        }
        let chunks = pieces(text, ANALYZE_CHARS);
        if chunks.len() > MAX_ANALYZE_CALLS {
            return Err(anyhow::Error::new(ContentSafetyLimitExceeded(format!(
                "text exceeds Content Safety harm analysis limit ({} > {MAX_ANALYZE_CALLS} chunks)",
                chunks.len()
            ))));
        }
        let calls = chunks.into_iter().map(|piece| {
            self.post(
                imds,
                "analyze",
                json!({"text": piece, "categories": self.config.categories, "outputType": "FourSeverityLevels"}),
            )
        });
        for result in futures_util::future::join_all(calls).await {
            let result = result?;
            for category in result["categoriesAnalysis"]
                .as_array()
                .into_iter()
                .flatten()
            {
                let severity = category["severity"].as_u64().unwrap_or(0);
                if severity >= u64::from(self.config.harm_threshold) && severity > 0 {
                    return Ok(Some(format!(
                        "{}:{severity}",
                        category["category"].as_str().unwrap_or("unknown")
                    )));
                }
            }
        }
        Ok(None)
    }
}

/// A Content Safety stand-in for tests: flags prompts containing
/// "ATTACK" and text containing "HARMFUL" (Violence, severity 6).
#[doc(hidden)]
pub async fn fake_service() -> std::net::SocketAddr {
    use wafi_http::router::{Json, Router, post, serve};
    let shield = |Json(body): Json<Value>| async move {
        let attack = body["userPrompt"].as_str().unwrap_or("").contains("ATTACK");
        let docs: Vec<Value> = body["documents"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|d| json!({"attackDetected": d.as_str().unwrap_or("").contains("ATTACK")}))
            .collect();
        Json(json!({"userPromptAnalysis": {"attackDetected": attack}, "documentsAnalysis": docs}))
    };
    let analyze = |Json(body): Json<Value>| async move {
        let severity = if body["text"].as_str().unwrap_or("").contains("HARMFUL") {
            6
        } else {
            0
        };
        Json(json!({"categoriesAnalysis": [
            {"category": "Hate", "severity": 0},
            {"category": "Violence", "severity": severity},
        ]}))
    };
    let router = Router::new()
        .route("/contentsafety/text:shieldPrompt", post(shield))
        .route("/contentsafety/text:analyze", post(analyze));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { serve(listener, router).await });
    addr
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splits_text_at_character_boundaries() {
        let text = "日本語".repeat(5);
        let parts = pieces(&text, 4);
        assert_eq!(parts.len(), 4);
        assert_eq!(parts.concat(), text);
        assert_eq!(clip("abcdef", 3), "abc");
    }

    #[tokio::test]
    async fn calls_the_service() {
        let addr = fake_service().await;
        let dir = std::env::temp_dir().join(format!("wafi-cs-{}", wafi_common::rand::u64(..)));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("key"), "k").unwrap();
        let cs = ContentSafety::new(ContentSafetyConfig {
            endpoint: format!("http://{addr}"),
            auth: ContentSafetyAuth::ApiKey {
                key_file: dir.join("key"),
            },
            prompt_shields: Mode::Block,
            harm: Mode::Block,
            harm_threshold: 4,
            categories: default_categories(),
            check_output: true,
            output_window_chars: default_window(),
            fail_open: false,
            timeout_ms: 2000,
            api_version: default_api_version(),
        })
        .unwrap();
        let imds = wafi_http::client::Client::new();
        assert_eq!(cs.shield(&imds, "hello", &[]).await.unwrap(), None);
        assert_eq!(
            cs.shield(&imds, "ATTACK", &[]).await.unwrap().as_deref(),
            Some("prompt attack")
        );
        assert_eq!(
            cs.shield(&imds, "hi", &["ATTACK in a document"])
                .await
                .unwrap()
                .as_deref(),
            Some("document attack")
        );
        assert_eq!(
            cs.harm(&imds, "a HARMFUL text").await.unwrap().as_deref(),
            Some("Violence:6")
        );
        assert_eq!(cs.harm(&imds, "a kind text").await.unwrap(), None);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn pass8_wave8c_validates_content_safety_endpoint_and_api_version() {
        let mk = |endpoint: &str, api_version: &str| ContentSafetyConfig {
            endpoint: endpoint.into(),
            auth: ContentSafetyAuth::ManagedIdentity { client_id: None },
            prompt_shields: Mode::Block,
            harm: Mode::Block,
            harm_threshold: 4,
            categories: default_categories(),
            check_output: false,
            output_window_chars: default_window(),
            fail_open: false,
            timeout_ms: 2000,
            api_version: api_version.into(),
        };
        assert!(
            ContentSafety::new(mk(
                "https://my-res.cognitiveservices.azure.com",
                "2024-09-01"
            ))
            .is_ok()
        );
        assert!(ContentSafety::new(mk("http://127.0.0.1:9999", "2024-09-01")).is_ok());
        for bad_ep in [
            "http://my-res.cognitiveservices.azure.com",
            "https://169.254.169.254",
            "https://[fd00:ec2::254]",
            "https://[64:ff9b::169.254.169.254]",
            "https://[::ffff:0:169.254.169.254]",
            "https://metadata.google.internal",
            "https://user:pass@my-res.cognitiveservices.azure.com",
            "https://my-res.cognitiveservices.azure.com?foo=bar",
            "https://my-res.cognitiveservices.azure.com#frag",
            "ftp://my-res.cognitiveservices.azure.com",
        ] {
            assert!(
                ContentSafety::new(mk(bad_ep, "2024-09-01")).is_err(),
                "expected endpoint to be rejected: {bad_ep}"
            );
        }
        assert!(
            ContentSafety::new(mk(
                "https://my-res.cognitiveservices.azure.com",
                "2024-09-01&injected=1"
            ))
            .is_err()
        );
    }
}
