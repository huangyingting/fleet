//! API discovery and positive validation (`[sites.api]`).
//!
//! Discovery records what a site's clients call: method and path template
//! (numbers, UUIDs and long hex or token segments become `{id}`, `{uuid}`,
//! `{hex}`, `{token}`), with call counts, status classes, query parameter
//! names and request content types; exportable as an OpenAPI draft.
//!
//! Validation holds requests to the site's OpenAPI 3 description: unknown
//! paths (404), undeclared methods (405), undeclared or missing query
//! parameters (400), and JSON bodies against their schema (400). In
//! `detect` mode violations are only recorded; either way they are audited
//! and count against the client's reputation (`api_violation`).

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use anyhow::{Context, bail};
use dashmap::DashMap;
use regex::Regex;
use serde::Deserialize;
use serde_json::{Value, json};

#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ApiEnforce {
    /// Record violations only.
    #[default]
    Detect,
    /// Refuse them.
    Block,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApiConfig {
    /// Record the endpoints clients call.
    #[serde(default)]
    pub discover: bool,
    /// OpenAPI 3 description (YAML or JSON) requests are held to.
    pub schema: Option<PathBuf>,
    #[serde(default)]
    pub enforce: ApiEnforce,
    /// Endpoints discovery keeps at most.
    #[serde(default = "default_max")]
    pub max_endpoints: usize,
}

fn default_max() -> usize {
    1000
}

/// A path segment as a template part.
fn template_segment(segment: &str) -> &str {
    let is_hex = |s: &str| s.bytes().all(|b| b.is_ascii_hexdigit());
    if !segment.is_empty() && segment.bytes().all(|b| b.is_ascii_digit()) {
        "{id}"
    } else if segment.len() == 36
        && segment.as_bytes()[8] == b'-'
        && segment.as_bytes()[13] == b'-'
        && is_hex(&segment.replace('-', ""))
    {
        "{uuid}"
    } else if segment.len() >= 16 && is_hex(segment) {
        "{hex}"
    } else if segment.len() >= 24
        && segment.bytes().any(|b| b.is_ascii_digit())
        && segment
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        "{token}"
    } else {
        segment
    }
}

/// A path's template (`/users/123/orders/9f1c...` -> `/users/{id}/orders/{hex}`).
pub fn template(path: &str) -> String {
    let mut out = String::with_capacity(path.len());
    for segment in path.split('/').skip(1) {
        out.push('/');
        out.push_str(template_segment(segment));
    }
    if out.is_empty() {
        out.push('/');
    }
    out
}

#[derive(Default)]
struct Endpoint {
    calls: u64,
    /// By status class: 1xx..5xx.
    statuses: [u64; 5],
    params: BTreeSet<String>,
    content_types: BTreeSet<String>,
    first: u64,
    last: u64,
}

/// What clients called.
#[derive(Default)]
pub struct Inventory {
    endpoints: DashMap<(String, String), Endpoint>,
    /// Calls not recorded (the inventory was full).
    overflow: AtomicU64,
}

impl Inventory {
    pub fn record(
        &self,
        max: usize,
        method: &str,
        path: &str,
        query: &str,
        content_type: Option<&str>,
        status: u16,
    ) {
        let key = (method.to_string(), template(path));
        if !self.endpoints.contains_key(&key) && self.endpoints.len() >= max {
            self.overflow.fetch_add(1, Ordering::Relaxed);
            return;
        }
        let now = wafi_common::util::unix_now() as u64;
        let mut entry = self.endpoints.entry(key).or_default();
        if entry.calls == 0 {
            entry.first = now;
        }
        entry.calls += 1;
        entry.last = now;
        if (100..600).contains(&status) {
            entry.statuses[(status / 100 - 1) as usize] += 1;
        }
        for pair in query.split('&').filter(|p| !p.is_empty()) {
            if entry.params.len() >= 32 {
                break;
            }
            let name = pair.split('=').next().unwrap_or(pair);
            entry.params.insert(name.chars().take(64).collect());
        }
        if let Some(ct) = content_type
            && entry.content_types.len() < 8
        {
            let ct = ct
                .split(';')
                .next()
                .unwrap_or(ct)
                .trim()
                .to_ascii_lowercase();
            entry.content_types.insert(ct);
        }
    }

    /// The inventory, busiest endpoints first.
    pub fn list(&self) -> Value {
        let mut endpoints: Vec<Value> = self
            .endpoints
            .iter()
            .map(|e| {
                let ((method, path), v) = (e.key(), e.value());
                json!({
                    "method": method,
                    "path": path,
                    "calls": v.calls,
                    "statuses": {"1xx": v.statuses[0], "2xx": v.statuses[1], "3xx": v.statuses[2], "4xx": v.statuses[3], "5xx": v.statuses[4]},
                    "query_params": v.params,
                    "content_types": v.content_types,
                    "first_seen": v.first,
                    "last_seen": v.last,
                })
            })
            .collect();
        endpoints.sort_by(|a, b| b["calls"].as_u64().cmp(&a["calls"].as_u64()));
        json!({
            "endpoints": endpoints,
            "not_recorded": self.overflow.load(Ordering::Relaxed),
        })
    }

    /// An OpenAPI 3 draft of what was seen.
    pub fn openapi(&self, site: &str) -> Value {
        let mut paths: BTreeMap<String, serde_json::Map<String, Value>> = BTreeMap::new();
        for e in self.endpoints.iter() {
            let ((method, path), v) = (e.key(), e.value());
            let mut parameters: Vec<Value> = path
                .split('/')
                .filter_map(|s| s.strip_prefix('{').and_then(|s| s.strip_suffix('}')))
                .map(|name| json!({"name": name, "in": "path", "required": true, "schema": {"type": "string"}}))
                .collect();
            // Path parameters of one name repeat (/{id}/x/{id}): number them.
            let mut seen = BTreeMap::<String, usize>::new();
            for p in &mut parameters {
                let name = p["name"].as_str().unwrap_or("").to_string();
                let n = seen.entry(name.clone()).or_insert(0);
                *n += 1;
                if *n > 1 {
                    p["name"] = json!(format!("{name}{n}"));
                }
            }
            parameters.extend(
                v.params
                    .iter()
                    .map(|q| json!({"name": q, "in": "query", "required": false, "schema": {"type": "string"}})),
            );
            let mut responses = serde_json::Map::new();
            for (i, count) in v.statuses.iter().enumerate() {
                if *count > 0 {
                    responses.insert(
                        format!("{}XX", i + 1),
                        json!({"description": format!("{count} seen")}),
                    );
                }
            }
            let mut operation = json!({
                "parameters": parameters,
                "responses": responses,
                "x-wafi-calls": v.calls,
            });
            if let Some(ct) = v.content_types.iter().next() {
                operation["requestBody"] = json!({"content": {ct: {"schema": {}}}});
            }
            // Repeated path parameter names were numbered; the path too.
            let mut numbered = String::new();
            let mut counts = BTreeMap::<&str, usize>::new();
            for segment in path.split('/').skip(1) {
                numbered.push('/');
                match segment.strip_prefix('{').and_then(|s| s.strip_suffix('}')) {
                    Some(name) => {
                        let n = counts.entry(name).or_insert(0);
                        *n += 1;
                        if *n > 1 {
                            numbered.push_str(&format!("{{{name}{n}}}"));
                        } else {
                            numbered.push_str(segment);
                        }
                    }
                    None => numbered.push_str(segment),
                }
            }
            if numbered.is_empty() {
                numbered.push('/');
            }
            paths
                .entry(numbered)
                .or_default()
                .insert(method.to_ascii_lowercase(), operation);
        }
        json!({
            "openapi": "3.0.3",
            "info": {"title": site, "version": "discovered by WaFi"},
            "paths": paths,
        })
    }
}

/// An operation of the site's OpenAPI description.
pub struct Operation {
    pub method: String,
    pub template: String,
    regex: Regex,
    /// Query parameters: name, required.
    query: Vec<(String, bool)>,
    pub body: Option<jsonschema::Validator>,
    pub body_required: bool,
}

impl std::fmt::Debug for Operation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} {}", self.method, self.template)
    }
}

/// Why a request is not in the description.
#[derive(Debug, PartialEq, Eq)]
pub struct Violation {
    pub status: u16,
    pub reason: String,
}

/// The site's OpenAPI description, compiled.
pub struct Spec {
    operations: Vec<Arc<Operation>>,
}

const METHODS: [&str; 8] = [
    "get", "put", "post", "delete", "options", "head", "patch", "trace",
];

/// A local `$ref` (`#/components/...`) resolved.
fn resolve<'a>(doc: &'a Value, value: &'a Value) -> &'a Value {
    let mut value = value;
    for _ in 0..8 {
        match value.get("$ref").and_then(Value::as_str) {
            Some(r) if r.starts_with("#/") => {
                let pointer = &r[1..];
                match doc.pointer(pointer) {
                    Some(target) => value = target,
                    None => return value,
                }
            }
            _ => return value,
        }
    }
    value
}

impl Spec {
    pub fn load(path: &Path) -> anyhow::Result<Self> {
        let text =
            std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
        let doc: Value = if text.trim_start().starts_with('{') {
            serde_json::from_str(&text)?
        } else {
            serde_yaml::from_str(&text)?
        };
        Self::compile(&doc).with_context(|| format!("OpenAPI description {}", path.display()))
    }

    pub fn compile(doc: &Value) -> anyhow::Result<Self> {
        let version = doc["openapi"].as_str().unwrap_or("");
        if !version.starts_with("3.") {
            bail!("an OpenAPI 3 description is needed (openapi: 3.x)");
        }
        // A base path from the first server (`https://api.example.com/v1`
        // or `/v1`).
        let base = doc["servers"][0]["url"]
            .as_str()
            .map(|url| {
                let path = match url.find("://") {
                    Some(i) => url[i + 3..].find('/').map_or("", |j| &url[i + 3 + j..]),
                    None => url,
                };
                path.trim_end_matches('/').to_string()
            })
            .unwrap_or_default();
        let Some(paths) = doc["paths"].as_object() else {
            bail!("no paths");
        };
        let mut operations = Vec::new();
        for (template, item) in paths {
            if !template.starts_with('/') {
                bail!("path {template:?} must start with /");
            }
            let item = resolve(doc, item);
            let full = format!("{base}{template}");
            let mut pattern = String::from("^");
            for segment in full.split('/').skip(1) {
                pattern.push('/');
                if segment.starts_with('{') && segment.ends_with('}') {
                    pattern.push_str("[^/]+");
                } else {
                    pattern.push_str(&regex::escape(segment));
                }
            }
            pattern.push_str("/?$");
            let regex = Regex::new(&pattern)?;
            let shared: Vec<&Value> = item["parameters"]
                .as_array()
                .into_iter()
                .flatten()
                .map(|p| resolve(doc, p))
                .collect();
            for method in METHODS {
                let Some(op) = item.get(method) else { continue };
                let mut query: Vec<(String, bool)> = Vec::new();
                for p in shared.iter().copied().chain(
                    op["parameters"]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .map(|p| resolve(doc, p)),
                ) {
                    if p["in"] == "query"
                        && let Some(name) = p["name"].as_str()
                    {
                        query.retain(|(n, _)| n != name);
                        query.push((name.to_string(), p["required"].as_bool().unwrap_or(false)));
                    }
                }
                let body = resolve(doc, &op["requestBody"]);
                let schema = body["content"]["application/json"]["schema"].clone();
                let validator = if schema.is_null() {
                    None
                } else {
                    // The schema with the description's components beside
                    // it, so its local references resolve.
                    let mut root = schema;
                    if let (Some(obj), Some(components)) =
                        (root.as_object_mut(), doc.get("components"))
                    {
                        obj.insert("components".into(), components.clone());
                    }
                    Some(
                        jsonschema::validator_for(&root)
                            .map_err(|e| anyhow::anyhow!("{method} {template}: {e}"))?,
                    )
                };
                operations.push(Arc::new(Operation {
                    method: method.to_ascii_uppercase(),
                    template: full.clone(),
                    regex: regex.clone(),
                    query,
                    body: validator,
                    body_required: body["required"].as_bool().unwrap_or(false),
                }));
            }
        }
        // Literal segments before parameters (/users/me before /users/{id}).
        operations.sort_by_key(|o| o.template.matches('{').count());
        Ok(Self { operations })
    }

    /// The operation a request is, or why it is not one.
    pub fn check(
        &self,
        method: &str,
        path: &str,
        query: &str,
    ) -> Result<Arc<Operation>, Violation> {
        let matching: Vec<&Arc<Operation>> = self
            .operations
            .iter()
            .filter(|o| o.regex.is_match(path))
            .collect();
        if matching.is_empty() {
            return Err(Violation {
                status: 404,
                reason: format!("{path}: not in the API description"),
            });
        }
        let method = if method == "HEAD" && !matching.iter().any(|o| o.method == "HEAD") {
            "GET"
        } else {
            method
        };
        let Some(op) = matching.into_iter().find(|o| o.method == method) else {
            return Err(Violation {
                status: 405,
                reason: format!("{method} {path}: method not in the API description"),
            });
        };
        let names: Vec<String> = query
            .split('&')
            .filter(|p| !p.is_empty())
            .map(|p| {
                let name = p.split('=').next().unwrap_or(p);
                form_urlencoded::parse(format!("{name}=").as_bytes())
                    .next()
                    .map_or_else(|| name.to_string(), |(k, _)| k.into_owned())
            })
            .collect();
        if let Some(unknown) = names
            .iter()
            .find(|n| !op.query.iter().any(|(q, _)| q == *n))
        {
            return Err(Violation {
                status: 400,
                reason: format!("query parameter {unknown:?} not in the API description"),
            });
        }
        if let Some((missing, _)) = op
            .query
            .iter()
            .find(|(q, required)| *required && !names.iter().any(|n| n == q))
        {
            return Err(Violation {
                status: 400,
                reason: format!("query parameter {missing:?} is required"),
            });
        }
        Ok(op.clone())
    }
}

impl Operation {
    /// A request body against the operation's JSON schema.
    pub fn check_body(&self, content_type: Option<&str>, body: &[u8]) -> Result<(), Violation> {
        let Some(validator) = &self.body else {
            return Ok(());
        };
        if body.is_empty() {
            return if self.body_required {
                Err(Violation {
                    status: 400,
                    reason: "a request body is required".into(),
                })
            } else {
                Ok(())
            };
        }
        let json_type = content_type.is_some_and(|ct| {
            let ct = ct.split(';').next().unwrap_or(ct).trim();
            ct.eq_ignore_ascii_case("application/json") || ct.ends_with("+json")
        });
        if !json_type {
            return Err(Violation {
                status: 415,
                reason: "the API takes application/json".into(),
            });
        }
        let value: Value = serde_json::from_slice(body).map_err(|e| Violation {
            status: 400,
            reason: format!("invalid JSON: {e}"),
        })?;
        let errors: Vec<String> = validator
            .iter_errors(&value)
            .take(5)
            .map(|e| format!("{}: {e}", e.instance_path()))
            .collect();
        if errors.is_empty() {
            Ok(())
        } else {
            Err(Violation {
                status: 400,
                reason: errors.join("; "),
            })
        }
    }
}

/// A site's API state.
pub struct SiteApi {
    pub config: ApiConfig,
    pub inventory: Inventory,
    pub spec: Option<Spec>,
}

impl SiteApi {
    pub fn new(config: ApiConfig) -> anyhow::Result<Self> {
        let spec = config.schema.as_deref().map(Spec::load).transpose()?;
        Ok(Self {
            config,
            inventory: Inventory::default(),
            spec,
        })
    }
}

/// The operation a request was matched to (request extension).
#[derive(Clone)]
pub struct ApiOperation(pub Arc<Operation>);

#[cfg(test)]
mod tests {
    use super::*;

    const SPEC: &str = r##"
openapi: 3.0.3
info: {title: shop, version: "1"}
servers: [{url: "https://api.example.com/v1"}]
paths:
  /orders:
    get:
      parameters:
        - {name: page, in: query}
        - $ref: "#/components/parameters/limit"
    post:
      requestBody:
        required: true
        content:
          application/json:
            schema: {$ref: "#/components/schemas/Order"}
  /orders/{id}:
    parameters: [{name: id, in: path, required: true}]
    get: {}
    delete: {}
  /orders/mine:
    get:
      parameters: [{name: token, in: query, required: true}]
components:
  parameters:
    limit: {name: limit, in: query}
  schemas:
    Order:
      type: object
      required: [item, qty]
      additionalProperties: false
      properties:
        item: {type: string}
        qty: {type: integer, minimum: 1}
"##;

    fn spec() -> Spec {
        Spec::compile(&serde_yaml::from_str(SPEC).unwrap()).unwrap()
    }

    #[test]
    fn requests_are_held_to_the_description() {
        let s = spec();
        assert_eq!(
            s.check("GET", "/v1/orders", "page=2&limit=10")
                .unwrap()
                .template,
            "/v1/orders"
        );
        assert_eq!(
            s.check("GET", "/v1/orders/42", "").unwrap().template,
            "/v1/orders/{id}"
        );
        assert_eq!(s.check("HEAD", "/v1/orders/42", "").unwrap().method, "GET");
        // A literal segment wins over a parameter.
        assert_eq!(
            s.check("GET", "/v1/orders/mine", "token=x")
                .unwrap()
                .template,
            "/v1/orders/mine"
        );
        assert_eq!(s.check("GET", "/v1/users", "").unwrap_err().status, 404);
        assert_eq!(s.check("GET", "/orders", "").unwrap_err().status, 404);
        assert_eq!(s.check("PUT", "/v1/orders/42", "").unwrap_err().status, 405);
        assert_eq!(
            s.check("GET", "/v1/orders", "debug=1").unwrap_err().status,
            400
        );
        assert_eq!(
            s.check("GET", "/v1/orders/mine", "").unwrap_err().status,
            400
        );
    }

    #[test]
    fn bodies_are_held_to_their_schema() {
        let s = spec();
        let post = s.check("POST", "/v1/orders", "").unwrap();
        let ok = post.check_body(Some("application/json"), br#"{"item":"book","qty":1}"#);
        assert_eq!(ok, Ok(()));
        let extra = post
            .check_body(
                Some("application/json"),
                br#"{"item":"book","qty":1,"admin":true}"#,
            )
            .unwrap_err();
        assert_eq!(extra.status, 400);
        let low = post
            .check_body(
                Some("application/json; charset=utf-8"),
                br#"{"item":"book","qty":0}"#,
            )
            .unwrap_err();
        assert!(low.reason.contains("qty"), "{}", low.reason);
        assert_eq!(
            post.check_body(Some("text/plain"), b"x")
                .unwrap_err()
                .status,
            415
        );
        assert_eq!(
            post.check_body(Some("application/json"), b"{")
                .unwrap_err()
                .status,
            400
        );
        assert_eq!(post.check_body(None, b"").unwrap_err().status, 400);
        // No schema: anything.
        let get = s.check("GET", "/v1/orders/1", "").unwrap();
        assert_eq!(get.check_body(None, b"anything"), Ok(()));
    }

    #[test]
    fn descriptions_are_checked() {
        assert!(Spec::compile(&json!({"openapi": "2.0", "paths": {}})).is_err());
        assert!(Spec::compile(&json!({"openapi": "3.1.0"})).is_err());
        assert!(Spec::compile(&json!({"openapi": "3.1.0", "paths": {"x": {}}})).is_err());
    }

    #[test]
    fn paths_become_templates() {
        assert_eq!(template("/"), "/");
        assert_eq!(template("/users/123/orders"), "/users/{id}/orders");
        assert_eq!(
            template("/files/3f2504e0-4f89-11d3-9a0c-0305e82c3301"),
            "/files/{uuid}"
        );
        assert_eq!(template("/blobs/9f1c2b3a4d5e6f708192"), "/blobs/{hex}");
        assert_eq!(template("/s/AbCdEfGh12345678IjKlMnOp"), "/s/{token}");
        assert_eq!(template("/api/v2/me"), "/api/v2/me");
    }

    #[test]
    fn discovery_records_and_exports() {
        let inv = Inventory::default();
        inv.record(10, "GET", "/users/1", "page=2&sort=asc", None, 200);
        inv.record(10, "GET", "/users/2", "page=3", None, 404);
        inv.record(
            10,
            "POST",
            "/users",
            "",
            Some("application/json; charset=utf-8"),
            201,
        );
        let list = inv.list();
        let users = &list["endpoints"][0];
        assert_eq!(users["path"], "/users/{id}");
        assert_eq!(users["calls"], 2);
        assert_eq!(users["statuses"]["4xx"], 1);
        assert_eq!(users["query_params"], json!(["page", "sort"]));
        let doc = inv.openapi("shop");
        assert_eq!(doc["openapi"], "3.0.3");
        assert!(doc["paths"]["/users/{id}"]["get"].is_object());
        assert!(
            doc["paths"]["/users"]["post"]["requestBody"]["content"]["application/json"]
                .is_object()
        );
        // The draft is itself a valid description.
        let spec = Spec::compile(&doc).unwrap();
        assert!(spec.check("GET", "/users/7", "page=1").is_ok());
        // Full: further endpoints are counted, not kept.
        let small = Inventory::default();
        small.record(1, "GET", "/a", "", None, 200);
        small.record(1, "GET", "/b", "", None, 200);
        assert_eq!(small.list()["not_recorded"], 1);
    }
}
