# Fleet gateway

A single static binary that terminates TLS for your hosts with automatic
certificates, filters requests with the OWASP Core Rule Set, and serves either
an **OpenAI / Azure OpenAI compatible LLM API** or **ordinary web applications
behind a reverse proxy**. It runs inside Fleet, and standalone on any Linux VM
in place of Caddy.

| Capability | How |
| --- | --- |
| Automatic HTTPS | Let's Encrypt (TLS-ALPN-01 on :443), one certificate per site, renewal, cache; optional :80 → HTTPS redirect; or your own certificate files |
| WAF | OWASP CRS 4.25 in-process; `block`, `detect` or `off` per site |
| Edge protection | Connection caps (global, per IP), TLS/header/body timeouts, per-IP request budget, HTTP/2 stream limits, size limits |
| LLM API | `/v1/...` and Azure OpenAI `/openai/deployments/{name}/...?api-version=`, streaming, usage accounting |
| LLM auth | Fleet API keys (`Authorization: Bearer` or `api-key`) and Microsoft Entra ID tokens, like Azure OpenAI |
| LLM routing | Public model names → pools of your servers or external providers; priority failover or weighted; model rewrite |
| Reverse proxy | Host and path routing, round-robin with passive health, streaming, WebSockets, `X-Forwarded-*` |
| Operations | `fleet-gateway check`, Prometheus metrics, JSON request log, graceful shutdown |

## Install

```bash
tar xzf fleet-gateway-<version>-linux-x86_64.tar.gz
cd fleet-gateway-<version>-linux-x86_64
sudo ./install.sh                      # first run: installs, writes /etc/fleet/gateway.toml
sudo $EDITOR /etc/fleet/gateway.toml
sudo fleet-gateway check --config /etc/fleet/gateway.toml
sudo systemctl enable --now fleet-gateway
```

Running `install.sh` again upgrades in place: it replaces the binary and WAF
rules, validates the existing configuration and restarts the service.

Requirements: x86_64 Linux with systemd; ports 443 (and 80 for the redirect)
reachable; DNS for every site host pointing at the VM before enabling ACME.

## Configuration

`deploy/standalone/gateway.example.toml` (installed as
`/etc/fleet/gateway.toml`) is annotated. Highlights:

### TLS

```toml
[tls]
mode = "acme"                  # every site's hosts get a certificate
contact = "ops@example.com"
cache_dir = "/var/lib/fleet/gateway/acme"
production = true              # false = Let's Encrypt staging
# directory_url / directory_ca_file: a private ACME CA instead
```

`mode = "files"` with `cert_file`/`key_file` serves one certificate you
manage. Without `[tls]` the gateway serves plain HTTP (development only).

### Sites

```toml
[[sites]]
hosts = ["llm.example.com"]
kind = "llm"

[[sites]]
hosts = ["app.example.com"]
kind = "proxy"
upstreams = ["http://127.0.0.1:3000"]
waf = "detect"                 # overrides [waf] mode for this site
max_body_bytes = 10485760

  [[sites.routes]]             # longest path prefix wins
  path = "/api/"
  upstreams = ["http://10.0.0.5:8080", "http://10.0.0.6:8080"]
```

Requests for hosts that match no site get `421 Misdirected Request` (a site
without `hosts` is the catch-all). Proxy behaviour:

* The original `Host` is kept; `X-Forwarded-For`, `X-Real-IP`,
  `X-Forwarded-Proto` and `X-Forwarded-Host` are set by the gateway (client
  values are discarded); hop-by-hop headers are removed.
* Upstream redirects are returned to the client, never followed.
* Upstreams are used round-robin; an upstream that refuses connections or
  answers 502–504 is avoided for `circuit.open_ms` (10 s). Requests whose
  body was buffered (no body, or inspected by the WAF) retry on the next
  upstream; streamed bodies are sent once.
* WebSocket upgrades are forwarded to `http://` upstreams.
* Responses stream; nothing is buffered or time-limited after the first byte.

### WAF

```toml
[waf]
mode = "block"
rules = ["/etc/fleet/waf/fleet-engine.conf", "/usr/share/fleet/coreruleset/crs-setup.conf.example",
         "/etc/fleet/waf/fleet-before-crs.conf", "/usr/share/fleet/coreruleset/rules/*.conf"]
```

Requests without a body are inspected before routing; bodies are inspected
after authentication (LLM) or after being read (proxy). LLM prompt fields are
excluded from injection rules because prompts legitimately contain code and
SQL. Add site-specific exclusions to `/etc/fleet/waf/fleet-before-crs.conf`
(CRS `ctl:ruleRemoveTargetById` / `ruleRemoveById`). Matches are logged with
rule IDs and counted in `fleet_gateway_waf_rule_matches_total`.

### LLM authentication

API keys (stored as SHA-256 hashes; the gateway reloads the file within two
seconds of a change):

```bash
sudo runuser -u fleet -- fleet-gateway keys create --name alice --rpm 600 --tpm 1000000
sudo runuser -u fleet -- fleet-gateway keys list
sudo runuser -u fleet -- fleet-gateway keys revoke k_1a2b3c4d
```

Microsoft Entra ID, compatible with Azure OpenAI clients:

```toml
[entra]
tenants = ["<tenant-id>"]
audiences = ["https://cognitiveservices.azure.com"]   # what Azure OpenAI SDKs request
allowed_object_ids = ["<user-or-app-object-id>"]      # optional
required_roles = []                                  # optional app roles
rpm = 600
tpm = 1000000
max_concurrency = 32
```

Tokens are verified against Entra's signing keys (cached, refreshed hourly and
on key rotation): signature, expiry, tenant, issuer, audience, and the
optional role and object-ID lists. Accepting the cognitiveservices audience
means any token a principal of the listed tenants obtains for Azure OpenAI is
also valid here; restrict with `allowed_object_ids` or a dedicated app
registration audience plus `required_roles`.

Clients use the stock SDKs:

```python
from azure.identity import DefaultAzureCredential, get_bearer_token_provider
from openai import AzureOpenAI

client = AzureOpenAI(
    azure_endpoint="https://llm.example.com",
    azure_ad_token_provider=get_bearer_token_provider(
        DefaultAzureCredential(), "https://cognitiveservices.azure.com/.default"),
    api_version="2024-10-21",
)
client.chat.completions.create(model="chat", messages=[{"role": "user", "content": "hi"}])
```

```bash
TOKEN=$(az account get-access-token --resource https://cognitiveservices.azure.com --query accessToken -o tsv)
curl https://llm.example.com/openai/deployments/chat/chat/completions?api-version=2024-10-21 \
  -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"messages":[{"role":"user","content":"hi"}]}'
```

### LLM routing

```toml
[[pools]]                       # your OpenAI-compatible servers (vLLM, ...)
name = "llama-70b"
backends = ["http://10.0.1.10:8000", "http://10.0.1.11:8000"]

[[providers]]                   # external OpenAI-compatible endpoints
name = "azure-openai"
base_url = "https://my-resource.openai.azure.com/openai/v1"
auth = { kind = "managed_identity" }          # or api_key with key_file and header

[[models]]                      # names clients use
name = "chat"
strategy = "priority"           # "weighted": spread by weight, others as fallback
targets = [
  { pool = "llama-70b" },
  { provider = "azure-openai", model = "gpt-4o-mini" },
]
```

A request moves to the next node or target only before any byte reaches the
client: no capacity, connection failure, timeout, 5xx or 429. If every target
is rate limited the client gets 429; otherwise 502/503 with `Retry-After`.
Without `[[models]]`, every pool is published under its own name.

## Operations

| Task | Command |
| --- | --- |
| Validate a change | `fleet-gateway check --config /etc/fleet/gateway.toml` |
| Apply | `systemctl restart fleet-gateway` (in-flight requests get 60 s to finish) |
| Logs | `journalctl -u fleet-gateway`; requests in `/var/log/fleet/requests.jsonl` |
| Metrics | `curl -H "Authorization: Bearer $(cat /etc/fleet/secrets/gateway-admin.token)" 127.0.0.1:9101/metrics` |

Key metrics: `fleet_gateway_requests_total`, `..._time_to_first_byte_seconds`,
`..._tokens_total`, `..._rejected_total{reason}`, `..._waf_matches_total`,
`..._site_requests_total{site,status}`, `..._connections_rejected_total`.

## Migrating from Caddy

| Caddyfile | fleet-gateway |
| --- | --- |
| `example.com { ... }` | `[[sites]] hosts = ["example.com"]` |
| automatic HTTPS | `[tls] mode = "acme"` (certificates per site) |
| `reverse_proxy 127.0.0.1:3000` | `kind = "proxy"`, `upstreams = ["http://127.0.0.1:3000"]` |
| `handle_path /api/* { reverse_proxy ... }` | `[[sites.routes]] path = "/api/"` (path is kept, not stripped) |
| `reverse_proxy a b { lb_policy round_robin }` | several `upstreams` |
| `request_body { max_size 10MB }` | `max_body_bytes` |
| coraza-caddy | `[waf]` + per-site `waf` |
| `tls cert.pem key.pem` | `[tls] mode = "files"` |

Not supported: static file serving, HTTP/3, on-demand TLS, DNS-01 challenges,
path stripping, Caddy plugins.
