# Security

## Threat model

| Threat | Controls |
| --- | --- |
| Stolen or forged Entra tokens | RS256 signature against Entra's published keys, expiry (5 min skew), tenant allow-list, issuer, audience; optional app roles and object-ID allow-list |
| Credential guessing | Keys are 192-bit random secrets stored as SHA-256; per-IP lockout after repeated failures; per-IP request budget before authentication |
| Volumetric / connection floods | Azure platform DDoS protection; global and per-IP connection caps; per-IP request budget; global concurrency cap with fast 503 |
| Slow-client attacks | TLS handshake, header read and body read timeouts; header size limit |
| Protocol abuse (HTTP/2) | Concurrent stream limit; hyper's reset-flood mitigations |
| Injection / scanners / known exploits in headers, URI, query | Embedded OWASP CRS 4.25 (zentinel-modsec), anomaly scoring, early blocking |
| Oversized or cost-amplifying requests | 1 MiB body limit; bounds on `max_tokens`, `n`, `best_of`, `logprobs`, message count, stop sequences; per-key token rate |
| Quota abuse by a valid key | Per-key RPM, TPM and concurrency; model allow-lists; revocation takes effect within seconds |
| Backend exposure | Backends have no inbound path from the internet; only the hub reaches them through WireGuard; backend API key |
| WireGuard port open to the internet | Silent to unauthenticated packets (no handshake response without a valid peer key); only configured peers' tunnel addresses are accepted |
| Lateral movement between nodes | Node firewalls admit only the hub; the hub does not forward |
| Rogue or stale controller | Epoch/generation fencing at every actuator |
| Leaked actuator key | Actuator accepts calls only from the gateway IP; its identity can only power VMs in its node resource groups |

## WAF

The gateway embeds [zentinel-modsec](https://github.com/zentinelproxy/zentinel-modsec),
a pure-Rust ModSecurity engine, with the OWASP Core Rule Set vendored in
`third_party/coreruleset` (v4.25.0). Rules load in this order:

1. `deploy/gateway/waf/fleet-engine.conf` — engine settings, JSON body parsing.
2. `crs-setup.conf.example` — CRS defaults (paranoia level 1, threshold 5).
3. `deploy/gateway/waf/fleet-before-crs.conf` — Fleet tuning.
4. CRS rules.

Fleet tuning:

* Methods `GET POST`; content type `application/json` only.
* Early blocking, so phase-1 rules stop a request before authentication.
* Prompt bodies of `/v1/chat/completions` and `/v1/completions` are excluded
  from injection rule families (SQLi, XSS, RCE, PHP, LFI/RFI, Java, generic,
  protocol). Prompts legitimately contain code, SQL and markup that the
  backend never executes; inspecting them would block normal use. Headers,
  URI and query strings are still inspected, and the gateway validates the
  body's structure itself.

`[waf] mode` is `block` (reject with 403), `detect` (record only) or `off`.
Matches are logged with the rule IDs, counted in
`fleet_gateway_waf_matches_total{mode}` and
`fleet_gateway_waf_rule_matches_total{rule}`, and recorded in the request log
(`waf` field). Use `detect` when introducing new rules or clients.

The engine is young; the CRS regression suite passes 97.7% of runnable cases
upstream. A managed WAF/DDoS layer in front of the gateway is tracked in
issue #25.

## Entra ID

`[entra]` accepts Microsoft Entra access tokens as Azure OpenAI does. Keys
are fetched from Entra's JWKS endpoint, cached, refreshed hourly and on demand
(at most once a minute, single-flight) when a token names an unknown key.
Accepting the `https://cognitiveservices.azure.com` audience lets stock Azure
OpenAI SDKs work unchanged, but it also means any token a principal in the
allowed tenants obtains for Azure OpenAI is accepted here: restrict with
`allowed_object_ids`, or use a dedicated app registration audience with
`required_roles`. Entra principals get their own rate and token limits.

## TLS

rustls with TLS 1.2/1.3 and AEAD suites only. Certificates come from Let's
Encrypt (or a configured private ACME CA) through TLS-ALPN-01 on port 443,
one certificate per site selected by SNI, cached in
`/var/lib/fleet/gateway/acme` and renewed automatically. An optional :80
listener only redirects to HTTPS. HSTS and restrictive security headers are set
on every response.

## Secrets

| Secret | Where |
| --- | --- |
| API keys | SHA-256 hashes only, `/var/lib/fleet/gateway/keys.json` |
| Gateway admin token, backend key, actuator function keys | `/etc/fleet/secrets` (root:fleet 0640) |
| WireGuard hub key | `/etc/wireguard/wg0.conf` (root 0600) |
| WireGuard node keys, backend key | Node custom data (secure deployment parameter), on node 0600/0640 |
| All deployment secrets | `.secrets/<env>/` on the operator machine, never committed |

Actuators use their managed identity; no client secret exists anywhere.
Their storage accounts accept Microsoft Entra authorization only and, in the
default `private` network mode, are reachable only through a private
endpoint in the actuator's own VNet.

## Hosts

* Ubuntu 24.04, Trusted Launch (secure boot, vTPM), unattended security
  updates; the gateway also uses Azure automatic guest patching (reboots are
  scheduled by an operator).
* SSH: keys only, no root login, no forwarding, gateway only from operator
  CIDRs; nodes accept no inbound connections at all.
* Services run as the unprivileged `fleet` user with systemd sandboxing
  (read-only system, no new privileges, syscall filter, no capabilities
  except `CAP_NET_BIND_SERVICE` for the gateway).
