# Security

## Threat model

| Threat | Controls |
| --- | --- |
| Stolen or forged OAuth / Entra tokens | Signature against the provider's published keys (RSA, RSA-PSS, ECDSA, Ed25519; a key only with its own algorithm; HMAC and `none` refused), expiry (5 min skew), issuer, audience or scope (one of them required); optional roles, required claims (e.g. tenant) and subject allow-list; opaque tokens by introspection |
| Credential guessing | Keys are 192-bit random secrets stored as SHA-256; per-IP lockout after repeated failures, each failure audited and counted toward automatic bans; per-IP request budget before authentication |
| Unauthenticated attack traffic on authenticated sites | Authentication (keys, JWTs) runs before the WAF and the site: requests without valid credentials are refused at the cost of a key lookup or signature check; identity headers to upstreams are set only by the gateway (clients' removed from every request) |
| Volumetric floods | Azure platform DDoS protection (optionally DDoS IP Protection, or a CDN in front); nothing on the VM can stop a flood that fills its link |
| Spoofed SYN floods | SYN cookies answered in the network driver while a listener's queue is full (kernel-compatible cookies, checked by the kernel), so the flood never reaches the stack |
| SYN floods, handshake floods, banned or listed sources | XDP filter in the network driver: bans, block lists, countries and networks dropped; per-source SYN and QUIC handshake rate caps (IPv6 per /64, extension headers walked); SYNs to closed ports dropped; bans enforced before the TLS handshake |
| Connection exhaustion | Global and per-IP connection caps; idle connections closed (5 s when the listener is 80% full), including HTTP/2 connections kept alive by PINGs; per-IP request budget; global concurrency cap with fast 503 |
| Slow-client attacks | TLS handshake, header read and body read timeouts; clients that stop reading a response (including HTTP/2 zero-window) cut off; silent WebSockets closed; header size limit |
| Address rotation within IPv6 | Connection caps, request budgets, lockouts, bans and IP rate limits count an IPv6 /64 as one client |
| Protocol abuse (HTTP/1, HTTP/2, HTTP/3) | Request smuggling closed off (conflicting lengths, bad encodings, obs-fold, NUL refused; Transfer-Encoding wins over Content-Length per RFC 9112; upstream requests framed anew); one Host per request, matching the target; concurrent stream limit; Rapid Reset, CONTINUATION-flood and MadeYouReset fixes; HTTP/2 control-frame floods (PING, SETTINGS, PRIORITY, empty DATA) disconnected; HTTP/3 without 0-RTT, with address validation under load and the same caps, bans and idle limits as TCP |
| Path traversal (static files) | Percent-decoding and `..`, encoded-slash and backslash handling by the file server; nothing outside `root` is served |
| Unauthenticated access to proxied apps | `forward_auth` to an external service (Authelia, Authentik, oauth2-proxy) before the body is read; fails closed (503); identity headers only from the service (clients' removed); exclusions compared on normalized paths (`..`, encoded dots, `;` parameters cannot reach a protected path) |
| Credentials leaking to or between upstreams | Credentials the gateway verified (API keys always, OAuth tokens unless `forward_token`) are not passed upstream; credentials for upstreams come from files or token endpoints, replace the client's, are marked sensitive for HTTP/2 header compression, and are never logged; redirects are not followed, so they reach no other host; token endpoints only over TLS (except loopback) |
| Impersonated upstreams | Upstream certificates always verified (system roots or a private CA); mutual TLS with a client certificate per site, route or TCP proxy; renewed certificates picked up without a reload |
| Stolen upstream tokens or client secrets | `private_key_jwt` (no shared secret to leak; short-lived signed assertions); DPoP-bound tokens (useless without the gateway's key; proofs bound to method, URL and token) |
| Unauthorized clients of partner or internal sites | Client certificates (mutual TLS) per site: chain to your CA, revocation lists, required or optional; asked only for those sites; 421 on connections made for other names; RFC 9440 headers to upstreams, never from clients |
| Open redirects, header smuggling through rules | Redirect targets are paths or absolute URLs, and a path never becomes `//host`; rules cannot set framing, hop-by-hop or identity headers; values cannot hold line breaks |
| Cross-origin abuse (CORS) | Allowed origins only (exact or `*.domain`); `*` with credentials refused; preflights answered without passing upstream; `Vary: Origin` |
| Cache poisoning or leaks between users | RFC 9111: nothing `private`, `no-store` or with `Set-Cookie`; authenticated requests share only `public` responses; `Vary` respected (encoded bodies vary on `Accept-Encoding`); clients' `Cache-Control` ignored by default (no cache busting); bounded memory |
| Duplicate side effects from retries | POST/PATCH sent again only when nothing reached the upstream (unless allowed), as nginx |
| Attacks over gRPC | Calls pass the same bans, policy rules, rate limits, authentication and WAF (headers and path) as other requests, refused in gRPC's form; only on sites that enable it; each message limited to `max_body_bytes`; an oversized message is not counted against the upstream |
| Abuse of TCP (layer 4) listeners | Bans and the XDP filter as for HTTP; allow lists; connection caps per client (IPv6 per /64); idle connections closed; TLS passthrough routed by name without decrypting |
| A faulty or hostile plugin | proxy-wasm plugins run in WebAssembly: no files, environment or sockets; HTTP calls only to upstreams the configuration names, on paths it cannot turn into other hosts; memory cap; per-callback time limit; a trapped instance is replaced and its request refused (unless `fail_open`); the module's SHA-256 can be pinned |
| Certificate abuse (on-demand TLS) | Names issued only if allowed (patterns or an `ask` service); per-minute issuance cap; refusals cached (bounded memory); renewals re-checked |
| Outage during changes | Reloads and upgrades hand the listening sockets to a new process (no refused connection); a configuration that fails to start leaves the running gateway serving |
| WAF denial of service | Linear-time regex engine (no catastrophic backtracking); no request decompression (no zip bombs) |
| Log flooding | Bounded log queues (dropped and counted, never blocking requests); logs rotated at 512 MB, checked hourly |
| Injection / scanners / known exploits in headers, URI, query | Embedded OWASP CRS 4.32 (zentinel-modsec), anomaly scoring, early blocking; per-site tuning |
| Known-bad networks, unwanted regions, abusive sources | Policy rules on IP sets (inline, files, refreshed feeds such as Spamhaus DROP), country and ASN, DNS blocklists; automatic bans after repeated blocks; operator bans |
| Bots, credential stuffing, scraping | Per-route rate limits (by IP, header, JA4, ...), browser proof-of-work challenge, crawler verification by reverse+forward DNS, JA4 TLS fingerprints |
| Data leakage in responses (proxied apps) | CRS response rules (SQL/stack-trace errors, directory listings, web shells), opt-in per site |
| Malicious uploads, malformed API bodies | ClamAV scanning of uploads; JSON Schema validation per route |
| Abuse over WebSockets | Message size and rate limits, binary policy, WAF on client messages |
| Sensitive data or credentials sent to or returned by models; prompt injection | LLM protection: PII and credential detectors (block, redact, log), injection heuristics, an in-process prompt-injection classifier on prompts and tool results (blocking in the Fleet policy), Azure AI Content Safety Prompt Shields and harm categories, streamed output filtering |
| Origin reached around a CDN | `require_header` (e.g. X-Azure-FDID) and trusted-proxy client addresses |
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
`third_party/coreruleset` (v4.32.0). Rules load in this order:

1. `deploy/gateway/waf/fleet-engine.conf` — engine settings, JSON body parsing.
2. `crs-setup.conf.example` — CRS defaults (paranoia level 1, threshold 5).
3. `deploy/gateway/waf/fleet-before-crs.conf` — Fleet tuning.
4. Tuning generated from the security policy (paranoia, thresholds,
   disabled rules, exclusions, methods and content types, globally and per
   site, scoped by Host in phase 1 as CRS documents).
5. CRS rules.

Fleet tuning:

* Methods `GET POST`; content type `application/json` only, for the LLM API.
  Reverse-proxy sites get the CRS defaults (forms, uploads, XML) instead.
* Early blocking, so phase-1 rules stop a request before authentication.
* Prompt bodies of `/v1/chat/completions` and `/v1/completions` are excluded
  from injection rule families (SQLi, XSS, RCE, PHP, LFI/RFI, Java, generic,
  protocol). Prompts legitimately contain code, SQL and markup that the
  backend never executes; inspecting them would block normal use. Headers,
  URI and query strings are still inspected, and the gateway validates the
  body's structure itself. Prompt risks are handled by LLM protection below.

`[waf] mode` is `block` (reject with 403), `detect` (record only) or `off`.
Matches are logged with the rule IDs that detected something, counted in
`fleet_gateway_waf_matches_total{mode}` and
`fleet_gateway_waf_rule_matches_total{rule}`, and recorded in the request log
(`waf` field) and the security audit log. Use `detect` when introducing new
rules or clients.

The rules are updated with `fleet-gateway waf update-crs`: the release's
SHA-256 digest is verified, the new rules must load with the live tuning,
block a known attack and pass an ordinary request before the CRS symlink is
switched, and the gateway is reloaded (and switched back if it refuses). The
smoke test is what caught CRS 4.31's change to `allowed_methods`, which would
otherwise have blocked every request.

The engine is young; the CRS regression suite passes 97.7% of runnable cases
upstream. A managed WAF/DDoS layer in front of the gateway is tracked in
issue #25; when one is used, configure `[edge] trusted_proxies` and
`require_header`.

## Security policy

`/etc/fleet/security.toml` (reloaded on change, on SIGHUP and through the
admin API; a broken file is refused and the previous policy stays) holds
everything above the CRS: IP sets and feeds, geography, ordered rules with
allow, block, log, rate-limit, ban and challenge actions, automatic bans,
bot verification, CRS tuning, deep inspection for proxied sites and LLM
protection. Every decision is written to the security audit log
(`/var/log/fleet/security.jsonl`) with credentials redacted, and can be sent
to Azure Monitor / Microsoft Sentinel, Splunk or an HTTP collector. With
`[security.redis]`, several gateways share rate-limit counters and bans;
when Redis is unavailable each falls back to local state.

LLM protection never logs matched values, only their kinds. Prompts that
are redacted reach the model redacted; blocked prompts never reach it.
Streamed completions are filtered as they flow: text is held back only while
a detector could still match across chunk boundaries, and a blocked span
ends the stream (and the generation) with `finish_reason: content_filter`.

## OAuth and Entra ID

`[[oauth]]` providers accept access tokens from any OAuth 2.0 / OpenID
Connect identity provider. The token's issuer selects the provider, but
nothing in the token is trusted until its signature checks out against that
provider's keys.

* **Key discovery.** OpenID discovery documents must name the configured
  issuer, so a look-alike document cannot point key lookups elsewhere.
* **Audience or scope required.** Every provider needs `audiences` or
  `required_scopes`, so tokens the provider issued for other applications
  are refused.
* **Opaque tokens** are introspected with the gateway's own client
  credentials.
* **Introspection caching.** Active answers are cached for at most
  `cache_secs` and never past the token's expiry, so a revoked token stops
  working within `cache_secs`.
* **Provider outages.** An unreachable introspection endpoint refuses
  requests with 503 and does not lock clients out.

`[entra]` is the Microsoft Entra preset. It accepts Microsoft Entra access
tokens as Azure OpenAI does. Keys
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
