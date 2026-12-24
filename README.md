# Fleet

Fleet serves open-source LLMs from Azure Spot GPU VMs spread across several
Asian regions and several Microsoft Entra tenants. A fixed, non-Spot gateway VM
terminates client traffic, routes requests to healthy nodes, records usage, and
keeps capacity available by restarting or replacing evicted Spot VMs.

```
clients ── HTTPS ──▶ gateway VM (on-demand)
                     ├─ fleet-gateway      (Rust: TLS, WAF, security policy, auth, quotas, routing, SSE)
                     ├─ fleet-controller   (Rust control plane: replica targets, failover)
                     └─ WireGuard hub      (nodes dial out; no inbound on nodes)
                               │                         │ HTTPS + function key
                               ▼                         ▼
                 Spot nodes (per tenant/region)   fleet-actuator Function (per tenant,
                 ├─ fleet-node-agent              managed identity → ARM start/deallocate)
                 └─ vLLM (phase 1: fleet-mock-llm)
```

| Path | Contents |
| --- | --- |
| `crates/fleet-common` | Shared protocol types between gateway, controller, and node agent |
| `crates/fleet-core` | Gateway core: reverse proxy and WAF, TLS and certificates, edge protection, XDP, extension API |
| `crates/fleet-auth` | Gateway module: API keys, OAuth / OpenID Connect, Entra ID |
| `crates/fleet-llm` | Gateway module: OpenAI-compatible LLM API, model routing, quotas, prompt protection |
| `crates/fleet-wasm` | Gateway module: proxy-wasm plugins (Envoy / Istio ABI) in a WebAssembly sandbox |
| `crates/fleet-gateway` | The Fleet gateway: core + auth + LLM + plugins (`fleet-gateway` binary, integration tests) |
| `crates/fleet-edge` | Reverse proxy and WAF with auth and plugins, without the LLM API (`fleet-edge` binary) |
| `crates/fleet-controller` | Capacity reconciler and actuator client |
| `crates/fleet-node-agent` | Eviction notices, readiness, heartbeats |
| `crates/fleet-guard` | Pure-Rust DeBERTa inference for the gateway's prompt-injection classifier |
| `crates/fleet-mock-llm` | OpenAI-compatible simulator used until vLLM is deployed |
| `actuator/` | Per-tenant Azure Function (Python) that owns all VM power actions |
| `infra/` | Bicep for the gateway, actuators, and Spot node groups |
| `deploy/` | WAF tuning, systemd units, node cloud-init, environments |
| `scripts/` | Build and deployment orchestration |
| `docs/` | Architecture, security, and operations |
| `third_party/coreruleset` | OWASP CRS v4.32.0 rules (Apache-2.0) |

Documentation: [architecture](docs/architecture.md),
[security](docs/security.md), [operations](docs/operations.md), and the
[gateway guide](docs/gateway.md) — the gateway also runs standalone on any
Linux VM as a Caddy replacement (automatic HTTPS, WAF, reverse proxy, LLM API
with API key, OAuth / OpenID Connect and Entra ID auth, and model routing). Release package:
`scripts/package-gateway.sh`. How its performance was measured and tuned
against nginx and Caddy: [performance tuning](docs/performance-tuning.md).

Development:

```bash
cargo test --workspace
(cd actuator && python -m unittest discover -s tests)
python scripts/local-e2e.py      # gateway + controller + fake actuators + simulated nodes
```
