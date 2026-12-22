# Fleet

Fleet serves open-source LLMs from Azure Spot GPU VMs spread across several
Asian regions and several Microsoft Entra tenants. A fixed, non-Spot gateway VM
terminates client traffic, routes requests to healthy nodes, records usage, and
keeps capacity available by restarting or replacing evicted Spot VMs.

```
clients ── HTTPS ──▶ gateway VM (on-demand)
                     ├─ Caddy + Coraza WAF (TLS, OWASP CRS, edge rate limits)
                     ├─ fleet-gateway      (Rust data plane: auth, quotas, routing, SSE)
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
| `crates/fleet-gateway` | OpenAI-compatible gateway |
| `crates/fleet-controller` | Capacity reconciler and actuator client |
| `crates/fleet-node-agent` | Eviction notices, readiness, heartbeats |
| `crates/fleet-mock-llm` | OpenAI-compatible simulator used until vLLM is deployed |
| `actuator/` | Per-tenant Azure Function (Python) that owns all VM power actions |
| `infra/` | Bicep for the gateway, actuators, and Spot node groups |
| `deploy/` | Host configuration: Caddy/WAF, systemd units, cloud-init |
| `scripts/` | Build and deployment orchestration |
| `docs/` | Architecture, security, and operations |

See [docs/architecture.md](docs/architecture.md) for the design.
