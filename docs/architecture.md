# Architecture

Fleet serves OpenAI-compatible LLM APIs from Azure Spot VMs in several Asian
regions and several Microsoft Entra tenants. Spot capacity disappears without
warning; Fleet keeps each model at its replica target by draining evicted
nodes and starting replacements elsewhere.

## Components

```
clients ── HTTPS :443 ──▶ gateway VM (on-demand, fixed public IP)
                          ├─ fleet-gateway     TLS, WAF, auth, quotas, routing, SSE
                          ├─ fleet-controller  capacity planner
                          └─ WireGuard hub     10.77.0.1, UDP 51820
                                  ▲                      │ HTTPS + function key
             tunnel (nodes dial out)                     ▼
  Spot node (per tenant/region)              fleet-actuator Function (per tenant)
  ├─ fleet-node-agent  :9100                 managed identity → ARM start/deallocate
  └─ model backend     :8000 (vLLM; phase 1: fleet-mock-llm)
```

| Component | Runs on | Responsibility |
| --- | --- | --- |
| `fleet-gateway` | gateway VM | TLS (ACME), WAF (OWASP CRS), API keys, per-key and per-IP limits, request validation, backend selection, streaming, metrics, request log. Built from `fleet-core` (proxy, WAF, edge) with the `fleet-auth` and `fleet-llm` modules ([extensions.md](extensions.md)) |
| `fleet-controller` | gateway VM | Desired capacity per model, eviction handling, region/quota backoff, replacement, node table for the gateway, desired power state for actuators |
| `fleet-actuator` | Azure Function, one per tenant | The only principal that changes VM power state in its tenant, using the Function's managed identity |
| `fleet-node-agent` | every node | Watches Azure Scheduled Events, probes the local backend, heartbeats to the controller |
| `fleet-mock-llm` | every node (phase 1) | OpenAI-compatible simulator with vLLM's streaming, usage and abort behaviour |

Managed identities are tenant-bound and some tenants forbid app registrations,
so no central process can control every VM. The controller therefore decides
and each tenant's actuator executes.

## Request path

1. TCP accept: global and per-IP connection caps; TLS handshake timeout.
2. HTTP: header read timeout, header size limit, HTTP/2 stream limit.
3. Per-IP request budget, then WAF on the request line and headers (requests
   without a body are evaluated completely here).
4. Authentication (SHA-256 key lookup) with per-IP lockout after repeated
   failures.
5. Content type and query checks, body read with size and time limits, WAF on
   the body (prompt fields excluded from injection rules), structural
   validation and bounds on cost-driving parameters.
6. Per-key request, token and concurrency limits; global concurrency cap.
7. Backend choice: power-of-two-choices on in-flight requests among `ready`
   nodes; nodes with recent failures are avoided.
8. Streams are forwarded event by event. Retries happen only before any byte
   reaches the client. A client disconnect closes the backend connection,
   which makes vLLM abort the generation.
9. One metrics update and one request-log record per request.

## Capacity control

The controller ticks every second and plans from:

* **heartbeats** from node agents (ready, backend health, eviction notice);
* **power states** from actuators (batched per subscription; every 60 s, or
  15 s while nodes are in transition);
* **persisted memory**: which nodes are selected, draining, retiring, backed
  off, and region/quota backoffs.

Rules:

* Each model keeps `replicas` nodes selected. Selected nodes stay selected
  until they fail (no eager rebalancing).
* New capacity prefers regions with the fewest selected nodes, then priority.
* An eviction notice (`Preempt`) drains the node: removed from routing for new
  requests, left out of desired state so nothing deallocates it while it
  finishes, and its region enters an escalating, jittered backoff. A
  replacement starts in another region immediately.
* Start failures are classified by the actuator: capacity → region backoff,
  quota → backoff of that tenant's region, others → node backoff.
* A selected node that does not become ready within `boot_timeout_secs`, or
  stays unready for `unhealthy_timeout_secs`, is replaced and backed off.
* A surplus ready node retires: it drains for `retire_grace_secs` before it is
  deallocated.

### Fencing

Every controller start increments a persisted **epoch**; every change to an
actuator's desired state increments a persisted **generation**. Actuators
reject requests with an older epoch, or an older generation within the same
epoch, so a stale controller can never override a newer one. Node-table
versions embed the epoch, so a restarted controller always supersedes the
gateway's current table.

### When the controller is down

The gateway keeps routing with its last node table. Each actuator's timer
re-applies the last desired state every two minutes, restarting evicted VMs
that should run. After `controller_silence_limit_seconds` (default one day)
without controller contact, the timer stops starting VMs but still
deallocates, so an abandoned fleet stops costing money.

## Actuator

* `GET /api/v1/states` — power states for the inventory (one
  `statusOnly` list per subscription) and the outcome of the last action.
* `PUT /api/v1/desired` — `{epoch, generation, vms: {name: running|deallocated}}`.
  Persisted to Blob (ETag concurrency) before any action; VMs absent from the
  map are left alone.
* Starts and deallocations are begun, never awaited. The async-operation URL
  is stored and resolved on later calls, which is how asynchronous Spot
  allocation failures are classified.
* Only VMs whose observed state differs from desired are touched. RunCommand
  is never used, so cost does not grow with VM count.

## Networking

* Gateway NSG: 443 from the internet; UDP 51820 (WireGuard) from the
  internet; SSH only from operator CIDRs; everything else denied. Host
  nftables mirror these rules. WireGuard does not answer packets without a
  valid peer key, so the open port is not discoverable; it cannot be
  restricted by source because node egress IPs change.
* Nodes: no public IP, NSG denies all inbound, egress through Azure default
  outbound access (no cost, no inbound path). A per-node public IP mode
  (`outbound_mode: "publicIp"`, NSG still deny-all) exists as a fallback.
  WireGuard is dialled from the node; the node firewall admits only the hub
  (10.77.0.1) to ports 8000 and 9100. The hub does not forward, so nodes
  cannot reach each other.
* Actuators: callable only from the gateway's public IP (access
  restrictions) with a function key; the deployment endpoint only from
  operator CIDRs.
* Actuator storage (`network_mode`):
  * `private` (default): the Function has its own VNet and VNet
    integration; its storage account has public network access disabled
    and is reached through a Blob private endpoint (about $7.8/month per
    tenant for the endpoint and its private DNS zone). Required in tenants
    whose governance policies disable storage public access, and used
    everywhere for consistency.
  * `public`: storage reachable over the internet with Microsoft Entra
    authorization only (shared keys disabled); no private endpoint cost.
    Only for tenants without such policies; `scripts/deploy.py` stops with
    an explicit error if a policy disabled public access anyway.

## Tunnel addressing

Node group *g* (1-based, in environment order) uses `10.77.g.0/24`; node *i*
of the group is `10.77.g.(10+i)`. The controller identifies a node by the
tunnel source address of its heartbeat, which WireGuard authenticates.
