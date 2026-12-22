# Operations

## Prerequisites

Operator machine: Azure CLI (logged in to every tenant used), Rust toolchain,
WireGuard tools (`wg`), OpenSSH, Python 3.12.

## Deploy

1. Copy `deploy/environments/example.json` to
   `deploy/environments/<env>.local.json` (git-ignored) and fill in
   subscriptions, regions and node groups. `deployer_cidrs` must contain the
   operator's public IP.
2. Run:

   ```bash
   scripts/deploy.py deploy/environments/<env>.local.json up
   ```

   This deploys the gateway VM, node groups, re-deploys the gateway NSG with
   the node groups' NAT IPs, deploys and publishes each tenant's actuator,
   builds release binaries and installs the gateway host. It is idempotent;
   re-run after any change. `infra` and `configure` run the halves.
3. Create an API key:

   ```bash
   scripts/deploy.py deploy/environments/<env>.local.json create-key alice --rpm 600
   ```

## Observe

```bash
scripts/deploy.py ENV status                       # controller view
scripts/deploy.py ENV ssh 'curl -s -H "Authorization: Bearer $(sudo cat /etc/fleet/secrets/gateway-admin.token)" localhost:9101/metrics'
scripts/deploy.py ENV ssh sudo journalctl -u fleet-controller -f
scripts/deploy.py ENV ssh sudo tail -f /var/log/fleet/requests.jsonl
```

Controller status lists every node (`ready`, `booting`, `draining`,
`retiring`, `down`, `backed_off`), its power and desired state, the last
actuator action, and active region/quota backoffs. Metrics:

* gateway (`127.0.0.1:9101/metrics`, admin token): requests, latency, TTFB,
  tokens, rejections by reason, WAF matches, per-node in-flight;
* controller (`127.0.0.1:9102/metrics`): node status, ready/selected/target
  replicas, evictions, start failures by class, backoffs, recovery time.

## Common tasks

**Add nodes or a region.** Add a node group to the environment and run `up`.
New tunnel addresses and WireGuard peers are rendered automatically.

**Change replicas.** Edit `models` and run `configure`.

**Release new node binaries.** Run `configure`; nodes pick up new binaries on
their next boot (eviction or deallocation). To roll immediately, reboot nodes
one at a time.

**Revoke a key.**
`ssh` to the gateway and run
`sudo -u fleet fleet-gateway keys --file /var/lib/fleet/gateway/keys.json revoke <id>`.
The gateway reloads the file within two seconds.

**WAF false positive.** Switch `waf_mode` to `detect`, run `configure`, find
the rule IDs in the request log (`waf` field), add a targeted exclusion to
`deploy/gateway/waf/fleet-before-crs.conf`, and switch back to `block`.

**Eviction drill.** `az vm simulate-eviction -g <node rg> -n fleet-<node>`
sends a real `Preempt` notice ~30 s before eviction. Watch `status`: the node
becomes `draining`, a replacement in another region is selected, and the
evicted region enters backoff.

**Rotate the gateway admin token or backend key.** Delete the file under
`.secrets/<env>/` and run `up` (node custom data changes for the backend key,
so node VMs are re-created).

## Failure handling

| Symptom | Meaning | Action |
| --- | --- | --- |
| `fleet_controller_actuator_errors_total{op="desired"}` rising, log says *fenced* | Another controller with a newer epoch exists | Stop the stale controller |
| Model `ready < target` with nodes `backed_off` | Capacity or quota exhausted in candidate regions | Add node groups in other regions/tenants or raise quota |
| Node stuck `booting` | VM running but agent not heartbeating | Check node boot diagnostics; WireGuard reachability (NAT IP in gateway NSG) |
| Gateway returns 503 `no_capacity` | No ready node for the model | See controller status |

## Tear down

```bash
scripts/deploy.py deploy/environments/<env>.local.json destroy --yes
```

Deletes every resource group of the environment.
