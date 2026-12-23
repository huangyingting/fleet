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

   This deploys the gateway VM, the node groups, and each tenant's actuator
   (published with its code),
   builds release binaries and installs the gateway host. It is idempotent;
   re-run after any change. `infra` and `configure` run the halves.
   A running gateway takes the new binaries and configuration through
   `systemctl reload`, with no connection dropped. When port 22 is closed
   (by policy, say), `configure`, `status` and `create-key` go through Azure
   run-command instead of SSH:
   * the bundle is encrypted with a one-time key;
   * it is put in a private storage account of the gateway's resource
     group, and fetched through a read-only link that expires in an hour;
   * it is deleted once installed.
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
scripts/deploy.py ENV ssh sudo tail -f /var/log/fleet/security.jsonl   # blocks, bans, challenges, LLM findings
```

Controller status lists every node (`ready`, `booting`, `draining`,
`retiring`, `down`, `backed_off`), its power and desired state, the last
actuator action, and active region/quota backoffs. Metrics:

* gateway (`127.0.0.1:9101/metrics`, admin token): requests, latency, TTFB,
  tokens, rejections by reason, WAF matches, security decisions and rule
  matches, policy reloads, per-node in-flight, prompt-injection classifier
  latency and results;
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

**WAF false positive.** Find the rule IDs in the security audit log
(`waf_rules`) or the request log (`waf` field) and add a targeted exclusion
to `[waf]` in `deploy/gateway/security.toml` (for example
`exclusions = [{ rules = ["942100"], target = "ARGS:input" }]`; JSON
arguments use ModSecurity v2 names, so `{"input": ...}` is `ARGS:input` and
`{"a": {"b": ...}}` is `ARGS:a.b`), then
run `configure`. For a quick stop-gap, set `waf_mode = "detect"`.

**Change the security policy.** Edit `deploy/gateway/security.toml` and run
`configure`, or edit `/etc/fleet/security.toml` on the gateway for an
immediate change (it is reloaded within two seconds; a broken file is
refused and the previous policy stays in force — check
`journalctl -u fleet-gateway`). The repository copy wins at the next
`configure`.

**Ban or unban an address.**

```bash
TOKEN=$(sudo cat /etc/fleet/secrets/gateway-admin.token)
curl -H "Authorization: Bearer $TOKEN" 127.0.0.1:9101/admin/v1/security/bans
curl -X PUT -H "Authorization: Bearer $TOKEN" -d '{"secs":86400,"reason":"abuse report"}' \
  -H 'content-type: application/json' 127.0.0.1:9101/admin/v1/security/bans/203.0.113.9
curl -X DELETE -H "Authorization: Bearer $TOKEN" 127.0.0.1:9101/admin/v1/security/bans/203.0.113.9
```

**Update the OWASP Core Rule Set.** On the gateway:
`sudo fleet-gateway waf update-crs` (verifies, tests, switches and reloads;
`sudo fleet-gateway waf rollback` returns to the previous release). For
weekly updates: `sudo systemctl enable --now fleet-crs-update.timer`. A
`configure` never downgrades a newer CRS installed this way.

**Prompt-injection classifier.** `configure` downloads the model to
`/var/lib/fleet/models/prompt-injection` and checks it against pinned
SHA-256 digests. If the download fails, the install stops before the
gateway restarts.

* **False positives:** blocked prompts appear in the security audit log with
  `injection_model`. Set `action = "log"` in `[llm.injection_model]` while
  investigating, or raise `threshold`. To score a text by hand, run
  `fleet-gateway guard score --dir /var/lib/fleet/models/prompt-injection`.
* **Timeouts:** `results_total{result="timeout"}` rising means
  classifications are queueing; requests still pass (`fail_open`). Raise
  `max_concurrency` on a larger VM.

**Kernel packet filter (XDP).** `fleet-xdp.service` attaches the gateway's
XDP filter to `eth0`. It drops the gateway's bans and the Spamhaus lists in
the network driver, and caps each source at 50 new connections a second.

* **Status:** `sudo fleet-gateway xdp status` shows the counters
  (`denied`, `syn_limited`, ...), and `journalctl -u fleet-xdp` the updates.
* **Fail-open:** if the service stops for any reason, the filter is
  detached and traffic flows unfiltered.
* **Turn it off:** `sudo systemctl disable --now fleet-xdp`.
* **A legitimate source is limited** (`syn_limited` rising for a
  partner's NAT, say): add it to `[xdp] allow`, or raise
  `xdp_syn_per_second` in the environment, then run `configure`.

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
| Node stuck `booting` | VM running but agent not heartbeating | Check node boot diagnostics and serial log; WireGuard handshake (`sudo wg show` on the gateway) |
| Gateway returns 503 `no_capacity` | No ready node for the model | See controller status |

## Tear down

```bash
scripts/deploy.py deploy/environments/<env>.local.json destroy --yes
```

Deletes every resource group of the environment.
