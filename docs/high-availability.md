# High availability

One gateway is one point of failure: every site goes down with it. Two or
more gateways, sharing their state, remove it.

## What the gateways share

With `[security.redis]`, instances share everything that decides a
request's fate:

| Shared | How |
| --- | --- |
| Bans, network bans, throttles, JA4 bans, flagged networks | Redis hashes, announced over pub/sub (`tests/shared_state.rs`) |
| Rate-limit and auto-ban counters, behaviour detector counts | one Redis counter per window |
| Reputation scores | summed in Redis (an atomic decay-and-add) |
| The under-attack mode | a Redis key, announced |
| Policy versions (canary, then all) | Redis, announced; each instance reports its version |
| Virtual patches | Redis, announced |

Each XDP guard follows its own gateway's enforcement stream, so a ban made
on one instance reaches every instance's driver within moments.

Kept per instance: per-second throttle and under-attack budgets, distinct
path counts (scraping), API inventories, rule statistics, UDP sessions,
the console's recent events (the audit log and SIEM export have them all).

```toml
[security.redis]
url = "rediss://wafi-state.japaneast.redis.azure.net:10000"   # Azure Managed Redis
managed_identity_object_id = "<the gateway VM's principal id>"  # Entra auth, no keys
key_prefix = "wafi:"
```

When Redis is unavailable each instance falls back to local state and
keeps serving.

## Deploying several gateways

The environment's `gateway` takes:

```json
"gateway": {
  "instances": 2,
  "zones": ["1", "2"],
  "load_balancer": "none"
}
```

`scripts/deploy.py ENV.json infra` creates the VMs (`<name>`,
`<name>-1`, ...). `configure` installs the same bundle on every one (through
Azure run-command). The first instance keeps the single gateway's resource
names, so an existing deployment grows without being recreated.

**Zones** spread VMs over availability zones. They apply to new VMs only: an
existing VM without a zone cannot move into one.

## Getting clients to them

| | `none` (default) | `standard` |
| --- | --- | --- |
| Entry | one public IP per VM; a DNS name with all of them (A records), or a DNS-based traffic manager | one public IP (the load balancer's), health probe on TCP 443 every 5 s |
| Failover | clients retry another address; DNS TTL bounds the switch | seconds: a failed probe takes a VM out |
| Client address | preserved | preserved (a layer-4 balancer) |
| Cost | nothing more | Standard Load Balancer: at list prices about US$0.025 an hour for the first five rules (about US$18 a month) plus US$0.005 per GB processed; check the Azure pricing page for the region |

With `standard`, the load balancer's IP takes the DNS label; the VMs get
`<label>-<i>`. Moving an existing gateway behind a load balancer moves its
label: deploy once with the new layout under a temporary label, switch DNS,
then rename. The VMs keep their own public IPs for outbound traffic and
administration. The XDP guard always lets Azure's health probes (from
168.63.129.16) through.

Azure Managed Redis adds its own cost (the smallest Balanced tier is a few
tens of US dollars a month). A Redis on one of the gateways is cheaper but
is again a single point of failure for the shared state; the gateways still
serve without it.

## Checking a layout without deploying

```bash
az deployment group what-if -g <rg> --template-file infra/gateway/main.bicep \
  --parameters name=<name> dnsLabel=<label> sshPublicKey=... adminSourceCidrs='[...]' \
               instanceCount=2 loadBalancer=standard zones='["1","2"]'
```

What-if is free: it lists what would be created, changed or left alone.
