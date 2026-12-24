#!/usr/bin/env python3
"""WaFi deployment orchestration (idempotent).

    scripts/deploy.py ENV.json up            # infra + configure
    scripts/deploy.py ENV.json infra         # Azure resources only
    scripts/deploy.py ENV.json configure     # build, render, install gateway host
    scripts/deploy.py ENV.json status        # controller status
    scripts/deploy.py ENV.json create-key NAME [--rpm N --tpm N --concurrency N]
    scripts/deploy.py ENV.json ssh [COMMAND...]
    scripts/deploy.py ENV.json lock-origin --nsg-resource-group RG --nsg NSG --ports 443,8080 [--source CIDR ...] [--dry-run]
    scripts/deploy.py ENV.json ddos enable|disable|status [--yes] [--dry-run]
    scripts/deploy.py ENV.json destroy --yes

Secrets (SSH key, WireGuard keys, tokens, function keys) live in
.secrets/<env>/ and never enter the repository. See
deploy/environments/example.json for the environment format.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import secrets
import shutil
import subprocess
import sys
import tarfile
import time
import zipfile
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
ADMIN_USER = "wafiadmin"
HUB_IP = "10.77.0.1"
WG_PORT = 51820
NODE_BINARIES = ["wafi-node-agent", "wafi-mock-llm"]
GATEWAY_BINARIES = ["wafi-gateway", "wafi-controller"]


def log(msg: str) -> None:
    print(f"\033[1;34m==>\033[0m {msg}", flush=True)


def run(cmd: list[str], *, capture: bool = True, check: bool = True, input: str | None = None) -> str:
    result = subprocess.run(cmd, capture_output=capture, text=True, input=input)
    if check and result.returncode != 0:
        detail = (result.stderr or result.stdout or "").strip() if capture else ""
        raise SystemExit(f"command failed ({result.returncode}): {' '.join(cmd[:6])} ...\n{detail}")
    return result.stdout if capture else ""


def az(*args: str, subscription: str | None = None, output: str = "json"):
    cmd = ["az", *args, "--only-show-errors", "-o", output]
    if subscription:
        cmd += ["--subscription", subscription]
    out = run(cmd)
    if output == "json":
        return json.loads(out) if out.strip() else None
    return out.strip()


@dataclass
class Node:
    id: str
    tenant: str
    group: str
    subscription: str
    resource_group: str
    region: str
    model: str
    priority: int
    tunnel_ip: str

    @property
    def vm_name(self) -> str:
        return f"wafi-{self.id}"


class Env:
    def __init__(self, path: str):
        self.path = Path(path)
        self.cfg = json.loads(self.path.read_text())
        self.name = self.cfg["name"]
        self.secrets = ROOT / ".secrets" / self.name
        self.work = ROOT / ".deploy" / self.name
        self.secrets.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.work.mkdir(parents=True, exist_ok=True)
        self.state_path = self.secrets / "state.json"
        self.state = json.loads(self.state_path.read_text()) if self.state_path.exists() else {}

    def save_state(self) -> None:
        self.state_path.write_text(json.dumps(self.state, indent=2))
        os.chmod(self.state_path, 0o600)

    @property
    def gateway(self) -> dict:
        return self.cfg["gateway"]

    def nodes(self) -> list[Node]:
        nodes = []
        group_index = 0
        for tenant in self.cfg["tenants"]:
            for group in tenant["node_groups"]:
                group_index += 1
                for i in range(1, group["count"] + 1):
                    nodes.append(Node(
                        id=f"{group['name']}-{i}",
                        tenant=tenant["name"],
                        group=group["name"],
                        subscription=tenant["subscription"],
                        resource_group=group["resource_group"],
                        region=group["location"],
                        model=group["model"],
                        priority=group.get("priority", 0),
                        tunnel_ip=f"10.77.{group_index}.{10 + i}",
                    ))
        return nodes

    # ------------------------------------------------------------ secrets
    def secret(self, name: str, generate) -> str:
        path = self.secrets / name
        if not path.exists():
            path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            path.write_text(generate() + "\n")
            os.chmod(path, 0o600)
        return path.read_text().strip()

    def wg_private(self, name: str) -> str:
        return self.secret(f"wg/{name}.key", lambda: run(["wg", "genkey"]).strip())

    def wg_public(self, name: str) -> str:
        return run(["wg", "pubkey"], input=self.wg_private(name) + "\n").strip()

    def ssh_key(self) -> Path:
        key = self.secrets / "ssh_ed25519"
        if not key.exists():
            run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", f"wafi-{self.name}", "-f", str(key)])
        return key

    def admin_token(self) -> str:
        return self.secret("gateway-admin.token", lambda: secrets.token_urlsafe(32))

    def backend_key(self) -> str:
        return self.secret("backend.key", lambda: secrets.token_urlsafe(32))


# ---------------------------------------------------------------- Azure
def deploy_template(env: Env, *, subscription: str, resource_group: str, location: str,
                    template: str, name: str, params: dict) -> dict:
    az("group", "create", "-n", resource_group, "-l", location,
       "--tags", "project=wafi", f"wafi-env={env.name}", subscription=subscription)
    params_file = env.work / f"{name}.parameters.json"
    params_file.write_text(json.dumps({
        "$schema": "https://schema.management.azure.com/schemas/2019-04-01/deploymentParameters.json#",
        "contentVersion": "1.0.0.0",
        "parameters": {k: {"value": v} for k, v in params.items()},
    }))
    os.chmod(params_file, 0o600)
    try:
        result = az("deployment", "group", "create", "-g", resource_group, "-n", name,
                    "--template-file", str(ROOT / template), "--parameters", f"@{params_file}",
                    subscription=subscription)
    finally:
        params_file.unlink(missing_ok=True)  # may hold secure custom data
    return {k: v["value"] for k, v in (result["properties"].get("outputs") or {}).items()}


def gateway_params(env: Env) -> dict:
    gw = env.gateway
    return {
        "location": gw["location"],
        "dnsLabel": gw["dns_label"],
        "vmSize": gw.get("vm_size", "Standard_B2als_v2"),
        "osDiskSizeGB": gw.get("os_disk_gb", 32),
        "osDiskType": gw.get("os_disk_type", "StandardSSD_LRS"),
        "sshPublicKey": env.ssh_key().with_suffix(".pub").read_text().strip(),
        "adminSourceCidrs": env.cfg["deployer_cidrs"],
        # Azure DDoS IP Protection (about US$199 a month) and HTTP/3: off
        # unless the environment asks.
        "ddosIpProtection": bool(gw.get("ddos_ip_protection", False)),
        "http3": bool(gw.get("http3", False)),
        # Resources already deployed keep their names.
        **({"name": gw["name"]} if gw.get("name") else {}),
        # Several gateways (docs/high-availability.md): they need
        # [security.redis] to share state.
        "instanceCount": int(gw.get("instances", 1)),
        "zones": [str(z) for z in gw.get("zones", [])],
        "loadBalancer": gw.get("load_balancer", "none"),
    }


def deploy_gateway(env: Env) -> None:
    gw = env.gateway
    log(f"gateway VM in {gw['location']}")
    outputs = deploy_template(env, subscription=gw["subscription"], resource_group=gw["resource_group"],
                              location=gw["location"], template="infra/gateway/main.bicep",
                              name="wafi-gateway", params=gateway_params(env))
    env.state["gateway_ip"] = outputs["publicIp"]
    env.state["gateway_fqdn"] = outputs["fqdn"]
    # Grant roles to this principal for managed-identity integrations.
    env.state["gateway_principal_id"] = outputs.get("principalId", "")
    env.state["gateway_instances"] = outputs.get("instances", [])
    env.save_state()
    log(f"gateway {outputs['fqdn']} ({outputs['publicIp']})")


def render_node_cloud_init(env: Env, node: Node) -> str:
    """Render once per node and reuse: Azure rejects any change to an existing
    VM's custom data, so later template edits apply to new nodes only."""
    stored = env.secrets / "nodes" / f"{node.id}.cloud-init.yaml"
    fresh = _render_node_cloud_init(env, node)
    if stored.exists():
        current = stored.read_text()
        if current != fresh:
            log(f"note: {node.id} keeps its original cloud-init; re-create the VM to apply template changes")
        return current
    stored.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    stored.write_text(fresh)
    os.chmod(stored, 0o600)
    return fresh


def _render_node_cloud_init(env: Env, node: Node) -> str:
    text = (ROOT / "deploy/node/cloud-init.yaml").read_text()
    values = {
        "WG_PRIVATE_KEY": env.wg_private(node.id),
        "TUNNEL_IP": node.tunnel_ip,
        "HUB_PUBLIC_KEY": env.wg_public("hub"),
        "HUB_ENDPOINT": f"{env.state['gateway_ip']}:{WG_PORT}",
        "NODE_ID": node.id,
        "MODEL": node.model,
        "BACKEND_KEY": env.backend_key(),
    }
    for key, value in values.items():
        text = text.replace(f"@@{key}@@", value)
    assert "@@" not in text, "unrendered placeholder in node cloud-init"
    return text


def deploy_node_groups(env: Env) -> None:
    import base64

    for tenant in env.cfg["tenants"]:
        for group in tenant["node_groups"]:
            nodes = [n for n in env.nodes() if n.tenant == tenant["name"] and n.group == group["name"]]
            log(f"node group {group['name']}: {len(nodes)} Spot VMs in {group['location']} ({tenant['name']})")
            custom = {n.id: base64.b64encode(render_node_cloud_init(env, n).encode()).decode() for n in nodes}
            deploy_template(env, subscription=tenant["subscription"], resource_group=group["resource_group"],
                                      location=group["location"], template="infra/nodes/main.bicep",
                                      name=f"wafi-nodes-{group['name']}", params={
                                          "location": group["location"],
                                          "groupName": group["name"],
                                          "nodeNames": [n.id for n in nodes],
                                          "vmSize": group.get("vm_size", "Standard_B2ats_v2"),
                                          "osDiskSizeGB": group.get("os_disk_gb", 32),
                                          "sshPublicKey": env.ssh_key().with_suffix(".pub").read_text().strip(),
                                          "nodeCustomData": custom,
                                          "outboundMode": group.get("outbound_mode", "default"),
                                      })


def actuator_package(env: Env) -> Path:
    path = env.work / "actuator.zip"
    src = ROOT / "actuator"
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as z:
        for rel in ["function_app.py", "host.json", "requirements.txt"]:
            z.write(src / rel, rel)
        for file in sorted((src / "wafi_actuator").glob("*.py")):
            z.write(file, f"wafi_actuator/{file.name}")
    return path


def publish_function(subscription: str, base_url: str, package: Path) -> None:
    """Zip-deploy with remote build through the app's deployment (SCM) site.

    Uses a token from the subscription's own tenant; `az functionapp
    deployment source config-zip` uses the CLI's default tenant and is
    rejected for apps in other tenants.
    """
    import urllib.error
    import urllib.request

    host = base_url.split("://", 1)[1].split("/", 1)[0]
    name, rest = host.split(".", 1)
    scm = f"https://{name}.scm.{rest}"
    token = az("account", "get-access-token", "--subscription", subscription, "--query", "accessToken", output="tsv")
    headers = {"Authorization": f"Bearer {token}"}
    for attempt in range(6):
        req = urllib.request.Request(f"{scm}/api/publish?RemoteBuild=true&Deployer=wafi", data=package.read_bytes(),
                                     method="POST", headers={**headers, "Content-Type": "application/zip"})
        try:
            with urllib.request.urlopen(req, timeout=300) as resp:
                location = resp.headers.get("Location") or f"{scm}/api/deployments/latest"
            break
        except urllib.error.HTTPError as e:
            # Fresh apps and new role assignments take a few minutes to settle.
            detail = e.read().decode(errors="replace")[:300]
            if attempt == 5:
                raise SystemExit(f"publish to {name} failed: HTTP {e.code} {detail}")
            log(f"publish attempt {attempt + 1} returned HTTP {e.code}; retrying")
            time.sleep(30)
    for _ in range(90):
        time.sleep(10)
        try:
            with urllib.request.urlopen(urllib.request.Request(location, headers=headers), timeout=60) as resp:
                status = json.loads(resp.read() or b"{}")
        except urllib.error.HTTPError as e:
            if e.code in (202, 404):
                continue
            raise
        if status.get("complete") or status.get("status") in (3, 4):
            if status.get("status") != 4:
                raise SystemExit(f"publish to {name} failed: {status.get('status_text') or status}")
            return
    raise SystemExit(f"publish to {name} did not finish")


def deploy_actuators(env: Env) -> None:
    nodes = env.nodes()
    actuators = env.state.setdefault("actuators", {})
    package = actuator_package(env)
    for tenant in env.cfg["tenants"]:
        name, sub = tenant["name"], tenant["subscription"]
        vms = [{"name": n.id, "subscription_id": sub, "resource_group": n.resource_group, "vm_name": n.vm_name}
               for n in nodes if n.tenant == name]
        groups = sorted({n.resource_group for n in nodes if n.tenant == name})
        log(f"actuator for tenant {name} ({len(vms)} VMs, network mode {tenant.get('network_mode', 'private')})")
        outputs = deploy_template(env, subscription=sub, resource_group=tenant["resource_group"],
                                  location=tenant["location"], template="infra/actuator/main.bicep",
                                  name="wafi-actuator", params={
                                      "tenantName": name,
                                      "location": tenant["location"],
                                      "actuatorConfig": {"tenant": name, "vms": vms},
                                      "vmResourceGroups": [{"subscriptionId": sub, "resourceGroup": g} for g in groups],
                                      "gatewayPublicIp": env.state["gateway_ip"],
                                      "deployerSourceCidrs": env.cfg["deployer_cidrs"],
                                      "networkMode": tenant.get("network_mode", "private"),
                                  })
        app = outputs["functionAppName"]
        rg = tenant["resource_group"]
        if tenant.get("network_mode", "private") == "public":
            access = az("storage", "account", "show", "-g", rg, "-n", outputs["storageAccountName"],
                        "--query", "publicNetworkAccess", subscription=sub, output="tsv")
            if access != "Enabled":
                raise SystemExit(
                    f"tenant {name}: a governance policy set storage public network access to {access}; "
                    f'set "network_mode": "private" for this tenant and re-run')
        # Re-bind deployment storage once the identity's Blob role exists.
        az("functionapp", "deployment", "config", "set", "-g", rg, "-n", app,
           "--deployment-storage-name", outputs["storageAccountName"],
           "--deployment-storage-container-name", outputs["deploymentContainer"],
           "--deployment-storage-auth-type", "SystemAssignedIdentity", subscription=sub)
        # The first upload to network-restricted deployment storage fails until
        # the app restarts onto its VNet integration.
        az("functionapp", "restart", "-g", rg, "-n", app, subscription=sub, output="none")
        time.sleep(20)
        log(f"publishing actuator code to {app}")
        publish_function(sub, outputs["functionBaseUrl"], package)
        key = None
        for _ in range(30):
            functions = az("functionapp", "function", "list", "-g", rg, "-n", app, subscription=sub) or []
            names = {f["name"].split("/")[-1] for f in functions}
            if {"states", "desired", "reconcile"} <= names:
                key = az("functionapp", "keys", "list", "-g", rg, "-n", app,
                         "--query", "functionKeys.default", subscription=sub, output="tsv")
                if key:
                    break
            time.sleep(10)
        if not key:
            raise SystemExit(f"actuator {app} did not register its functions")
        (env.secrets / f"actuator-{name}.key").write_text(key + "\n")
        os.chmod(env.secrets / f"actuator-{name}.key", 0o600)
        actuators[name] = {"app": app, "url": outputs["functionBaseUrl"], "subscription": sub, "resource_group": rg}
        env.save_state()


def infra(env: Env) -> None:
    for tool in ["az", "wg", "ssh-keygen"]:
        if shutil.which(tool) is None:
            raise SystemExit(f"{tool} is required")
    env.ssh_key()
    deploy_gateway(env)
    deploy_node_groups(env)
    deploy_actuators(env)


# ---------------------------------------------------------------- gateway host
def render_gateway_toml(env: Env) -> str:
    gw = env.gateway
    contact = f'contact = "{gw["acme_contact"]}"\n' if gw.get("acme_contact") else ""
    entra = ""
    if gw.get("entra"):
        e = gw["entra"]
        quoted = lambda items: ", ".join(json.dumps(i) for i in items)  # noqa: E731
        entra = (
            "\n[entra]\n"
            f"tenants = [{quoted(e['tenants'])}]\n"
            f"audiences = [{quoted(e['audiences'])}]\n"
            f"allowed_object_ids = [{quoted(e.get('allowed_object_ids', []))}]\n"
            f"required_roles = [{quoted(e.get('required_roles', []))}]\n"
        )
    http3 = "http3 = true\n" if gw.get("http3") else ""
    return f"""# Rendered by scripts/deploy.py
listen = "0.0.0.0:443"
{http3}
admin_listen = "127.0.0.1:9101"
admin_token_file = "/etc/wafi/secrets/gateway-admin.token"
keys_file = "/var/lib/wafi/gateway/keys.json"
backend_api_key_file = "/etc/wafi/secrets/backend.key"
request_log = "/var/log/wafi/requests.jsonl"
node_table_file = "/var/lib/wafi/gateway/nodes.json"

[tls]
mode = "acme"
domains = ["{env.state['gateway_fqdn']}"]
{contact}cache_dir = "/var/lib/wafi/gateway/acme"
production = {str(gw.get('acme_production', True)).lower()}

[waf]
mode = "{env.cfg.get('waf_mode', 'block')}"
rules = [
  "/etc/wafi/waf/wafi-engine.conf",
  "/usr/share/wafi/coreruleset/crs-setup.conf.example",
  "/etc/wafi/waf/wafi-before-crs.conf",
  "/usr/share/wafi/coreruleset/rules/*.conf",
]

[security]
policy_file = "/etc/wafi/security.toml"
audit_log = "/var/log/wafi/security.jsonl"
state_dir = "/var/lib/wafi/gateway/security"
{entra}
# Kernel packet filter (wafi-xdp.service): the gateway's bans and the
# Spamhaus lists are dropped in the network driver, and each source may open
# {gw.get('xdp_syn_per_second', 50)} connections a second.
[xdp]
interface = "{gw.get('xdp_interface', 'eth0')}"
syn_per_second = {gw.get('xdp_syn_per_second', 50)}
deny_ip_sets = ["spamhaus_drop", "spamhaus_drop_v6"]
"""


def render_controller_toml(env: Env) -> str:
    timing = env.cfg.get("controller_timing", {})
    lines = [
        "# Rendered by scripts/deploy.py",
        f'agent_listen = "{HUB_IP}:7001"',
        'admin_listen = "127.0.0.1:9102"',
        'state_file = "/var/lib/wafi/controller/state.json"',
        'artifacts_dir = "/var/lib/wafi/artifacts"',
        'gateway_admin_url = "http://127.0.0.1:9101"',
        'gateway_admin_token_file = "/etc/wafi/secrets/gateway-admin.token"',
        "",
        "[timing]",
        *[f"{k} = {v}" for k, v in timing.items()],
        "",
    ]
    for name, actuator in env.state["actuators"].items():
        lines += ["[[actuators]]", f'name = "{name}"', f'url = "{actuator["url"]}"',
                  f'key_file = "/etc/wafi/secrets/actuator-{name}.key"', ""]
    for model in env.cfg["models"]:
        lines += ["[[models]]", f'name = "{model["name"]}"', f"replicas = {model['replicas']}", ""]
    for node in env.nodes():
        lines += ["[[nodes]]", f'id = "{node.id}"', f'actuator = "{node.tenant}"', f'region = "{node.region}"',
                  f'model = "{node.model}"', f'tunnel_ip = "{node.tunnel_ip}"', f"priority = {node.priority}", ""]
    return "\n".join(lines)


def render_wireguard(env: Env) -> str:
    lines = ["[Interface]", f"PrivateKey = {env.wg_private('hub')}", f"Address = {HUB_IP}/16",
             f"ListenPort = {WG_PORT}", ""]
    for node in env.nodes():
        lines += [f"# {node.id} ({node.region})", "[Peer]", f"PublicKey = {env.wg_public(node.id)}",
                  f"AllowedIPs = {node.tunnel_ip}/32", ""]
    return "\n".join(lines)


INSTALL_SCRIPT = r"""#!/bin/bash
# Installs a WaFi Gateway bundle (run as root on the gateway).
set -eu
b=/tmp/wafi-bundle
install -m 0755 "$b"/bin/wafi-gateway "$b"/bin/wafi-controller /usr/local/bin/
install -m 0644 "$b"/etc/gateway.toml "$b"/etc/controller.toml /etc/wafi/
install -m 0644 "$b"/waf/*.conf /etc/wafi/waf/
install -m 0640 -o root -g wafi "$b"/etc/security.toml /etc/wafi/security.toml
install -d -m 0750 -o wafi -g wafi /var/lib/wafi/gateway/security
# OWASP CRS in a versioned directory behind a symlink; a newer CRS installed
# with `wafi-gateway waf update-crs` is kept.
crs=/usr/share/wafi/coreruleset
bundled=$(sed -n "s/.*ver:'OWASP_CRS\/\([0-9.]*\)'.*/\1/p" "$b"/coreruleset/rules/REQUEST-901-INITIALIZATION.conf | head -1)
current=$(/usr/local/bin/wafi-gateway waf version --dir "$crs" 2>/dev/null || true)
if [ -z "$current" ] || { [ "$current" != "$bundled" ] && [ "$(printf '%s\n%s\n' "$current" "$bundled" | sort -V | head -1)" = "$current" ]; }; then
  rm -rf "$crs-$bundled" && cp -r "$b"/coreruleset "$crs-$bundled" && chmod -R a+rX "$crs-$bundled"
  if [ -d "$crs" ] && [ ! -L "$crs" ]; then rm -rf "$crs"; fi
  ln -sfn "coreruleset-$bundled" "$crs.tmp" && mv -Tf "$crs.tmp" "$crs"
fi
for f in "$b"/secrets/*; do install -m 0640 -o root -g wafi "$f" /etc/wafi/secrets/; done
install -m 0600 -o root -g root "$b"/wg0.conf /etc/wireguard/wg0.conf
install -m 0644 -o wafi -g wafi "$b"/artifacts/* /var/lib/wafi/artifacts/
install -m 0644 "$b"/systemd/*.service "$b"/systemd/*.timer /etc/systemd/system/
install -m 0644 "$b"/etc/logrotate-wafi /etc/logrotate.d/wafi
install -d -m 0755 /etc/systemd/system/logrotate.timer.d
install -m 0644 "$b"/etc/logrotate-hourly.conf /etc/systemd/system/logrotate.timer.d/wafi-hourly.conf
[ -f /var/lib/wafi/gateway/keys.json ] || install -m 0640 -o wafi -g wafi /dev/null /var/lib/wafi/gateway/keys.json
[ -s /var/lib/wafi/gateway/keys.json ] || echo '{"keys":[]}' > /var/lib/wafi/gateway/keys.json
# The prompt-injection model security.toml names (downloaded once, verified
# by SHA-256 on every install; the policy does not load without it).
install -d -m 0755 -o wafi -g wafi /var/lib/wafi/models
runuser -u wafi -- /usr/local/bin/wafi-gateway guard fetch-model --dir /var/lib/wafi/models/prompt-injection
systemctl daemon-reload
if systemctl is-active --quiet wg-quick@wg0; then
  wg syncconf wg0 <(wg-quick strip wg0) 2>/dev/null || systemctl restart wg-quick@wg0
else
  systemctl enable --now wg-quick@wg0
fi
systemctl enable wafi-gateway wafi-controller wafi-xdp
# A gateway started by the current unit hands over to the new binary and
# configuration without dropping a connection; one started by an older unit
# (no /run/wafi-gateway) cannot, and restarts once.
if systemctl is-active --quiet wafi-gateway && [ -d /run/wafi-gateway ]; then
  systemctl reload wafi-gateway || systemctl restart wafi-gateway
else
  systemctl restart wafi-gateway
fi
systemctl restart wafi-controller
systemctl restart wafi-xdp || echo "wafi-xdp did not start; the gateway runs without the kernel filter"
sleep 2
systemctl --no-pager --lines=0 status wafi-gateway wafi-controller wg-quick@wg0 | grep -E "Active:|●" || true
"""


def ssh_base(env: Env) -> list[str]:
    known = env.secrets / "known_hosts"
    return ["-i", str(env.ssh_key()), "-o", f"UserKnownHostsFile={known}", "-o", "StrictHostKeyChecking=accept-new",
            "-o", "ConnectTimeout=15", "-o", "BatchMode=yes"]


def ssh(env: Env, command: str, *, capture: bool = True, check: bool = True) -> str:
    return run(["ssh", *ssh_base(env), f"{ADMIN_USER}@{env.state['gateway_ip']}", command],
               capture=capture, check=check)


def ssh_reachable(env: Env) -> bool:
    return subprocess.run(["ssh", *ssh_base(env), "-o", "ConnectTimeout=10", f"{ADMIN_USER}@{env.state['gateway_ip']}", "true"],
                          capture_output=True).returncode == 0


def gateway_vm(env: Env) -> str:
    gw = env.gateway
    names = az("vm", "list", "-g", gw["resource_group"], "--query", "[].name", subscription=gw["subscription"])
    if not names:
        raise SystemExit(f"no VM in {gw['resource_group']}")
    return names[0]


def run_command(env: Env, script: str, vm: str | None = None) -> str:
    """Run a shell script on the gateway (or one of several, `vm`) through
    Azure (no SSH: for networks whose policies close port 22). Returns its
    output."""
    gw = env.gateway
    result = az("vm", "run-command", "invoke", "-g", gw["resource_group"], "-n", vm or gateway_vm(env),
                "--command-id", "RunShellScript", "--scripts", script, subscription=gw["subscription"])
    return "\n".join(v.get("message", "") for v in (result or {}).get("value", []))


def remote(env: Env, command: str) -> str:
    """A command on the gateway: over SSH when it is reachable, otherwise
    through Azure's run-command."""
    if ssh_reachable(env):
        return ssh(env, command)
    return run_command(env, command)


def deploy_storage(env: Env) -> str:
    """A storage account of the gateway's resource group for bundles (the
    run-command route). Entra authorization only, no account keys (which
    policies often forbid): the deploying identity gets Storage Blob Data
    Contributor on this account."""
    gw = env.gateway
    account = env.state.get("deploy_storage")
    if not account:
        digest = hashlib.sha256(f"{gw['subscription']}/{gw['resource_group']}".encode()).hexdigest()[:8]
        account = f"wafideploy{digest}"
        log(f"creating storage account {account} for deployment bundles")
        az("storage", "account", "create", "-n", account, "-g", gw["resource_group"], "-l", gw["location"],
           "--sku", "Standard_LRS", "--kind", "StorageV2", "--allow-blob-public-access", "false",
           "--allow-shared-key-access", "false", "--min-tls-version", "TLS1_2",
           "--tags", "project=wafi", f"wafi-env={env.name}", subscription=gw["subscription"])
        env.state["deploy_storage"] = account
        env.save_state()
    scope = az("storage", "account", "show", "-n", account, "-g", gw["resource_group"], "--query", "id",
               subscription=gw["subscription"])
    me = az("ad", "signed-in-user", "show", "--query", "id")
    assigned = az("role", "assignment", "list", "--assignee", me, "--scope", scope,
                  "--role", "Storage Blob Data Contributor", "--query", "length(@)")
    if not assigned:
        log("granting the deploying identity Storage Blob Data Contributor on it")
        az("role", "assignment", "create", "--assignee-object-id", me, "--assignee-principal-type", "User",
           "--role", "Storage Blob Data Contributor", "--scope", scope)
    # Role assignments take a minute or two to apply.
    for attempt in range(30):
        result = subprocess.run(["az", "storage", "container", "create", "-n", "bundles", "--account-name", account,
                                 "--auth-mode", "login", "--only-show-errors", "-o", "none"],
                                capture_output=True, text=True)
        if result.returncode == 0:
            return account
        time.sleep(10)
    raise SystemExit(f"cannot use storage account {account}: {result.stderr.strip()}")


def gateway_vms(env: Env) -> list[str]:
    """Every gateway VM (several with `instances`)."""
    names = [i["name"] for i in env.state.get("gateway_instances") or []]
    return names or [gateway_vm(env)]


def install_via_run_command(env: Env, archive: Path) -> str:
    """Install a bundle without SSH: encrypted with a one-time key, uploaded
    to private storage, fetched by the gateway through a read-only link that
    expires in an hour (a user delegation SAS: no account keys), and deleted
    after."""
    account = deploy_storage(env)
    secret = os.urandom(32).hex()
    sealed = archive.with_suffix(".enc")
    run(["openssl", "enc", "-aes-256-cbc", "-pbkdf2", "-salt", "-in", str(archive), "-out", str(sealed),
         "-pass", f"pass:{secret}"])
    blob = f"bundle-{int(time.time())}.enc"
    auth = ["--account-name", account, "--auth-mode", "login"]
    try:
        az("storage", "blob", "upload", "-f", str(sealed), "-c", "bundles", "-n", blob, "--overwrite", *auth,
           output="none")
        expiry = time.strftime("%Y-%m-%dT%H:%MZ", time.gmtime(time.time() + 3600))
        url = az("storage", "blob", "generate-sas", "-c", "bundles", "-n", blob, "--permissions", "r",
                 "--expiry", expiry, "--https-only", "--full-uri", "--as-user", *auth)
        script = ("set -e; cd /tmp && rm -rf wafi-bundle wafi-bundle.tgz; "
                  f"curl -fsSL '{url}' -o wafi-bundle.enc; "
                  f"openssl enc -d -aes-256-cbc -pbkdf2 -in wafi-bundle.enc -out wafi-bundle.tgz -pass pass:{secret}; "
                  "rm wafi-bundle.enc; tar -xzf wafi-bundle.tgz && rm wafi-bundle.tgz; "
                  "bash /tmp/wafi-bundle/install.sh; rm -rf /tmp/wafi-bundle")
        # Every gateway gets the same bundle.
        return "\n".join(f"== {vm}\n{run_command(env, script, vm)}" for vm in gateway_vms(env))
    finally:
        sealed.unlink(missing_ok=True)
        subprocess.run(["az", "storage", "blob", "delete", "-c", "bundles", "-n", blob, *auth,
                        "--only-show-errors", "-o", "none"], capture_output=True)


def wait_for_ssh(env: Env) -> None:
    for _ in range(60):
        if subprocess.run(["ssh", *ssh_base(env), f"{ADMIN_USER}@{env.state['gateway_ip']}",
                           "cloud-init status --wait >/dev/null 2>&1; test -d /etc/wafi/secrets"],
                          capture_output=True).returncode == 0:
            return
        time.sleep(10)
    raise SystemExit("gateway did not finish cloud-init")


def configure(env: Env) -> None:
    log("building release binaries")
    run(["cargo", "build", "--release", "--locked",
         *[a for b in GATEWAY_BINARIES + NODE_BINARIES for a in ("-p", b)]], capture=False)
    release = ROOT / "target" / "release"
    bundle = env.work / "bundle"
    shutil.rmtree(bundle, ignore_errors=True)
    for d in ["bin", "etc", "waf", "secrets", "artifacts", "systemd"]:
        (bundle / d).mkdir(parents=True)
    for binary in GATEWAY_BINARIES:
        shutil.copy2(release / binary, bundle / "bin" / binary)
    manifest = {"files": {}}
    for binary in NODE_BINARIES:
        shutil.copy2(release / binary, bundle / "artifacts" / binary)
        manifest["files"][binary] = hashlib.sha256((release / binary).read_bytes()).hexdigest()
    (bundle / "artifacts" / "manifest.json").write_text(json.dumps(manifest, indent=2))
    (bundle / "etc" / "gateway.toml").write_text(render_gateway_toml(env))
    (bundle / "etc" / "controller.toml").write_text(render_controller_toml(env))
    for conf in (ROOT / "deploy/gateway/waf").glob("*.conf"):
        shutil.copy2(conf, bundle / "waf" / conf.name)
    shutil.copytree(ROOT / "third_party/coreruleset", bundle / "coreruleset")
    for unit in [*(ROOT / "deploy/gateway/systemd").glob("*.service"),
                 *(ROOT / "deploy/gateway/systemd").glob("*.timer")]:
        shutil.copy2(unit, bundle / "systemd" / unit.name)
    shutil.copy2(ROOT / "deploy/gateway/security.toml", bundle / "etc" / "security.toml")
    shutil.copy2(ROOT / "deploy/gateway/logrotate-wafi", bundle / "etc" / "logrotate-wafi")
    shutil.copy2(ROOT / "deploy/gateway/logrotate-hourly.conf", bundle / "etc" / "logrotate-hourly.conf")
    (bundle / "secrets" / "gateway-admin.token").write_text(env.admin_token() + "\n")
    (bundle / "secrets" / "backend.key").write_text(env.backend_key() + "\n")
    for name in env.state["actuators"]:
        shutil.copy2(env.secrets / f"actuator-{name}.key", bundle / "secrets" / f"actuator-{name}.key")
    (bundle / "wg0.conf").write_text(render_wireguard(env))
    (bundle / "install.sh").write_text(INSTALL_SCRIPT)
    archive = env.work / "bundle.tgz"
    with tarfile.open(archive, "w:gz") as tar:
        tar.add(bundle, arcname="wafi-bundle")
    os.chmod(archive, 0o600)
    shutil.rmtree(bundle)

    log(f"installing on gateway {env.state['gateway_fqdn']}")
    if len(gateway_vms(env)) > 1 or not ssh_reachable(env):
        # Port 22 closed (by policy, say): through Azure instead.
        log("SSH unreachable; installing through Azure run-command")
        try:
            print(install_via_run_command(env, archive))
        finally:
            archive.unlink(missing_ok=True)
        return
    wait_for_ssh(env)
    run(["scp", *ssh_base(env), str(archive), f"{ADMIN_USER}@{env.state['gateway_ip']}:/tmp/wafi-bundle.tgz"])
    archive.unlink()
    out = ssh(env, "set -e; cd /tmp && rm -rf wafi-bundle && tar -xzf wafi-bundle.tgz && rm wafi-bundle.tgz && "
                   "sudo bash /tmp/wafi-bundle/install.sh; sudo rm -rf /tmp/wafi-bundle")
    print(out)


def status(env: Env) -> None:
    print(remote(env, "curl -fsS http://127.0.0.1:9102/v1/status | jq ."))


def create_key(env: Env, args) -> None:
    cmd = (f"sudo -u wafi /usr/local/bin/wafi-gateway keys --file /var/lib/wafi/gateway/keys.json create "
           f"--name {args.key_name} --rpm {args.rpm} --tpm {args.tpm} --max-concurrency {args.concurrency}")
    print(remote(env, cmd))


def origin_rules(resource_group: str, nsg: str, ports: list[str], sources: list[str],
                 priority: int = 100, subscription: str | None = None,
                 load_balancer: bool = False) -> list[list[str]]:
    """The `az` commands that let only the gateway reach an origin's ports:
    an allow rule for the gateway's addresses, then a deny for every other
    source (the virtual network included)."""
    if not ports or not all(p.replace("-", "").isdigit() for p in ports):
        raise SystemExit("--ports: port numbers or ranges, comma-separated")
    if not sources:
        raise SystemExit("no gateway address: give --source")
    allowed = list(sources) + (["AzureLoadBalancer"] if load_balancer else [])
    common = ["--resource-group", resource_group, "--nsg-name", nsg, "--direction", "Inbound",
              "--protocol", "Tcp", "--destination-port-ranges", *ports]
    if subscription:
        common += ["--subscription", subscription]
    return [
        ["az", "network", "nsg", "rule", "create", "--name", "wafi-allow-gateway",
         "--priority", str(priority), "--access", "Allow",
         "--source-address-prefixes", *allowed, *common,
         "--description", "WaFi: only the gateway reaches the origin"],
        ["az", "network", "nsg", "rule", "create", "--name", "wafi-deny-direct",
         "--priority", str(priority + 10), "--access", "Deny",
         "--source-address-prefixes", "*", *common,
         "--description", "WaFi: no direct access around the gateway"],
    ]


def lock_origin(env: Env, args) -> None:
    sources = args.source or []
    if not sources and env.state.get("gateway_ip"):
        sources = [f"{env.state['gateway_ip']}/32"]
    commands = origin_rules(args.nsg_resource_group, args.nsg, args.ports.split(","), sources,
                            args.priority, args.subscription or env.gateway.get("subscription"),
                            args.load_balancer)
    for cmd in commands:
        if args.dry_run:
            print(" ".join(cmd))
        else:
            log(f"{cmd[5]} {cmd[6]}: {cmd[8] if len(cmd) > 8 else ''}")
            run(cmd + ["--only-show-errors", "-o", "none"])
    if not args.dry_run:
        rules = az("network", "nsg", "rule", "list", "--resource-group", args.nsg_resource_group,
                   "--nsg-name", args.nsg, subscription=args.subscription or env.gateway.get("subscription"))
        names = {r["name"] for r in rules or []}
        missing = {"wafi-allow-gateway", "wafi-deny-direct"} - names
        if missing:
            raise SystemExit(f"rules missing after creation: {sorted(missing)}")
        log(f"{args.nsg}: only {', '.join(sources)} reach ports {args.ports}")


DDOS_PRICE = "about US$199 a month per public IP, plus overage"


def ddos_command(resource_group: str, public_ip: str, enable: bool,
                 subscription: str | None = None) -> list[str]:
    """The `az` command that turns Azure DDoS IP Protection on or off for the
    gateway's public IP."""
    cmd = ["az", "network", "public-ip", "update", "--resource-group", resource_group,
           "--name", public_ip, "--ddos-protection-mode", "Enabled" if enable else "Disabled"]
    if subscription:
        cmd += ["--subscription", subscription]
    return cmd


def ddos(env: Env, args) -> None:
    gw = env.gateway
    public_ip = f"{gw.get('name', 'wafi-gw')}-pip"
    if args.action == "status":
        ip = az("network", "public-ip", "show", "--resource-group", gw["resource_group"], "--name", public_ip,
                subscription=gw.get("subscription"))
        mode = ((ip or {}).get("ddosSettings") or {}).get("protectionMode", "Disabled")
        print(f"{public_ip}: DDoS IP Protection {mode}")
        return
    enable = args.action == "enable"
    cmd = ddos_command(gw["resource_group"], public_ip, enable, gw.get("subscription"))
    if args.dry_run:
        print(" ".join(cmd))
        return
    if enable and not args.yes:
        raise SystemExit(f"DDoS IP Protection costs {DDOS_PRICE}. Run again with --yes to turn it on.")
    log(f"{public_ip}: DDoS IP Protection {'on' if enable else 'off'}")
    run(cmd + ["--only-show-errors", "-o", "none"])
    print("Also set \"ddos_ip_protection\" in the environment's gateway, or the next infra run reverts it.")


def destroy(env: Env) -> None:
    groups = [(env.gateway["subscription"], env.gateway["resource_group"])]
    for tenant in env.cfg["tenants"]:
        groups.append((tenant["subscription"], tenant["resource_group"]))
        groups += [(tenant["subscription"], g["resource_group"]) for g in tenant["node_groups"]]
    for sub, rg in groups:
        log(f"deleting {rg}")
        run(["az", "group", "delete", "-n", rg, "--subscription", sub, "--yes", "--no-wait"], check=False)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("env")
    sub = parser.add_subparsers(dest="command", required=True)
    for name in ["up", "infra", "configure", "status"]:
        sub.add_parser(name)
    key = sub.add_parser("create-key")
    key.add_argument("key_name")
    key.add_argument("--rpm", type=int, default=600)
    key.add_argument("--tpm", type=int, default=1_000_000)
    key.add_argument("--concurrency", type=int, default=32)
    shell = sub.add_parser("ssh")
    shell.add_argument("remote", nargs=argparse.REMAINDER)
    lock = sub.add_parser("lock-origin", help="let only the gateway reach an origin (NSG rules)")
    lock.add_argument("--nsg-resource-group", required=True)
    lock.add_argument("--nsg", required=True)
    lock.add_argument("--ports", required=True, help="e.g. 443,8080 or 8000-8100")
    lock.add_argument("--source", action="append", help="gateway CIDR (default: its public IP)")
    lock.add_argument("--priority", type=int, default=100)
    lock.add_argument("--subscription")
    lock.add_argument("--load-balancer", action="store_true", help="also allow Azure load balancer probes")
    lock.add_argument("--dry-run", action="store_true")
    shield = sub.add_parser("ddos", help="Azure DDoS IP Protection for the gateway's public IP")
    shield.add_argument("action", choices=["enable", "disable", "status"])
    shield.add_argument("--yes", action="store_true", help=f"accept the cost ({DDOS_PRICE})")
    shield.add_argument("--dry-run", action="store_true")
    gone = sub.add_parser("destroy")
    gone.add_argument("--yes", action="store_true", required=True)
    args = parser.parse_args()
    env = Env(args.env)
    if args.command in ("up", "infra"):
        infra(env)
    if args.command in ("up", "configure"):
        configure(env)
    if args.command == "status":
        status(env)
    if args.command == "create-key":
        create_key(env, args)
    if args.command == "ssh":
        if args.remote:
            print(ssh(env, " ".join(args.remote), check=False))
        else:
            os.execvp("ssh", ["ssh", *ssh_base(env), f"{ADMIN_USER}@{env.state['gateway_ip']}"])
    if args.command == "lock-origin":
        lock_origin(env, args)
    if args.command == "ddos":
        ddos(env, args)
    if args.command == "destroy":
        destroy(env)


if __name__ == "__main__":
    sys.exit(main())
