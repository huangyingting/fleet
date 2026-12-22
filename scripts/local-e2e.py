#!/usr/bin/env python3
"""Local end-to-end test: gateway + controller + two fake actuators + four
simulated nodes (node agent + mock LLM) on loopback addresses.

Scenario:
 1. Initial capacity comes up spread across regions.
 2. Continuous streaming traffic while a node is evicted: the node drains,
    a replacement starts in another region, no client request fails.
 3. With the controller stopped, an actuator's timer restores an evicted
    node from the last desired state.
 4. A restarted controller (new epoch) adopts the running fleet.

Usage: scripts/local-e2e.py [--python /path/to/venv/python]
Requires `cargo build` and the actuator requirements in that Python.
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BIN = os.path.join(ROOT, "target", "debug")
MODEL = "mock-small"
NODES = [
    {"id": "a1", "actuator": "tenant-a", "region": "japaneast", "ip": "127.0.0.11", "priority": 10},
    {"id": "a2", "actuator": "tenant-a", "region": "japaneast", "ip": "127.0.0.12", "priority": 10},
    {"id": "b1", "actuator": "tenant-b", "region": "southeastasia", "ip": "127.0.0.21", "priority": 0},
    {"id": "b2", "actuator": "tenant-b", "region": "southeastasia", "ip": "127.0.0.22", "priority": 0},
]
ACTUATORS = {"tenant-a": 17071, "tenant-b": 17072}
SUBS = {"tenant-a": "00000000-0000-0000-0000-00000000000a", "tenant-b": "00000000-0000-0000-0000-00000000000b"}
GATEWAY = "http://127.0.0.1:18080"
GATEWAY_ADMIN = "http://127.0.0.1:19101"
CONTROLLER_ADMIN = "http://127.0.0.1:19102"


def write(path: str, content: str, mode: int = 0o600) -> str:
    with open(path, "w") as f:
        f.write(content)
    os.chmod(path, mode)
    return path


def http(method: str, url: str, body=None, headers=None, timeout=10):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, method=method, headers={"Content-Type": "application/json", **(headers or {})})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, resp.read().decode()
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode()


class Stack:
    def __init__(self, python: str):
        self.python = python
        self.work = tempfile.mkdtemp(prefix="fleet-e2e-")
        self.procs: dict[str, subprocess.Popen] = {}
        self.secret = ""

    def spawn(self, name: str, argv: list[str], cwd: str | None = None) -> None:
        log = open(os.path.join(self.work, f"{name}.log"), "a")
        env = {**os.environ, "RUST_LOG": "info"}
        self.procs[name] = subprocess.Popen(argv, stdout=log, stderr=subprocess.STDOUT, cwd=cwd, env=env, start_new_session=True)

    def kill(self, name: str) -> None:
        proc = self.procs.pop(name, None)
        if proc:
            os.killpg(proc.pid, signal.SIGTERM)
            proc.wait(timeout=10)

    def setup(self) -> None:
        w = self.work
        backend_key = write(f"{w}/backend.key", "backend-secret\n")
        admin_token = write(f"{w}/admin.token", "admin-secret\n")
        # Gateway
        write(f"{w}/gateway.toml", f"""
listen = "127.0.0.1:18080"
admin_listen = "127.0.0.1:19101"
admin_token_file = "{admin_token}"
keys_file = "{w}/keys.json"
backend_api_key_file = "{backend_key}"
request_log = "{w}/requests.jsonl"
""")
        out = subprocess.run([f"{BIN}/fleet-gateway", "keys", "--file", f"{w}/keys.json", "create", "--name", "e2e"],
                             check=True, capture_output=True, text=True).stdout
        self.secret = next(line.split()[1] for line in out.splitlines() if line.startswith("secret:"))
        # Nodes, actuators
        for actuator, port in ACTUATORS.items():
            key = write(f"{w}/{actuator}.key", f"key-{actuator}\n")
            vms = [n for n in NODES if n["actuator"] == actuator]
            write(f"{w}/{actuator}.json", json.dumps({
                "tenant": actuator,
                "vms": [{"name": n["id"], "subscription_id": SUBS[actuator], "resource_group": "rg", "vm_name": f"vm-{n['id']}"} for n in vms],
                "start_backoff_initial_seconds": 10,
                "start_backoff_max_seconds": 40,
            }))
            commands = {}
            for n in vms:
                d = f"{w}/{n['id']}"
                os.makedirs(d, exist_ok=True)
                agent_cfg = write(f"{d}/agent.toml", f"""
node_id = "{n['id']}"
controller_url = "http://127.0.0.1:17001"
listen = "{n['ip']}:9100"
backend_health_url = "http://{n['ip']}:8000/health"
imds_url = "http://127.0.0.1:9"
simulate_file = "{d}/evict"
source_ip = "{n['ip']}"
""")
                commands[n["id"]] = {
                    "location": n["region"],
                    "evict_file": f"{d}/evict",
                    "start": [
                        ["sh", "-c", f"exec {BIN}/fleet-mock-llm --listen {n['ip']}:8000 --model {MODEL} --node-id {n['id']} "
                                     f"--api-key-file {backend_key} --tokens-per-second 50 --default-max-tokens 20 >> {d}/mock.log 2>&1"],
                        ["sh", "-c", f"exec {BIN}/fleet-node-agent --config {agent_cfg} >> {d}/agent.log 2>&1"],
                    ],
                }
            write(f"{w}/{actuator}-nodes.json", json.dumps(commands))
            self.spawn(actuator, [self.python, "devserver.py", "--port", str(port), "--key-file", key,
                                  "--config", f"{w}/{actuator}.json", "--node-commands", f"{w}/{actuator}-nodes.json",
                                  "--timer-seconds", "10", "--evict-grace", "5"], cwd=os.path.join(ROOT, "actuator"))
        # Controller
        actuators = "\n".join(f"""
[[actuators]]
name = "{a}"
url = "http://127.0.0.1:{p}/api"
key_file = "{w}/{a}.key"
""" for a, p in ACTUATORS.items())
        nodes = "\n".join(f"""
[[nodes]]
id = "{n['id']}"
actuator = "{n['actuator']}"
region = "{n['region']}"
model = "{MODEL}"
tunnel_ip = "{n['ip']}"
priority = {n['priority']}
""" for n in NODES)
        write(f"{w}/controller.toml", f"""
agent_listen = "127.0.0.1:17001"
admin_listen = "127.0.0.1:19102"
state_file = "{w}/controller-state.json"
gateway_admin_url = "{GATEWAY_ADMIN}"
gateway_admin_token_file = "{admin_token}"

[timing]
tick_ms = 500
states_poll_secs = 5
heartbeat_timeout_secs = 6
boot_timeout_secs = 60
region_backoff_initial_secs = 20
region_backoff_max_secs = 60
node_backoff_secs = 60
retire_grace_secs = 5
{actuators}
[[models]]
name = "{MODEL}"
replicas = 2
{nodes}
""")
        self.spawn("gateway", [f"{BIN}/fleet-gateway", "serve", "--config", f"{w}/gateway.toml"])
        self.start_controller()

    def start_controller(self) -> None:
        self.spawn("controller", [f"{BIN}/fleet-controller", "--config", f"{self.work}/controller.toml"])

    def status(self) -> dict:
        code, body = http("GET", f"{CONTROLLER_ADMIN}/v1/status")
        return json.loads(body) if code == 200 and body != "null" else {}

    def wait(self, what: str, predicate, timeout: float):
        start = time.time()
        while time.time() - start < timeout:
            try:
                value = predicate()
            except Exception:  # noqa: BLE001
                value = None
            if value:
                return time.time() - start
            time.sleep(0.5)
        raise AssertionError(f"timed out after {timeout}s waiting for {what}; work dir {self.work}")

    def ready_nodes(self) -> set[str]:
        return {n["id"] for n in self.status().get("nodes", []) if n["status"] == "ready"}

    def chat(self, stream: bool = True) -> tuple[int, str]:
        req = urllib.request.Request(
            f"{GATEWAY}/v1/chat/completions",
            data=json.dumps({"model": MODEL, "messages": [{"role": "user", "content": "hi"}], "stream": stream}).encode(),
            headers={"Authorization": f"Bearer {self.secret}", "Content-Type": "application/json"},
        )
        try:
            with urllib.request.urlopen(req, timeout=30) as resp:
                return resp.status, resp.read().decode()
        except urllib.error.HTTPError as e:
            return e.code, e.read().decode()
        except Exception as e:  # noqa: BLE001
            return 0, str(e)

    def cleanup(self, keep: bool) -> None:
        for name in list(self.procs):
            try:
                self.kill(name)
            except Exception:  # noqa: BLE001
                pass
        subprocess.run(["pkill", "-f", f"{self.work}/"], check=False)
        if not keep:
            shutil.rmtree(self.work, ignore_errors=True)


class Traffic:
    def __init__(self, stack: Stack, workers: int = 4):
        self.stack = stack
        self.stop = threading.Event()
        self.results: list[tuple[float, int, str]] = []
        self.lock = threading.Lock()
        self.threads = [threading.Thread(target=self.run, daemon=True) for _ in range(workers)]

    def run(self):
        while not self.stop.is_set():
            code, body = self.stack.chat()
            node = next((n["id"] for n in NODES if f'"{n["id"]}-t0' in body), "?")
            with self.lock:
                self.results.append((time.time(), code, node if code == 200 else body[:200]))

    def __enter__(self):
        for t in self.threads:
            t.start()
        return self

    def __exit__(self, *exc):
        self.stop.set()
        for t in self.threads:
            t.join(timeout=35)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--python", default=sys.executable)
    parser.add_argument("--keep", action="store_true", help="keep the work directory")
    args = parser.parse_args()
    stack = Stack(args.python)
    ok = False
    try:
        stack.setup()
        print(f"work dir: {stack.work}")

        t = stack.wait("two ready replicas", lambda: len(stack.ready_nodes()) == 2, 90)
        ready = stack.ready_nodes()
        print(f"[1] initial capacity ready in {t:.1f}s: {sorted(ready)}")
        assert ready == {"a1", "b1"}, f"expected spread a1+b1, got {ready}"
        code, body = stack.chat(stream=False)
        assert code == 200, body

        with Traffic(stack) as traffic:
            time.sleep(3)
            evicted_at = time.time()
            assert http("POST", "http://127.0.0.1:17071/fake/evict/a1")[0] == 202
            t_drain = stack.wait("a1 draining", lambda: any(
                n["id"] == "a1" and n["status"] == "draining" for n in stack.status()["nodes"]), 15)
            t_ready = stack.wait("replacement ready", lambda: stack.ready_nodes() == {"b1", "b2"}, 90)
            time.sleep(3)
        total = len(traffic.results)
        failures = [r for r in traffic.results if r[1] != 200]
        after = {r[2] for r in traffic.results if r[0] > evicted_at + t_drain + 1 and r[1] == 200}
        print(f"[2] eviction: draining after {t_drain:.1f}s, replacement b2 ready after {t_ready:.1f}s; "
              f"{total} requests, {len(failures)} failed; nodes serving after drain: {sorted(after)}")
        assert not failures, failures[:5]
        assert "a1" not in after, "drained node still received new requests"
        status = stack.status()
        assert "region:japaneast" in status["backoff_remaining_secs"], status["backoff_remaining_secs"]

        stack.kill("controller")
        assert http("POST", "http://127.0.0.1:17072/fake/evict/b2")[0] == 202
        def b2_restarted():
            code, body = http("GET", "http://127.0.0.1:17072/api/v1/states", headers={"x-functions-key": "key-tenant-b"})
            vm = next(v for v in json.loads(body)["vms"] if v["name"] == "b2")
            return vm["power_state"] == "running" and vm["last_action"]["kind"] == "start" and time.time() - vm["last_action"]["at"] < 60
        time.sleep(7)
        t = stack.wait("actuator timer restarts b2", b2_restarted, 60)
        print(f"[3] controller down: actuator timer restarted evicted b2 after {t + 7:.1f}s")

        stack.start_controller()
        t = stack.wait("controller adopts fleet", lambda: stack.ready_nodes() == {"b1", "b2"}, 60)
        epoch = stack.status()["epoch"]
        print(f"[4] restarted controller (epoch {epoch}) adopted b1+b2 in {t:.1f}s")
        assert epoch == 2

        code, metrics = http("GET", f"{GATEWAY_ADMIN}/metrics", headers={"Authorization": "Bearer admin-secret"})
        assert 'fleet_gateway_tokens_total{kind="completion",model="mock-small"}' in metrics
        lines = open(f"{stack.work}/requests.jsonl").read().splitlines()
        print(f"    request log: {len(lines)} records; sample: {lines[-1][:160]}...")
        ok = True
        print("PASS")
        return 0
    finally:
        stack.cleanup(keep=args.keep or not ok)


if __name__ == "__main__":
    sys.exit(main())
