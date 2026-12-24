#!/usr/bin/env python3
"""Benchmark fleet-gateway on Azure against nginx and Caddy, from the
local machine, through `az vm run-command` (no SSH).

Machines (resource group rg-fleet-bench, japaneast, Accelerated
Networking): bench-gw (D4s_v5, the proxy under test), bench-client
(D8s_v5: wrk, h2load, trafgen), bench-backend (D4s_v5: nginx upstream).
The scripts next to this one set them up.

  scripts/bench/run.py proxies     the proxy comparison (HTTP/1.1, HTTP/2,
                                   new TLS connections, WAF, cache)
  scripts/bench/run.py xdp         floods with and without the XDP guard
Results go to bench-results/<what>.json.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import time

RG = "rg-fleet-bench"
HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(os.path.dirname(os.path.dirname(HERE)), "bench-results")


def run(vm: str, script: str, files: tuple[str, ...] = ()) -> str:
    """Run a shell script on a VM (with some of this directory's files in
    /tmp/bench); its output."""
    parts = ["mkdir -p /tmp/bench"]
    for f in files:
        body = open(os.path.join(HERE, f)).read()
        parts.append(f"cat > /tmp/bench/{f} <<'BENCHEOF'\n{body}BENCHEOF\nchmod +x /tmp/bench/{f}")
    parts.append(script)
    path = f"/tmp/fleet-bench-{vm}.sh"
    with open(path, "w") as fh:
        fh.write("\n".join(parts))
    for attempt in range(3):
        out = subprocess.run(
            ["az", "vm", "run-command", "invoke", "-g", RG, "-n", vm, "--command-id", "RunShellScript",
             "--scripts", f"@{path}", "--query", "value[0].message", "-o", "tsv"],
            capture_output=True, text=True)
        if out.returncode == 0:
            return out.stdout
        # Another run-command still finishing on that VM.
        print(f"  ({vm}: {out.stderr.strip()[:200]}; retrying)", file=sys.stderr)
        time.sleep(20)
    raise RuntimeError(out.stderr)


def stdout(message: str) -> str:
    """The script's output, from run-command's "[stdout] ... [stderr] ..."."""
    return message.split("[stdout]", 1)[-1].split("[stderr]")[0].strip()


def json_lines(message: str) -> list[dict]:
    rows = []
    for line in stdout(message).splitlines():
        line = line.strip()
        if line.startswith("{"):
            rows.append(json.loads(line))
    return rows


def cpu(windows: list[tuple[int, int]]) -> list[tuple[float, float]]:
    """Average busy % and softirq % of the gateway over each window."""
    script = "\n".join(
        f"awk -v a={a} -v b={b} '$1>a && $1<=b {{ s+=$2; q+=$3; n++ }} END {{ printf \"%.1f %.1f\\n\", n?s/n:0, n?q/n:0 }}' /var/log/bench-cpu.log"
        for a, b in windows)
    lines = stdout(run("bench-gw", script)).splitlines()
    return [tuple(map(float, line.split())) for line in lines]


def measure(label: str, scenarios: list[tuple[str, str, int]], env: str = "") -> list[dict]:
    script = "\n".join(f"{env} /tmp/bench/load.sh {label} {k} {p} {c}" for k, p, c in scenarios)
    rows = json_lines(run("bench-client", script, ("load.sh",)))
    for row, (busy, soft) in zip(rows, cpu([(r["start"] + 1, r["end"]) for r in rows])):
        row["gateway_cpu_pct"] = busy
        row["gateway_softirq_pct"] = soft
        print(f"  {label:12} {row['kind']:3} {row['path']:12} c={row['connections']:<4} "
              f"{row['rps']:>8} req/s  p50={row.get('p50_us', row.get('mean_us', 0)) / 1000:.2f} ms  "
              f"p99={row.get('p99_us', 0) / 1000:.2f} ms  errors={row['errors']}  cpu={busy}%")
    return rows


def proxies() -> list[dict]:
    results = []
    common = [("h1", "/1k", 256), ("h1", "/16k", 256), ("h2", "/1k", 64), ("tls", "/1k", 64)]
    # The upstream alone, for reference.
    print("backend (direct, plain HTTP)")
    results += measure("backend", [("h1", "/1k", 256)], "SCHEME=http TARGET=10.80.1.30:8080")
    for proxy in ["fleet", "nginx", "caddy"]:
        print(proxy, stdout(run("bench-gw", f"bench-proxy {proxy}")))
        results += measure(proxy, common)
    print("fleet-waf", stdout(run("bench-gw", "bench-proxy fleet-waf")))
    results += measure("fleet-waf", [("h1", "/1k", 256), ("h2", "/1k", 64)])
    print("fleet-cache", stdout(run("bench-gw", "bench-proxy fleet-cache")))
    results += measure("fleet-cache", [("h1", "/cached/1k", 256), ("h2", "/cached/1k", 64)])
    return results


def main() -> int:
    what = sys.argv[1] if len(sys.argv) > 1 else "proxies"
    os.makedirs(OUT, exist_ok=True)
    results = {"proxies": proxies}[what]()
    with open(os.path.join(OUT, f"{what}.json"), "w") as fh:
        json.dump(results, fh, indent=1)
    print("written", os.path.join(OUT, f"{what}.json"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
