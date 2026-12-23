#!/usr/bin/env python3
"""Raise Azure compute quotas through the Microsoft.Quota REST API.

    scripts/request-quota.py --limit 144 --resource lowPriorityCores \
        --subscription SUB [--subscription SUB ...] \
        --region japaneast [--region ...] [--dry-run]

`lowPriorityCores` is the regional Spot vCPU quota shared by every Spot VM
family (including GPU families). Regions already at or above the limit are
skipped. Each subscription is called with a token from its own tenant, so
subscriptions in different Microsoft Entra tenants work in one run.
Requests are asynchronous; the script polls until each one is decided or
the wait budget runs out, and prints the final state.
"""
from __future__ import annotations

import argparse
import json
import subprocess
import time
import urllib.error
import urllib.request

API = "2023-02-01"
ARM = "https://management.azure.com"


def token(subscription: str) -> str:
    return subprocess.run(
        ["az", "account", "get-access-token", "--subscription", subscription, "--query", "accessToken", "-o", "tsv"],
        check=True, capture_output=True, text=True,
    ).stdout.strip()


def call(method: str, url: str, bearer: str, body: dict | None = None) -> tuple[int, dict, dict]:
    req = urllib.request.Request(url, method=method, data=json.dumps(body).encode() if body else None,
                                 headers={"Authorization": f"Bearer {bearer}", "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=60) as resp:
            raw = resp.read()
            return resp.status, json.loads(raw) if raw else {}, dict(resp.headers)
    except urllib.error.HTTPError as e:
        raw = e.read()
        try:
            return e.code, json.loads(raw), dict(e.headers)
        except ValueError:
            return e.code, {"raw": raw.decode(errors="replace")}, dict(e.headers)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--subscription", action="append", required=True)
    parser.add_argument("--region", action="append", required=True)
    parser.add_argument("--resource", default="lowPriorityCores")
    parser.add_argument("--limit", type=int, required=True)
    parser.add_argument("--wait-seconds", type=int, default=900)
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args()

    pending = []
    for sub in args.subscription:
        bearer = token(sub)
        throttled = False
        for region in args.region:
            if throttled:
                print(f"{sub} {region}: skipped (subscription throttled; re-run later)")
                continue
            scope = f"{ARM}/subscriptions/{sub}/providers/Microsoft.Compute/locations/{region}"
            url = f"{scope}/providers/Microsoft.Quota/quotas/{args.resource}?api-version={API}"
            status, body, _ = call("GET", url, bearer)
            if status != 200:
                print(f"{sub} {region}: cannot read quota ({status}) {json.dumps(body)[:200]}")
                continue
            current = body["properties"]["limit"]["value"]
            if current >= args.limit:
                print(f"{sub} {region}: {args.resource} already {current}, skipped")
                continue
            if args.dry_run:
                print(f"{sub} {region}: would raise {args.resource} {current} -> {args.limit}")
                continue
            payload = {"properties": {
                "limit": {"limitObjectType": "LimitValue", "value": args.limit},
                "name": {"value": args.resource},
                "resourceType": body["properties"].get("resourceType") or "lowPriority",
            }}
            status, body, headers = call("PUT", url, bearer, payload)
            print(f"{sub} {region}: requested {current} -> {args.limit}: HTTP {status}")
            if status in (200, 201):
                state = (body.get("properties") or {}).get("provisioningState", "Succeeded")
                print(f"    {state}")
            elif status == 202:
                pending.append((sub, region, headers.get("Location") or headers.get("Azure-AsyncOperation"), current))
            elif status == 429:
                # Further writes would only extend the throttling window.
                throttled = True
                print(f"    throttled: {(body.get('error') or {}).get('message', '')}")
            else:
                print(f"    {json.dumps(body)[:400]}")

    deadline = time.time() + args.wait_seconds
    while pending and time.time() < deadline:
        time.sleep(20)
        still = []
        for sub, region, location, current in pending:
            status, body, _ = call("GET", location, token(sub))
            props = body.get("properties") or body
            state = props.get("provisioningState") or props.get("status") or str(status)
            if state in ("Succeeded", "Failed", "Invalid", "Canceled") or status not in (200, 202):
                msg = props.get("message") or (props.get("error") or {}).get("message") or ""
                print(f"{sub} {region}: {state} {msg[:300]}")
            else:
                still.append((sub, region, location, current))
        pending = still
    for sub, region, _, _ in pending:
        print(f"{sub} {region}: still in progress after {args.wait_seconds}s (check the portal's Quotas page)")


if __name__ == "__main__":
    main()
