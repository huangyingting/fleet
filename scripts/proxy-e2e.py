#!/usr/bin/env python3
"""The proxy features with the real binary, over real TLS: client
certificates, rewrites/redirects/header rules, CORS, load balancing,
retries, the response cache, tracing (OTLP), and a reload under load.

Upstreams, the OTLP collector and the load generator are Python
(standard library); certificates come from openssl; requests from curl
and Python. Ports 18443 and 19101 on loopback.

Usage: scripts/proxy-e2e.py [--binary target/release/fleet-gateway] [--keep]
"""
from __future__ import annotations

import argparse
import base64
import http.client
import json
import os
import shutil
import signal
import ssl
import subprocess
import sys
import tempfile
import threading
import time
from collections import Counter
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PORT = 18443
ADMIN = 19101
FAILURES: list[str] = []


def check(what: str, ok: bool, detail: object = "") -> None:
    print(f"  {'ok  ' if ok else 'FAIL'} {what}" + (f"  ({detail})" if not ok and detail != "" else ""))
    if not ok:
        FAILURES.append(what)


def write(path: str, text: str) -> str:
    with open(path, "w") as f:
        f.write(text)
    return path


def openssl(*args: str) -> None:
    subprocess.run(["openssl", *args], check=True, capture_output=True)


def pki(d: str) -> None:
    """CA, server certificate for the test names, client certificates."""
    openssl("req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
            "-keyout", f"{d}/ca.key", "-out", f"{d}/ca.pem", "-days", "2", "-subj", "/CN=e2e CA")
    write(f"{d}/server.ext", "subjectAltName=DNS:app.test,DNS:mtls.test,DNS:old.test\nextendedKeyUsage=serverAuth\n")
    write(f"{d}/client.ext", "extendedKeyUsage=clientAuth\n")
    for name, ext in [("server", "server.ext"), ("client", "client.ext")]:
        openssl("req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
                "-keyout", f"{d}/{name}.key", "-out", f"{d}/{name}.csr", "-subj", f"/CN={name}")
        openssl("x509", "-req", "-in", f"{d}/{name}.csr", "-CA", f"{d}/ca.pem", "-CAkey", f"{d}/ca.key",
                "-CAcreateserial", "-out", f"{d}/{name}.pem", "-days", "2", "-extfile", f"{d}/{ext}")


class Upstream(BaseHTTPRequestHandler):
    """Named echo server; cache resources with counters."""

    name = "?"
    calls: Counter = Counter()
    lock = threading.Lock()
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):  # quiet
        pass

    def reply(self, status: int, body: bytes, headers: dict[str, str] | None = None) -> None:
        self.send_response(status)
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def handle_any(self):
        length = int(self.headers.get("Content-Length") or 0)
        if length:
            self.rfile.read(length)
        path = self.path.split("?")[0]
        with self.lock:
            Upstream.calls[(self.name, path)] += 1
            n = Upstream.calls[(self.name, path)]
        if path == "/slow":
            time.sleep(0.5)
        if path.startswith("/cached"):
            return self.reply(200, f"{path} #{n}".encode(), {"Cache-Control": "max-age=60", "ETag": '"v1"'})
        body = json.dumps({"upstream": self.name, "path": self.path,
                           "headers": {k.lower(): v for k, v in self.headers.items()}}).encode()
        self.reply(200, body, {"Content-Type": "application/json", "X-Powered-By": "py"})

    do_GET = do_POST = do_HEAD = do_PUT = do_DELETE = handle_any


def upstream(name: str, port: int) -> ThreadingHTTPServer:
    handler = type(f"U{name}", (Upstream,), {"name": name})
    server = ThreadingHTTPServer(("127.0.0.1", port), handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


class Collector(BaseHTTPRequestHandler):
    spans: list[dict] = []

    def log_message(self, *args):
        pass

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        for rs in body["resourceSpans"]:
            for ss in rs["scopeSpans"]:
                Collector.spans.extend(ss["spans"])
        self.send_response(200)
        self.send_header("Content-Length", "0")
        self.end_headers()


def curl(*args: str) -> tuple[int, dict[str, str], str]:
    """Status, headers (last response), body."""
    out = subprocess.run(["curl", "-sS", "-D", "-", "--resolve", f"app.test:{PORT}:127.0.0.1",
                          "--resolve", f"mtls.test:{PORT}:127.0.0.1", "--resolve", f"old.test:{PORT}:127.0.0.1",
                          "--cacert", f"{WORK}/ca.pem", *args], capture_output=True, text=True)
    # Text mode turned CRLF into LF.
    text = out.stdout
    if "\n\n" not in text:
        return 0, {}, out.stderr
    head, body = text.split("\n\n", 1)
    lines = head.split("\n")
    status = int(lines[0].split()[1])
    headers: dict[str, str] = {}
    for line in lines[1:]:
        k, _, v = line.partition(":")
        headers[k.strip().lower()] = (headers.get(k.strip().lower(), "") + ", " if k.strip().lower() in headers else "") + v.strip()
    return status, headers, body


def url(host: str, path: str) -> str:
    return f"https://{host}:{PORT}{path}"


def load(host: str, path: str, requests: int, workers: int) -> tuple[Counter, float]:
    """Keep-alive HTTPS clients in threads: statuses and requests/s."""
    context = ssl.create_default_context(cafile=f"{WORK}/ca.pem")
    statuses: Counter = Counter()
    lock = threading.Lock()
    per = requests // workers

    def run():
        conn = http.client.HTTPSConnection("127.0.0.1", PORT, context=context)
        conn._context = context  # noqa: SLF001
        local: Counter = Counter()
        for _ in range(per):
            try:
                conn.request("GET", path, headers={"Host": host})
                resp = conn.getresponse()
                resp.read()
                local[resp.status] += 1
            except Exception as e:  # noqa: BLE001
                local[type(e).__name__] += 1
                conn = http.client.HTTPSConnection("127.0.0.1", PORT, context=context)
        with lock:
            statuses.update(local)

    # The certificate is for the test names, not 127.0.0.1.
    context.check_hostname = False
    started = time.time()
    threads = [threading.Thread(target=run) for _ in range(workers)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    return statuses, per * workers / (time.time() - started)


WORK = ""


def main() -> int:
    global WORK
    parser = argparse.ArgumentParser()
    parser.add_argument("--binary", default=os.path.join(ROOT, "target", "release", "fleet-gateway"))
    parser.add_argument("--keep", action="store_true")
    args = parser.parse_args()
    WORK = tempfile.mkdtemp(prefix="fleet-proxy-e2e-")
    pki(WORK)
    ups = [upstream(n, p) for n, p in [("a", 18101), ("b", 18102), ("c", 18103)]]
    collector = ThreadingHTTPServer(("127.0.0.1", 18104), Collector)
    threading.Thread(target=collector.serve_forever, daemon=True).start()
    write(f"{WORK}/admin.token", "admin-secret\n")
    write(f"{WORK}/gateway.toml", f"""
listen = "127.0.0.1:{PORT}"
admin_listen = "127.0.0.1:{ADMIN}"
admin_token_file = "{WORK}/admin.token"
keys_file = "{WORK}/keys.json"
request_log = "{WORK}/requests.jsonl"

[tls]
mode = "files"
cert_file = "{WORK}/server.pem"
key_file = "{WORK}/server.key"

[client_certs]
ca_file = "{WORK}/ca.pem"

[tracing]
endpoint = "http://127.0.0.1:18104/v1/traces"

# The load comes from one address: lift the per-address budget (1,200 a
# minute by default), which would otherwise answer 429 as it should.
[edge]
requests_per_minute_per_ip = 1000000

[[sites]]
hosts = ["app.test"]
kind = "proxy"
upstreams = ["http://127.0.0.1:18101", "http://127.0.0.1:18102", "http://127.0.0.1:18103"]
lb = {{ policy = "round_robin", weights = [2, 1, 1] }}
retries = {{ tries = 3 }}
rewrites = [{{ regex = "^/v1/(.*)$", to = "/api/$1" }}]
cache = {{}}

  [sites.headers.response]
  remove = ["X-Powered-By"]
  set = {{ "X-Frame-Options" = "DENY" }}

  [sites.cors]
  allow_origins = ["https://web.test"]

[[sites]]
hosts = ["old.test"]
kind = "static"
root = "{WORK}"
redirects = [{{ path = "/*", to = "https://app.test{{path}}", status = 301 }}]

[[sites]]
hosts = ["mtls.test"]
kind = "proxy"
upstreams = ["http://127.0.0.1:18101"]
client_certs = "required"
forward_client_cert = true
""")
    subprocess.run([args.binary, "keys", "--file", f"{WORK}/keys.json", "create", "--name", "e2e"],
                   check=True, capture_output=True)
    check_run = subprocess.run([args.binary, "check", "--config", f"{WORK}/gateway.toml"], capture_output=True, text=True)
    print("fleet-gateway check:", "ok" if check_run.returncode == 0 else check_run.stderr)
    log = open(f"{WORK}/gateway.log", "w")
    gateway = subprocess.Popen([args.binary, "serve", "--config", f"{WORK}/gateway.toml"],
                               stdout=log, stderr=subprocess.STDOUT, start_new_session=True,
                               env={**os.environ, "FLEET_HANDOFF_STATUS": f"{WORK}/handoff", "RUST_LOG": "info"})
    try:
        for _ in range(100):
            if curl(url("app.test", "/"))[0]:
                break
            time.sleep(0.1)

        print("Client certificates")
        status, _, body = curl("--cert", f"{WORK}/client.pem", "--key", f"{WORK}/client.key", url("mtls.test", "/"))
        check("with a certificate: 200", status == 200, status)
        der = subprocess.run(["openssl", "x509", "-in", f"{WORK}/client.pem", "-outform", "DER"], capture_output=True).stdout
        sent = json.loads(body)["headers"].get("client-cert", "") if status == 200 else ""
        check("Client-Cert (RFC 9440) to the upstream", sent == f":{base64.b64encode(der).decode()}:")
        check("without: 403", curl(url("mtls.test", "/"))[0] == 403)

        print("Rewrites, redirects, header rules, CORS")
        status, headers, body = curl(url("app.test", "/v1/x?q=1"))
        check("rewritten path", status == 200 and json.loads(body)["path"] == "/api/x?q=1", body[:200])
        check("response header rules", "x-powered-by" not in headers and headers.get("x-frame-options") == "DENY", headers)
        status, headers, _ = curl(url("old.test", "/a/b?c=1"))
        check("redirect", status == 301 and headers.get("location") == "https://app.test/a/b?c=1", headers.get("location"))
        status, headers, _ = curl("-X", "OPTIONS", "-H", "Origin: https://web.test", "-H",
                                  "Access-Control-Request-Method: POST", url("app.test", "/api"))
        check("CORS preflight", status == 204 and headers.get("access-control-allow-origin") == "https://web.test", headers)

        print("Load balancing and retries (weights 2:1:1)")
        names = Counter(json.loads(curl(url("app.test", f"/lb{i}"))[2])["upstream"] for i in range(40))
        check("distribution 20/10/10", names == Counter({"a": 20, "b": 10, "c": 10}), dict(names))
        ups[2].shutdown()
        ups[2].server_close()
        statuses = Counter(curl(url("app.test", f"/after{i}"))[0] for i in range(20))
        check("an upstream gone: every request still answered", statuses == Counter({200: 20}), dict(statuses))

        print("Response cache")
        first = curl(url("app.test", "/cached"))
        second = curl(url("app.test", "/cached"))
        check("second from the cache", first[2] == second[2] and "hit" in second[1].get("cache-status", ""),
              (first[2], second[1].get("cache-status")))
        statuses, rate = load("app.test", "/cached", 4000, 16)
        hits = sum(n for (_, p), n in Upstream.calls.items() if p == "/cached")
        check(f"4,000 cached GETs over TLS: all 200, upstream asked once ({rate:.0f} req/s)",
              statuses == Counter({200: 4000}) and hits == 1, (dict(statuses), hits))
        statuses, rate = load("app.test", "/proxied", 2000, 16)
        check(f"2,000 proxied GETs over TLS: all 200 ({rate:.0f} req/s)", statuses == Counter({200: 2000}), dict(statuses))

        print("Tracing")
        deadline = time.time() + 10
        while time.time() < deadline and not any(s["kind"] == 3 for s in Collector.spans):
            time.sleep(0.5)
        servers = [s for s in Collector.spans if s["kind"] == 2]
        clients = [s for s in Collector.spans if s["kind"] == 3]
        server_ids = {s["spanId"] for s in servers}
        check("server and client spans exported", bool(servers) and bool(clients), (len(servers), len(clients)))
        check("client spans are children of server spans", all(c.get("parentSpanId") in server_ids for c in clients[:50]))
        with open(f"{WORK}/requests.jsonl") as f:
            logged = [json.loads(line) for line in f if line.strip()]
        check("trace_id in the request log", any(r.get("trace_id") for r in logged))

        print("Reload under load")
        results: Counter = Counter()

        def background():
            results.update(load("app.test", "/during-reload", 1600, 8)[0])

        t = threading.Thread(target=background)
        t.start()
        time.sleep(0.3)
        reload = subprocess.run([args.binary, "reload", "--config", f"{WORK}/gateway.toml", "--pid", str(gateway.pid)],
                                capture_output=True, text=True, env={**os.environ, "FLEET_HANDOFF_STATUS": f"{WORK}/handoff"})
        t.join()
        check("reload succeeded", reload.returncode == 0, reload.stderr[-300:])
        check("no request failed during the reload", set(results) == {200}, dict(results))
    finally:
        subprocess.run(["pkill", "-f", f"{WORK}/gateway.toml"], check=False)
        gateway.wait(timeout=10) if gateway.poll() is None else None
        if not args.keep:
            shutil.rmtree(WORK, ignore_errors=True)
        else:
            print("kept", WORK)
    print("\nFAILED: " + ", ".join(FAILURES) if FAILURES else "\nall checks passed")
    return 1 if FAILURES else 0


if __name__ == "__main__":
    signal.signal(signal.SIGINT, lambda *_: sys.exit(130))
    sys.exit(main())
