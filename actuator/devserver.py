"""Local stand-in for an actuator Function, backed by FakeCompute.

Serves the same routes as function_app.py (with a function key check) so
the controller can be exercised end to end on one machine. Each fake VM can
be bound to shell commands that start/stop local processes standing in for
the node, and ``POST /fake/evict/<vm>`` reproduces a Spot eviction: an
eviction notice first, then deallocation after a grace period.

    python devserver.py --port 17071 --key-file key --config config.json \
        --node-commands nodes.json
"""
from __future__ import annotations

import argparse
import json
import logging
import os
import signal
import subprocess
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from fleet_actuator.config import parse_config
from fleet_actuator.core import Actuator, RequestError
from fleet_actuator.fake import FakeCompute
from fleet_actuator.store import MemoryStateStore


class NodeProcesses:
    """Start/stop the local processes of fake VMs."""

    def __init__(self, commands: dict):
        self.commands = commands  # resource id (lower) → {"start": [...], "evict_file": path}
        self.procs: dict[str, list[subprocess.Popen]] = {}
        self.lock = threading.Lock()

    def running(self, resource_id: str) -> None:
        spec = self.commands.get(resource_id.lower())
        if not spec:
            return
        with self.lock:
            if self.procs.get(resource_id.lower()):
                return
            evict_file = spec.get("evict_file")
            if evict_file and os.path.exists(evict_file):
                os.remove(evict_file)
            logging.info("booting %s", resource_id)
            self.procs[resource_id.lower()] = [
                subprocess.Popen(cmd, start_new_session=True) for cmd in spec["start"]
            ]

    def stopped(self, resource_id: str) -> None:
        with self.lock:
            for proc in self.procs.pop(resource_id.lower(), []):
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass

    def stop_all(self) -> None:
        for rid in list(self.procs):
            self.stopped(rid)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--port", type=int, required=True)
    parser.add_argument("--key-file", required=True)
    parser.add_argument("--config", required=True)
    parser.add_argument("--node-commands", help="JSON: vm name → {start: [[argv]...], evict_file}")
    parser.add_argument("--start-delay", type=float, default=3.0)
    parser.add_argument("--evict-grace", type=float, default=5.0)
    parser.add_argument("--timer-seconds", type=float, default=30.0)
    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(asctime)s actuator:%(port)s %(message)s".replace("%(port)s", str(args.port)))

    key = open(args.key_file).read().strip()
    config = parse_config(open(args.config).read())
    compute = FakeCompute(start_delay=args.start_delay, deallocate_delay=1.0)
    raw_commands = json.load(open(args.node_commands)) if args.node_commands else {}
    commands = {config.vm(name).resource_id.lower(): spec for name, spec in raw_commands.items()}
    procs = NodeProcesses(commands)
    compute.on_running = procs.running
    compute.on_stopped = procs.stopped
    for vm in config.vms:
        compute.add(vm.resource_id, location=raw_commands.get(vm.name, {}).get("location", "local"))
    actuator = Actuator(config, compute, MemoryStateStore())

    def evict(name: str) -> None:
        spec = raw_commands.get(name, {})
        if spec.get("evict_file"):
            open(spec["evict_file"], "w").close()
        time.sleep(args.evict_grace)
        compute.evict(config.vm(name).resource_id)
        logging.info("evicted %s", name)

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, fmt, *a):
            pass

        def _send(self, status: int, body: dict) -> None:
            data = json.dumps(body).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def _authorized(self) -> bool:
            if self.headers.get("x-functions-key") != key:
                self._send(401, {"error": "unauthorized"})
                return False
            return True

        def do_GET(self):
            if self.path == "/api/v1/states" and self._authorized():
                self._send(200, actuator.states())
            elif self.path != "/api/v1/states":
                self._send(404, {"error": "not_found"})

        def do_PUT(self):
            if self.path != "/api/v1/desired":
                return self._send(404, {"error": "not_found"})
            if not self._authorized():
                return
            length = int(self.headers.get("Content-Length", 0))
            try:
                self._send(200, actuator.put_desired(json.loads(self.rfile.read(length))))
            except RequestError as exc:
                self._send(exc.status, exc.body)

        def do_POST(self):
            prefix = "/fake/evict/"
            if self.path.startswith(prefix) and config.vm(self.path[len(prefix):]):
                threading.Thread(target=evict, args=(self.path[len(prefix):],), daemon=True).start()
                return self._send(202, {"evicting": self.path[len(prefix):]})
            prefix = "/fake/fail-next-start/"
            if self.path.startswith(prefix):
                name, _, code = self.path[len(prefix):].partition("/")
                if config.vm(name):
                    compute.fail_next_start[config.vm(name).resource_id.lower()] = code
                    return self._send(202, {"armed": name, "code": code})
            self._send(404, {"error": "not_found"})

    def timer_loop():
        while True:
            time.sleep(args.timer_seconds)
            try:
                actuator.timer()
            except Exception:  # noqa: BLE001
                logging.exception("timer failed")

    threading.Thread(target=timer_loop, daemon=True).start()
    server = ThreadingHTTPServer(("127.0.0.1", args.port), Handler)
    signal.signal(signal.SIGTERM, lambda *_: (procs.stop_all(), os._exit(0)))
    try:
        server.serve_forever()
    finally:
        procs.stop_all()


if __name__ == "__main__":
    main()
