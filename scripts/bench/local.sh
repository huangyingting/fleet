#!/usr/bin/env bash
# Local before/after benchmark on one machine, each process on its own CPUs:
# backend 6-7, gateway 2-3, load 0-1,4-5. Relative numbers only (loopback).
#   scripts/bench/local.sh [gateway binary] [seconds]
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
GW=${1:-$ROOT/target/release/fleet-gateway}
SECS=${2:-10}
W=$(mktemp -d)
trap 'kill $(jobs -p) 2>/dev/null; rm -rf "$W"' EXIT
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 -subj /CN=bench.test \
  -keyout "$W/key.pem" -out "$W/cert.pem" 2>/dev/null
echo token > "$W/admin.token"
echo '{"keys":[]}' > "$W/keys.json"
cat > "$W/gw.toml" <<CONF
listen = "127.0.0.1:18443"
admin_listen = "127.0.0.1:19443"
admin_token_file = "$W/admin.token"
keys_file = "$W/keys.json"
[tls]
mode = "files"
cert_file = "$W/cert.pem"
key_file = "$W/key.pem"
[edge]
requests_per_minute_per_ip = 1000000000
max_connections_per_ip = 1000000
[[sites]]
kind = "proxy"
upstreams = ["http://127.0.0.1:18081"]
waf = "off"
CONF
ulimit -n 1000000
taskset -c 6,7 "$ROOT/target/release/examples/bench_backend" 127.0.0.1:18081 &
taskset -c 2,3 "$GW" serve --config "$W/gw.toml" > "$W/gw.log" 2>&1 &
for _ in $(seq 50); do curl -sk -o /dev/null https://127.0.0.1:18443/1k && break; sleep 0.2; done
url=https://127.0.0.1:18443/1k
taskset -c 0,1,4,5 wrk -t4 -c128 -d3s "$url" > /dev/null
h1=$(taskset -c 0,1,4,5 wrk -t4 -c128 -d"${SECS}s" --latency "$url" | awk '/Requests\/sec/ {print $2} / 99%/ {p=$2} END {print p}' | paste -sd' ')
h2=$(taskset -c 0,1,4,5 h2load -t4 -c32 -m10 -D"$SECS" "$url" 2>/dev/null | awk '/^finished in/ {print $4}')
tls=$(taskset -c 0,1,4,5 wrk -t4 -c32 -d"${SECS}s" -H 'Connection: close' "$url" | awk '/Requests\/sec/ {print $2}')
echo "h1 req/s, p99: $h1 | h2 req/s: $h2 | new TLS/s: $tls"
