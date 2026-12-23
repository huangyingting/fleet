#!/usr/bin/env bash
# Certificate automation check against Pebble (Let's Encrypt's test ACME
# server) in Docker. Pebble is told to treat every challenge as valid, so
# this verifies issuance, per-site certificates, SNI selection and the
# certificate cache - not challenge reachability.
#
#   cargo build -p fleet-gateway && scripts/acme-pebble-check.sh
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
BIN="$ROOT/target/debug/fleet-gateway"
WORK=$(mktemp -d /tmp/fleet-pebble.XXXXXX)
PORT=18443
IMAGE=ghcr.io/letsencrypt/pebble:latest

cleanup() {
  [ -n "${GW_PID:-}" ] && kill "$GW_PID" 2>/dev/null || true
  docker rm -f fleet-pebble >/dev/null 2>&1 || true
  rm -rf "$WORK"
}
trap cleanup EXIT

cid=$(docker create "$IMAGE")
docker cp "$cid:/test/certs/pebble.minica.pem" "$WORK/pebble-ca.pem" >/dev/null
docker rm "$cid" >/dev/null
docker run -d --name fleet-pebble -p 14000:14000 -p 15000:15000 \
  -e PEBBLE_VA_ALWAYS_VALID=1 -e PEBBLE_VA_NOSLEEP=1 \
  "$IMAGE" -config /test/config/pebble-config.json -strict=false >/dev/null
until curl -sk https://localhost:14000/dir >/dev/null; do sleep 0.5; done

echo "admin-token" > "$WORK/admin.token"
cat > "$WORK/gateway.toml" <<EOF
listen = "127.0.0.1:$PORT"
admin_listen = "127.0.0.1:19111"
admin_token_file = "$WORK/admin.token"
keys_file = "$WORK/keys.json"

[tls]
mode = "acme"
cache_dir = "$WORK/acme"
directory_url = "https://localhost:14000/dir"
directory_ca_file = "$WORK/pebble-ca.pem"

[[sites]]
hosts = ["api.fleet.test"]
kind = "llm"

[[sites]]
hosts = ["app.fleet.test", "www.fleet.test"]
kind = "proxy"
upstreams = ["http://127.0.0.1:9"]
EOF

start() {
  "$BIN" serve --config "$WORK/gateway.toml" >>"$WORK/gateway.log" 2>&1 &
  GW_PID=$!
}

san() { # SNI -> subjectAltName of the served certificate
  echo | timeout 5 openssl s_client -connect "127.0.0.1:$PORT" -servername "$1" 2>/dev/null \
    | openssl x509 -noout -ext subjectAltName 2>/dev/null | tail -1 | tr -d ' '
}

issuer() {
  echo | timeout 5 openssl s_client -connect "127.0.0.1:$PORT" -servername "$1" 2>/dev/null \
    | openssl x509 -noout -issuer 2>/dev/null
}

wait_for() { # SNI expected-SAN
  for _ in $(seq 1 120); do
    [ "$(san "$1")" = "$2" ] && return 0
    sleep 0.5
  done
  echo "FAIL: $1 never served a certificate for $2 (got '$(san "$1")')" >&2
  tail -20 "$WORK/gateway.log" >&2
  exit 1
}

start
wait_for api.fleet.test "DNS:api.fleet.test"
wait_for app.fleet.test "DNS:app.fleet.test,DNS:www.fleet.test"
wait_for www.fleet.test "DNS:app.fleet.test,DNS:www.fleet.test"
echo "PASS: one certificate per site, chosen by SNI"
issuer api.fleet.test | grep -qi pebble && echo "PASS: issued by the configured ACME CA ($(issuer api.fleet.test))"
[ -n "$(san unknown.fleet.test)" ] && echo "PASS: unknown SNI gets the default certificate ($(san unknown.fleet.test))"
orders_before=$(grep -c "DeployedNewCert" "$WORK/gateway.log" || true)

kill "$GW_PID"; wait "$GW_PID" 2>/dev/null || true
start
wait_for api.fleet.test "DNS:api.fleet.test"
orders_after=$(grep -c "DeployedNewCert" "$WORK/gateway.log" || true)
if [ "$orders_after" = "$orders_before" ] && grep -q "DeployedCachedCert" "$WORK/gateway.log"; then
  echo "PASS: restart reuses cached certificates (no new orders)"
else
  echo "FAIL: restart ordered new certificates ($orders_before -> $orders_after)" >&2
  exit 1
fi
echo "ACME check passed"
