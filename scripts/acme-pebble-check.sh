#!/usr/bin/env bash
# Certificate automation against Pebble (Let's Encrypt's test CA), with every
# challenge really validated: pebble-challtestsrv answers DNS (all names
# resolve to 127.0.0.1) and takes the dns-01 TXT records.
#
#   tls-alpn-01, http-01, dns-01 with a wildcard, on-demand (allow list, ask
#   service, refusal), and the certificate cache across a restart.
#
#   cargo build --release -p fleet-gateway && scripts/acme-pebble-check.sh
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
BIN="${GW:-$ROOT/target/release/fleet-gateway}"
WORK=$(mktemp -d /tmp/fleet-pebble.XXXXXX)
PEBBLE=ghcr.io/letsencrypt/pebble:latest
CHALLTEST=ghcr.io/letsencrypt/pebble-challtestsrv:latest
GW_PID=""
ASK_PID=""

cleanup() {
  [ -n "$GW_PID" ] && kill "$GW_PID" 2>/dev/null || true
  [ -n "$ASK_PID" ] && kill "$ASK_PID" 2>/dev/null || true
  docker rm -f fleet-pebble fleet-challtestsrv >/dev/null 2>&1 || true
  rm -rf "$WORK"
}
trap cleanup EXIT

fail() { echo "FAIL: $*" >&2; tail -30 "$WORK"/gateway-*.log >&2 2>/dev/null || true; exit 1; }

cid=$(docker create "$PEBBLE")
docker cp "$cid:/test/certs/pebble.minica.pem" "$WORK/pebble-ca.pem" >/dev/null
docker rm "$cid" >/dev/null
docker run -d --name fleet-challtestsrv --network host "$CHALLTEST" \
  -defaultIPv4 127.0.0.1 -defaultIPv6 "" -http01 "" -https01 "" -tlsalpn01 "" -doh "" >/dev/null
docker run -d --name fleet-pebble --network host -e PEBBLE_VA_NOSLEEP=1 "$PEBBLE" \
  -config /test/config/pebble-config.json -strict=false -dnsserver 127.0.0.1:8053 >/dev/null
until curl -sk https://localhost:14000/dir >/dev/null; do sleep 0.5; done

echo "admin-token" > "$WORK/admin.token"
echo '{"keys":[]}' > "$WORK/keys.json"
# dns-01 through a command: TXT records into challtestsrv.
cat > "$WORK/dns-hook.sh" <<'EOF'
#!/bin/sh
case "$1" in
  present) curl -sf -X POST -d "{\"host\":\"$2.\",\"value\":\"$3\"}" http://127.0.0.1:8055/set-txt ;;
  cleanup) curl -sf -X POST -d "{\"host\":\"$2.\"}" http://127.0.0.1:8055/clear-txt ;;
esac
EOF
chmod +x "$WORK/dns-hook.sh"

# gateway <name> <listen> <tls settings> <rest>
gateway() {
  local name=$1 listen=$2 tls=$3 rest=$4
  cat > "$WORK/$name.toml" <<EOF
listen = "$listen"
admin_listen = "127.0.0.1:19111"
admin_token_file = "$WORK/admin.token"
keys_file = "$WORK/keys.json"
$rest

[tls]
mode = "acme"
cache_dir = "$WORK/acme-$name"
directory_url = "https://localhost:14000/dir"
directory_ca_file = "$WORK/pebble-ca.pem"
$tls
EOF
  "$BIN" check --config "$WORK/$name.toml" >/dev/null || fail "$name: configuration refused"
  "$BIN" serve --config "$WORK/$name.toml" >>"$WORK/gateway-$name.log" 2>&1 &
  GW_PID=$!
}

stop() { kill "$GW_PID" 2>/dev/null; wait "$GW_PID" 2>/dev/null || true; GW_PID=""; }

san() { # port SNI -> subjectAltName of the certificate served
  echo | timeout 15 openssl s_client -connect "127.0.0.1:$1" -servername "$2" 2>/dev/null \
    | openssl x509 -noout -ext subjectAltName 2>/dev/null | tail -1 | tr -d ' ' \
    | tr ',' '\n' | sort | paste -sd, - || true
}

wait_for() { # port SNI expected-SAN
  for _ in $(seq 1 60); do
    [ "$(san "$1" "$2")" = "$3" ] && return 0
    sleep 1
  done
  fail "$2 never got a certificate for $3 (got '$(san "$1" "$2")')"
}

# --- tls-alpn-01 (on the HTTPS port; Pebble validates on 5001)
gateway alpn 127.0.0.1:5001 'challenge = "tls-alpn-01"' '
[[sites]]
hosts = ["alpn.fleet.test"]
kind = "llm"'
wait_for 5001 alpn.fleet.test "DNS:alpn.fleet.test"
stop
echo "ok: tls-alpn-01"

# Restart: the cached certificate serves at once, nothing is reissued.
gateway alpn 127.0.0.1:5001 'challenge = "tls-alpn-01"' '
[[sites]]
hosts = ["alpn.fleet.test"]
kind = "llm"'
wait_for 5001 alpn.fleet.test "DNS:alpn.fleet.test"
[ "$(grep -c 'certificate issued' "$WORK/gateway-alpn.log")" = 1 ] || fail "the cached certificate was reissued"
stop
echo "ok: certificate cache"

# --- http-01 (port 80's listener; Pebble validates on 5002)
gateway http 127.0.0.1:18443 'challenge = "http-01"' '
http_redirect_listen = "127.0.0.1:5002"
[[sites]]
hosts = ["http.fleet.test"]
kind = "llm"'
wait_for 18443 http.fleet.test "DNS:http.fleet.test"
stop
echo "ok: http-01"

# --- dns-01 with a wildcard
gateway dns 127.0.0.1:18444 "challenge = \"dns-01\"
domains = [\"wild.fleet.test\", \"*.wild.fleet.test\"]
dns = { provider = \"exec\", command = [\"$WORK/dns-hook.sh\"] }
dns_resolvers = [\"127.0.0.1:8053\"]
dns_propagation_timeout_secs = 30" ''
wait_for 18444 anything.wild.fleet.test "DNS:*.wild.fleet.test,DNS:wild.fleet.test"
stop
echo "ok: dns-01 with a wildcard"
# The CA may list the names in another order: still the same certificate.
gateway dns 127.0.0.1:18444 "challenge = \"dns-01\"
domains = [\"wild.fleet.test\", \"*.wild.fleet.test\"]
dns = { provider = \"exec\", command = [\"$WORK/dns-hook.sh\"] }" ''
wait_for 18444 wild.fleet.test "DNS:*.wild.fleet.test,DNS:wild.fleet.test"
sleep 2
[ "$(grep -c 'certificate issued' "$WORK/gateway-dns.log")" = 1 ] || fail "the cached wildcard certificate was reissued"
stop
echo "ok: wildcard certificate cache"

# --- on demand: an allow list, an ask service, and a refusal
python3 - <<'EOF' &
import http.server, urllib.parse
class H(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_GET(self):
        domain = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query).get("domain", [""])[0]
        self.send_response(200 if domain == "approved.fleet.test" else 403); self.end_headers()
http.server.HTTPServer(("127.0.0.1", 18099), H).serve_forever()
EOF
ASK_PID=$!
gateway ondemand 127.0.0.1:5001 'challenge = "tls-alpn-01"
on_demand = { allow = ["*.customers.fleet.test"], ask = "http://127.0.0.1:18099/check" }' '
[[sites]]
kind = "llm"'
sleep 1
wait_for 5001 shop1.customers.fleet.test "DNS:shop1.customers.fleet.test"
wait_for 5001 approved.fleet.test "DNS:approved.fleet.test"
got=$(san 5001 evil.fleet.test)
[ -z "$got" ] || fail "evil.fleet.test got a certificate: $got"
grep -q "evil.fleet.test is not allowed on demand" "$WORK/gateway-ondemand.log" || fail "no refusal logged for evil.fleet.test"
stop
echo "ok: on-demand certificates (allow list, ask service, refusal)"
echo "PASS"
