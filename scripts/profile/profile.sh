#!/bin/bash
# Profile the gateway under load: where request CPU time goes, per crate.
#
# Scenarios: HTTPS GET with a query and browser headers, POST JSON
# (1.8 KB), POST form, a blocked SQL injection (full OWASP CRS, blocking),
# HTTP/2 GET, and LLM chat completions streamed from the mock LLM. Each is
# warmed up, then loaded for 20 s while perf samples the gateway process
# alone (needs sudo for perf, wrk, h2load and caddy, the upstream).
#
# Inputs are beside this script; outputs (certificate, logs, perf data, the
# build) go to $WAFI_WORK/profile (default ~/wafi-work/profile).
#
#   scripts/profile/profile.sh            # all scenarios
#   scripts/profile/profile.sh post_json  # those whose names match
#   WAFI_PROFILE_WAF=off scripts/profile/profile.sh   # the WAF off (default block)
#
# Perf data and the per-crate summary go to $WORK/waf-<mode>/.
set -uo pipefail
DIR=$(cd "$(dirname "$0")" && pwd)
REPO=$(cd "$DIR/../.." && pwd)
WORK=${WAFI_WORK:-$HOME/wafi-work}/profile
ONLY=${1:-}
mkdir -p "$WORK/logs" "$WORK/state"
export WAFI_PROFILE_DIR=$DIR WAFI_PROFILE_WORK=$WORK

# A certificate and an admin token of its own; the configuration with paths.
[ -f "$WORK/cert.pem" ] || openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
  -keyout "$WORK/key.pem" -out "$WORK/cert.pem" -days 30 -subj "/CN=app.test" \
  -addext "subjectAltName=DNS:app.test,DNS:llm.test,DNS:localhost" 2>/dev/null
[ -f "$WORK/admin.token" ] || (umask 077; head -c 32 /dev/urandom | base64 >"$WORK/admin.token")
# Ports of their own ($WAFI_PROFILE_PORT, default 28443; the admin API one above).
PORT=${WAFI_PROFILE_PORT:-28443}
WAF=${WAFI_PROFILE_WAF:-block}
OUT=$WORK/waf-$WAF
mkdir -p "$OUT"
sed "s|@WORK@|$WORK|g; s|@DIR@|$DIR|g; s|@REPO@|$REPO|g; s|@PORT@|$PORT|g; s|@ADMIN_PORT@|$((PORT + 1))|g; s|@WAF@|$WAF|g" \
  "$DIR/gateway.toml.in" >"$WORK/gateway.toml"
python3 -I - "$WORK/body.json" <<'EOF'
import json, sys
body = {"user": {"name": "Alice Example", "email": "alice@example.com", "tags": ["a", "b", "c"]},
        "order": {"id": 12345, "items": [{"sku": f"SKU-{i}", "qty": i % 5 + 1, "price": 9.99 + i,
                                           "note": "fragile, handle with care"} for i in range(18)]},
        "comment": "Please deliver after 5pm. Thanks!"}
open(sys.argv[1], "w").write(json.dumps(body))
EOF

# A release build with frame pointers and line tables, for call stacks.
export CARGO_TARGET_DIR=$WORK/target
export RUSTFLAGS="-C force-frame-pointers=yes"
export CARGO_PROFILE_RELEASE_DEBUG=line-tables-only CARGO_PROFILE_RELEASE_STRIP=false
cd "$REPO"
cargo build -q --release -p wafi-gateway -p wafi-mock-llm || exit 1
GW=$CARGO_TARGET_DIR/release/wafi-gateway
# An API key for the LLM site (llm.lua sends it).
[ -f "$WORK/api.key" ] || (umask 077; rm -f "$WORK/keys.json"
  $GW keys --file "$WORK/keys.json" create --name profile --rpm 1000000000 --tpm 1000000000000 --max-concurrency 100000 | awk '/^secret:/ { print $2 }' >"$WORK/api.key")
export WAFI_PROFILE_KEY=$(cat "$WORK/api.key")
$GW check --config "$WORK/gateway.toml" >"$WORK/logs/check.txt" || { cat "$WORK/logs/check.txt"; exit 1; }

caddy run --config "$DIR/Caddyfile" --adapter caddyfile >"$WORK/logs/caddy.log" 2>&1 &
CADDY=$!
"$CARGO_TARGET_DIR/release/wafi-mock-llm" --listen 127.0.0.1:8000 --ttft-ms 0 --tokens-per-second 100000 --max-running 100000 \
  >"$WORK/logs/mock.log" 2>&1 &
MOCK=$!
$GW serve --config "$WORK/gateway.toml" >"$WORK/logs/gateway.log" 2>&1 &
GWPID=$!
trap 'kill $CADDY $MOCK $GWPID 2>/dev/null' EXIT
URL=https://localhost:$PORT
for _ in $(seq 100); do curl -sk -o /dev/null $URL/ -H 'Host: app.test' && break; sleep 0.2; done
kill -0 $GWPID 2>/dev/null && curl -sk -o /dev/null $URL/ -H 'Host: app.test' \
  || { echo "the gateway is not serving on $URL:"; tail -5 "$WORK/logs/gateway.log"; exit 1; }
run() { # name, load command...
  local name=$1; shift
  [ -n "$ONLY" ] && [[ $name != *$ONLY* ]] && return
  echo "== $name"
  "$@" >"$WORK/logs/warm-$WAF-$name.txt" 2>&1 # warm up (same load, discarded)
  sudo -n perf record -F 999 -g -p $GWPID -o "$OUT/$name.perf" -- sleep 20 >/dev/null 2>&1 &
  local PERF=$!
  "$@" | tee "$WORK/logs/load-$WAF-$name.txt" | grep -E "Requests/sec|requests in|Non-2xx|finished in|req/s"
  wait $PERF
  sudo -n chown "$(id -u)" "$OUT/$name.perf"
}
W="wrk -t2 -c64 -d20s --latency"
run get_query  $W -s "$DIR/get_query.lua" $URL/
run post_json  $W -s "$DIR/post_json.lua" $URL/
run post_form  $W -s "$DIR/post_form.lua" $URL/
run attack     $W -s "$DIR/attack.lua" $URL/
run h2_get     h2load -c64 -m8 -D 20 -H 'Host: app.test' "$URL/products?id=1"
run llm_stream $W -s "$DIR/llm.lua" $URL/

# Self time per crate (the crate of the innermost Rust frame; C and
# assembly such as aws-lc's by name).
for f in "$OUT"/*.perf; do
  name=${f##*/}
  [ -n "$ONLY" ] && [[ $name != *$ONLY* ]] && continue
  echo "== ${name%.perf}"
  perf report -i "$f" --no-children --sort sym --stdio -g none --no-inline 2>/dev/null | python3 -I "$DIR/by_crate.py"
done | tee "$OUT/by-crate.txt"
