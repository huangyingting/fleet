#!/usr/bin/env bash
# Smoke test of the console in a real browser (headless Chrome): a gateway
# with some state, every tab rendered with live data, the sign-in page
# without a token.
#
#   cargo build -p wafi-gateway && scripts/console-smoke.sh
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
GW="${GW:-$ROOT/target/debug/wafi-gateway}"
CHROME="${CHROME:-google-chrome}"
W=$(mktemp -d)
GPID=""
trap '[ -n "$GPID" ] && kill $GPID 2>/dev/null; rm -rf "$W"' EXIT
fail() { echo "FAIL: $*" >&2; exit 1; }

TOKEN=console-smoke-token-0123456789
echo "$TOKEN" > "$W/admin.token"
echo '{"keys":[]}' > "$W/keys.json"
cat > "$W/policy.toml" <<CONF
[[rules]]
name = "attack"
action = "block"
when = { path = ["/attack"] }
[reputation.signals]
rule_block = 10
CONF
cat > "$W/gateway.toml" <<CONF
listen = "127.0.0.1:18600"
admin_listen = "127.0.0.1:18601"
admin_token_file = "$W/admin.token"
keys_file = "$W/keys.json"
[security]
policy_file = "$W/policy.toml"
state_dir = "$W/state"
[[sites]]
hosts = ["shop.test"]
kind = "proxy"
upstreams = ["http://127.0.0.1:1"]
api = { discover = true }
CONF
"$GW" serve --config "$W/gateway.toml" > "$W/gateway.log" 2>&1 &
GPID=$!
for _ in $(seq 50); do curl -sf -o /dev/null -H "Authorization: Bearer $TOKEN" http://127.0.0.1:18601/admin/v1/whoami && break; sleep 0.2; done
admin() { curl -sf -X "$1" -H "Authorization: Bearer $TOKEN" -H 'content-type: application/json' ${3:+-d "$3"} "http://127.0.0.1:18601$2" > /dev/null; }
# Some state: a ban, a blocked request (an event, a score, a rule hit), a
# policy version, a patch, an API call.
admin PUT /admin/v1/security/bans/203.0.113.9 '{"secs":600,"reason":"smoke"}'
for _ in 1 2; do curl -s -o /dev/null -H 'Host: shop.test' http://127.0.0.1:18600/attack; done
curl -s -o /dev/null -H 'Host: shop.test' http://127.0.0.1:18600/orders/42
curl -sf -X POST -H "Authorization: Bearer $TOKEN" --data-binary @"$W/policy.toml" "http://127.0.0.1:18601/admin/v1/security/policy?comment=smoke" > /dev/null
admin POST /admin/v1/security/patches '{"id":"smoke-patch","when":{"path":["/x"]}}'

render() {
  "$CHROME" --headless=new --disable-gpu --no-sandbox --user-data-dir="$W/chrome-$1" \
    --virtual-time-budget=6000 --dump-dom "http://127.0.0.1:18601/admin/ui/#$1${2:+&token=$2}" 2>/dev/null
}
check() {
  local tab=$1; shift
  local dom
  dom=$(render "$tab" "$TOKEN")
  for want in "$@"; do
    grep -qF -- "$want" <<<"$dom" || { echo "$dom" | head -c 3000 >&2; fail "$tab: no \"$want\""; }
  done
  echo "ok: $tab"
}
check overview "Under-attack mode" "Bans" "shop.test" "admin token · security admin"
check reputation "Reputation" "127.0.0.1" "rule_block"
check enforcement "203.0.113.9" "smoke" "Throttles"
check events "Security events" "attack" "/attack"
check rules "Rules &amp; WAF" "attack"
check policy "Security policy" "comment" "smoke"
check patches "Virtual patches" "smoke-patch" "detect"
check apis "APIs" "/orders/{id}"
# Without a token: the sign-in page. The token is never shown.
render overview | grep -qF "Sign in with your identity provider" || fail "no sign-in page"
echo "ok: sign-in page without a token"
render events "$TOKEN" | grep -qF "$TOKEN" && fail "the token is in the page"
echo "ok: the token is not in the page"
if [ -n "${SCREENSHOTS:-}" ]; then
  for tab in overview events policy; do
    "$CHROME" --headless=new --disable-gpu --no-sandbox --user-data-dir="$W/shot-$tab" --virtual-time-budget=6000 \
      --window-size=1400,900 --screenshot="$SCREENSHOTS/console-$tab.png" "http://127.0.0.1:18601/admin/ui/#$tab&token=$TOKEN" 2>/dev/null
  done
fi
echo "PASS"
