#!/usr/bin/env bash
# End-to-end test of the XDP guard in a network namespace (needs sudo and
# clang; touches no real interface):
#
#   veth vxdp0 (10.199.0.1, gateway) <-> vxdp1 in netns xdpt (clients .2-.5)
#
# Checks: allowed traffic passes, deny-listed and banned sources are dropped
# in the driver, a SYN flood from one source is cut to its rate while other
# clients are served, and the filter disappears when its process stops.
#
#   cargo build --release -p fleet-gateway && scripts/test-xdp.sh
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
GW="${GW:-$ROOT/target/release/fleet-gateway}"
WORK=$(mktemp -d)
NS=xdpt
LOADER=""

cleanup() {
  [ -n "$LOADER" ] && sudo kill -TERM "$LOADER" 2>/dev/null || true
  [ -n "${GATEWAY:-}" ] && kill "$GATEWAY" 2>/dev/null || true
  sudo ip netns del "$NS" 2>/dev/null || true
  sudo ip link del vxdp0 2>/dev/null || true
  rm -rf "$WORK"
}
trap cleanup EXIT

fail() { echo "FAIL: $*" >&2; exit 1; }
in_ns() { sudo ip netns exec "$NS" "$@"; }
fetch() { in_ns curl -s -m 2 --interface "10.199.0.$1" http://10.199.0.1:18090/healthz -o /dev/null -w "%{http_code}" || true; }
counter() { sudo "$GW" xdp status | awk -v name="$1" '$1 == name { print $2 }'; }

sudo ip netns del "$NS" 2>/dev/null || true
sudo ip link del vxdp0 2>/dev/null || true
sudo ip netns add "$NS"
sudo ip link add vxdp0 type veth peer name vxdp1
sudo ip link set vxdp1 netns "$NS"
sudo ip addr add 10.199.0.1/24 dev vxdp0
sudo ip link set vxdp0 up
in_ns sh -c 'ip link set lo up; ip link set vxdp1 up; for i in 2 3 4 5; do ip addr add 10.199.0.$i/24 dev vxdp1; done'

head -c 32 /dev/urandom | base64 > "$WORK/admin.token"
echo '{"keys":[]}' > "$WORK/keys.json"
cat > "$WORK/policy.toml" <<EOF
[ip_sets.blocked]
addresses = ["10.199.0.5"]
[[rules]]
name = "blocked"
action = "block"
when = { ip_set = ["blocked"] }
EOF
cat > "$WORK/gateway.toml" <<EOF
listen = "10.199.0.1:18090"
admin_listen = "127.0.0.1:19190"
admin_token_file = "$WORK/admin.token"
keys_file = "$WORK/keys.json"
[security]
policy_file = "$WORK/policy.toml"
state_dir = "$WORK/state"
[[pools]]
name = "m"
backends = ["http://127.0.0.1:1"]
[xdp]
interface = "vxdp0"
syn_per_second = 20
syn_burst = 20
deny_ip_sets = ["blocked"]
EOF
"$GW" check --config "$WORK/gateway.toml" > /dev/null
"$GW" serve --config "$WORK/gateway.toml" > "$WORK/gateway.log" 2>&1 &
GATEWAY=$!
sleep 2
[ "$(fetch 2)" = 200 ] || fail "gateway not reachable"

sudo "$GW" xdp run --config "$WORK/gateway.toml" > "$WORK/xdp.log" 2>&1 &
sleep 3
LOADER=$(pgrep -f "xdp run --config $WORK/gateway.toml" | grep -v "^$$\$" | tail -1)
ip -d link show vxdp0 | grep -q "prog/xdp" || { cat "$WORK/xdp.log"; fail "filter not attached"; }
echo "ok: attached ($(sed 's/\x1b\[[0-9;]*m//g' "$WORK/xdp.log" | grep -o 'mode="[a-z]*"' | head -1))"

[ "$(fetch 2)" = 200 ] || fail "allowed client refused"
[ "$(fetch 5)" = 000 ] || fail "deny-listed client got through"
echo "ok: allowed client served, deny-listed client dropped"

curl -s -X PUT -H "Authorization: Bearer $(cat "$WORK/admin.token")" -H 'content-type: application/json' \
  -d '{"secs":600}' http://127.0.0.1:19190/admin/v1/security/bans/10.199.0.3 > /dev/null
sleep 3
[ "$(fetch 3)" = 000 ] || fail "banned client got through"
echo "ok: a ban reaches the kernel within seconds"

before=$(counter syn_limited)
in_ns python3 - <<'EOF'
import random, socket, struct
def csum(d):
    s = sum(struct.unpack("!%dH" % (len(d) // 2), d)); s = (s >> 16) + (s & 0xffff); s += s >> 16
    return ~s & 0xffff
sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_RAW)
src, dst = socket.inet_aton("10.199.0.4"), socket.inet_aton("10.199.0.1")
for i in range(20000):
    tcp = struct.pack("!HHLLBBHHH", random.randint(1024, 65535), 18090, random.getrandbits(32), 0, 0x50, 0x02, 64240, 0, 0)
    tcp = tcp[:16] + struct.pack("!H", csum(src + dst + struct.pack("!BBH", 0, 6, 20) + tcp)) + tcp[18:]
    sock.sendto(struct.pack("!BBHHHBBH4s4s", 0x45, 0, 40, i & 0xffff, 0, 64, 6, 0, src, dst) + tcp, ("10.199.0.1", 0))
EOF
limited=$(( $(counter syn_limited) - before ))
[ "$limited" -gt 19900 ] || fail "SYN flood: only $limited of 20000 dropped"
[ "$(fetch 2)" = 200 ] || fail "allowed client refused during the flood"
echo "ok: SYN flood cut ($limited of 20000 dropped), other clients served"

sudo kill -TERM "$LOADER"
LOADER=""
sleep 1
ip -d link show vxdp0 | grep -q "prog/xdp" && fail "filter still attached after the loader stopped"
[ "$(fetch 2)" = 200 ] || fail "traffic not flowing after the loader stopped"
echo "ok: filter gone when its process stops"
echo "PASS"
