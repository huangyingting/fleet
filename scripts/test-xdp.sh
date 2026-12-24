#!/usr/bin/env bash
# End-to-end test of the XDP guard in a network namespace (needs sudo and
# clang; touches no real interface):
#
#   veth vxdp0 (10.199.0.1, gateway) <-> vxdp1 in netns xdpt (clients .2-.6)
#
# Checks: allowed traffic passes; deny-listed and banned sources are dropped
# in the driver; a SYN flood from one source is cut to its rate while other
# clients are served, IPv6 SYNs behind extension headers included; SYNs to
# closed ports are dropped; QUIC handshake floods are cut; bans reach the
# driver through the enforcement stream within a second; a throttled
# source gets its own SYN rate, and the under-attack mode scales the
# rates; UDP floods to a UDP proxy's port are cut; the counters reach the
# gateway's metrics; a reload (SIGHUP) takes effect; under a
# spoofed SYN flood the guard answers with SYN cookies and real clients
# still connect; the filter disappears when its process stops.
#
#   cargo build --release -p wafi-gateway && scripts/test-xdp.sh
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
GW="${GW:-$ROOT/target/release/wafi-gateway}"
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
fetch() { in_ns curl -sk -m 2 --interface "10.199.0.$1" https://10.199.0.1:18090/healthz -o /dev/null -w "%{http_code}" || true; }
counter() { sudo "$GW" xdp status | awk -v name="$1" '$1 == name { print $2 }'; }

sudo ip netns del "$NS" 2>/dev/null || true
sudo ip link del vxdp0 2>/dev/null || true
sudo ip netns add "$NS"
sudo ip link add vxdp0 type veth peer name vxdp1
sudo ip link set vxdp1 netns "$NS"
sudo ip addr add 10.199.0.1/24 dev vxdp0
sudo ip -6 addr add fd00:199::1/64 dev vxdp0 nodad
sudo ip link set vxdp0 up
in_ns sh -c 'ip link set lo up; ip link set vxdp1 up; for i in 2 3 4 5 6; do ip addr add 10.199.0.$i/24 dev vxdp1; ip -6 addr add fd00:199::$i/64 dev vxdp1 nodad; done'
# Replies the filter sends back (SYN cookies, XDP_TX) are taken by a veth
# peer only when it runs an XDP program of its own: one that passes all.
printf '%s\n' '__attribute__((section("xdp"), used)) int pass(void *ctx) { return 2; }' \
  'char _license[] __attribute__((section("license"), used)) = "MIT";' > "$WORK/pass.c"
clang -O2 -target bpfel -c "$WORK/pass.c" -o "$WORK/pass.o"
in_ns ip link set dev vxdp1 xdpdrv obj "$WORK/pass.o" sec xdp
GW_MAC=$(cat /sys/class/net/vxdp0/address)
NS_MAC=$(in_ns cat /sys/class/net/vxdp1/address)
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 -subj /CN=gw \
  -keyout "$WORK/key.pem" -out "$WORK/cert.pem" 2> /dev/null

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
http3 = true
[tls]
mode = "files"
cert_file = "$WORK/cert.pem"
key_file = "$WORK/key.pem"
[security]
policy_file = "$WORK/policy.toml"
state_dir = "$WORK/state"
[[pools]]
name = "m"
backends = ["http://127.0.0.1:1"]
[[udp]]
name = "dns"
listen = "10.199.0.1:5353"
upstreams = ["127.0.0.1:5354"]
[xdp]
interface = "vxdp0"
syn_per_second = 20
syn_burst = 20
quic_per_second = 20
quic_burst = 20
udp_per_second = 20
udp_burst = 20
drop_closed_ports = true
deny_ip_sets = ["blocked"]
stats_file = "$WORK/xdp-stats.json"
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

syns() {
  in_ns env SRC="$1" COUNT="$2" python3 - <<'EOF'
import os, random, socket, struct
def csum(d):
    s = sum(struct.unpack("!%dH" % (len(d) // 2), d)); s = (s >> 16) + (s & 0xffff); s += s >> 16
    return ~s & 0xffff
sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_RAW)
src, dst = socket.inet_aton(os.environ["SRC"]), socket.inet_aton("10.199.0.1")
for i in range(int(os.environ["COUNT"])):
    tcp = struct.pack("!HHLLBBHHH", random.randint(1024, 65535), 18090, random.getrandbits(32), 0, 0x50, 0x02, 64240, 0, 0)
    tcp = tcp[:16] + struct.pack("!H", csum(src + dst + struct.pack("!BBH", 0, 6, 20) + tcp)) + tcp[18:]
    sock.sendto(struct.pack("!BBHHHBBH4s4s", 0x45, 0, 40, i & 0xffff, 0, 64, 6, 0, src, dst) + tcp, ("10.199.0.1", 0))
EOF
}

admin() { curl -s -X "$1" -H "Authorization: Bearer $(cat "$WORK/admin.token")" -H 'content-type: application/json' ${3:+-d "$3"} "http://127.0.0.1:19190/admin/v1/security/$2"; }
# The loader follows the enforcement stream: a ban is in the driver at once.
grep -q '"streaming":true' "$WORK/xdp-stats.json" 2>/dev/null || sleep 6
grep -q '"streaming":true' "$WORK/xdp-stats.json" || fail "the loader does not follow the enforcement stream"
denied=$(counter denied)
admin PUT bans/10.199.0.3 '{"secs":600}' > /dev/null
started=$(date +%s%N)
# One SYN at a time from the banned address until the driver drops one.
until [ "$(counter denied)" -gt "$denied" ]; do
  [ $(( ($(date +%s%N) - started) / 1000000 )) -lt 3000 ] || fail "the ban did not reach the driver"
  syns 10.199.0.3 1
done
elapsed=$(( ($(date +%s%N) - started) / 1000000 ))
[ "$elapsed" -lt 1000 ] || fail "the ban took ${elapsed} ms to reach the driver"
[ "$(fetch 3)" = 000 ] || fail "banned client got through"
echo "ok: a ban reaches the driver at once (dropped there after ${elapsed} ms)"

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


# A throttled source: its own, lower rate (5 a second, burst 2), and back
# to the global one when the throttle is lifted.
admin PUT throttles/10.199.0.6 '{"connections_per_second":5,"secs":600}' > /dev/null
sleep 0.3
throttled=$(counter throttled)
syns 10.199.0.6 1000
throttled=$(( $(counter throttled) - throttled ))
[ "$throttled" -gt 990 ] || fail "throttle: only $throttled of 1000 SYNs held back"
admin DELETE throttles/10.199.0.6 > /dev/null
sleep 2
throttled=$(counter throttled); limited=$(counter syn_limited)
syns 10.199.0.6 1000
[ "$(counter throttled)" = "$throttled" ] || fail "throttle still applied after it was lifted"
[ $(( $(counter syn_limited) - limited )) -gt 950 ] || fail "the global rate does not apply after the throttle"
echo "ok: a throttled source gets its own rate in the driver ($throttled of 1000 held back), and the global one once lifted"

# The under-attack mode scales the driver's SYN rates.
admin PUT under_attack '{"secs":600}' > /dev/null
sleep 1
grep -q "SYN rates scaled" "$WORK/xdp.log" || fail "the under-attack mode did not reach the driver"
admin DELETE under_attack > /dev/null
echo "ok: the under-attack mode scales the driver's SYN rates"

# Frames from the namespace, built whole (any source, any header).
frames() {
  in_ns env GW_MAC="$GW_MAC" NS_MAC="$NS_MAC" KIND="$1" COUNT="$2" python3 - <<'EOF'
import os, random, socket, struct, time
def csum(d):
    if len(d) % 2:
        d += b"\0"
    s = sum(struct.unpack("!%dH" % (len(d) // 2), d)); s = (s >> 16) + (s & 0xffff); s += s >> 16
    return ~s & 0xffff
mac = lambda m: bytes.fromhex(m.replace(":", ""))
sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW)
sock.bind(("vxdp1", 0))
kind, count = os.environ["KIND"], int(os.environ["COUNT"])
eth = lambda proto: mac(os.environ["GW_MAC"]) + mac(os.environ["NS_MAC"]) + proto
for i in range(count):
    if kind == "syn6-ext":
        # A TCP SYN behind a destination-options header (PadN).
        src, dst = socket.inet_pton(socket.AF_INET6, "fd00:199::4"), socket.inet_pton(socket.AF_INET6, "fd00:199::1")
        tcp = struct.pack("!HHLLBBHHH", random.randint(1024, 65535), 18090, random.getrandbits(32), 0, 0x50, 0x02, 64240, 0, 0)
        tcp = tcp[:16] + struct.pack("!H", csum(src + dst + struct.pack("!LxxxB", 20, 6) + tcp)) + tcp[18:]
        ext = bytes([6, 0, 1, 4, 0, 0, 0, 0])
        frame = eth(b"\x86\xdd") + struct.pack("!LHBB", 6 << 28, len(ext) + len(tcp), 60, 64) + src + dst + ext + tcp
    elif kind == "udp":
        # Datagrams to the UDP proxy's port.
        src, dst = socket.inet_aton("10.199.0.4"), socket.inet_aton("10.199.0.1")
        payload = os.urandom(64)
        udp = struct.pack("!HHHH", random.randint(1024, 65535), 5353, 8 + len(payload), 0) + payload
        ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(udp), i & 0xffff, 0, 64, 17, 0, src, dst)
        frame = eth(b"\x08\x00") + ip[:10] + struct.pack("!H", csum(ip)) + ip[12:] + udp
    elif kind == "quic":
        # QUIC long-header (Initial) packets to the HTTP/3 port.
        src, dst = socket.inet_aton("10.199.0.4"), socket.inet_aton("10.199.0.1")
        payload = bytes([0xc0, 0, 0, 0, 1]) + os.urandom(1195)
        udp = struct.pack("!HHHH", random.randint(1024, 65535), 18090, 8 + len(payload), 0) + payload
        ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(udp), i & 0xffff, 0, 64, 17, 0, src, dst)
        frame = eth(b"\x08\x00") + ip[:10] + struct.pack("!H", csum(ip)) + ip[12:] + udp
    else:
        # A SYN (with MSS) from an address nobody answers for: spoofed.
        src, dst = socket.inet_aton("10.199.0.66"), socket.inet_aton("10.199.0.1")
        tcp = struct.pack("!HHLLBBHHH", random.randint(1024, 65535), 18090, random.getrandbits(32), 0, 0x60, 0x02, 64240, 0, 0) + bytes([2, 4, 5, 0xb4])
        tcp = tcp[:16] + struct.pack("!H", csum(src + dst + struct.pack("!BBH", 0, 6, len(tcp)) + tcp)) + tcp[18:]
        ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(tcp), i & 0xffff, 0, 64, 6, 0, src, dst)
        frame = eth(b"\x08\x00") + ip[:10] + struct.pack("!H", csum(ip)) + ip[12:] + tcp
    sock.send(frame)
    # About 10,000 a second: a veth peer takes only 256 frames sent back
    # (XDP_TX) at a time; a NIC's rings are far larger.
    if kind == "spoofed" and i % 100 == 99:
        time.sleep(0.01)
EOF
}

before=$(counter syn_limited)
frames syn6-ext 3000
limited=$(( $(counter syn_limited) - before ))
[ "$limited" -gt 2900 ] || fail "IPv6 SYNs behind an extension header: only $limited of 3000 limited"
echo "ok: IPv6 SYNs behind extension headers are limited ($limited of 3000 dropped)"

before=$(counter closed_port)
in_ns curl -sk -m 2 --interface 10.199.0.2 https://10.199.0.1:9999/ -o /dev/null || true
[ $(( $(counter closed_port) - before )) -ge 1 ] || fail "SYN to a closed port not dropped"
[ "$(fetch 2)" = 200 ] || fail "open port refused"
echo "ok: SYNs to closed ports dropped, the gateway's port open"

before=$(counter quic_limited)
frames quic 3000
limited=$(( $(counter quic_limited) - before ))
[ "$limited" -gt 2900 ] || fail "QUIC handshake flood: only $limited of 3000 dropped"
echo "ok: QUIC handshake flood cut ($limited of 3000 dropped)"

before=$(counter udp_limited)
frames udp 3000
limited=$(( $(counter udp_limited) - before ))
[ "$limited" -gt 2900 ] || fail "UDP flood to the UDP proxy: only $limited of 3000 dropped"
echo "ok: UDP flood to a UDP proxy's port cut ($limited of 3000 dropped)"

sleep 6
metrics=$(curl -s -H "Authorization: Bearer $(cat "$WORK/admin.token")" http://127.0.0.1:19190/metrics)
echo "$metrics" | grep -q 'wafi_gateway_xdp_packets_total{result="quic_limited"}' || fail "XDP counters not in the gateway's metrics"
echo "$metrics" | grep -q 'wafi_gateway_xdp_attached{mode=' || fail "XDP state not in the gateway's metrics"
echo "ok: counters in the gateway's metrics"

# Reload: no per-source SYN limit, so a spoofed flood fills the queue.
sed -i 's/^syn_per_second = 20/syn_per_second = 0/' "$WORK/gateway.toml"
sudo kill -HUP "$LOADER"
sleep 2
[ "$(counter syn_cookie)" = 0 ] || fail "cookies sent without a flood"
frames spoofed 30000 &
FLOOD=$!
sleep 0.5
during=$(fetch 2)
wait "$FLOOD"
cookies=$(counter syn_cookie)
[ "$cookies" -gt 1000 ] || fail "spoofed SYN flood: only $cookies SYN cookies sent"
[ "$during" = 200 ] || fail "client refused during the SYN flood ($during)"
[ "$(fetch 4)" = 200 ] || fail "client refused after the SYN flood"
echo "ok: reloaded; spoofed SYN flood answered with $cookies SYN cookies in the driver; clients connect through them"

sudo kill -TERM "$LOADER"
LOADER=""
sleep 1
ip -d link show vxdp0 | grep -q "prog/xdp" && fail "filter still attached after the loader stopped"
[ "$(fetch 2)" = 200 ] || fail "traffic not flowing after the loader stopped"
echo "ok: filter gone when its process stops"
echo "PASS"
