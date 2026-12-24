#!/usr/bin/env bash
# The XDP test gateway: fleet-gateway proxying plain HTTP to bench-backend,
# with the XDP guard ready (`xdp-on`, `xdp-off`).
set -euo pipefail
bash /tmp/bench/common.sh
apt-get install -y -qq sysstat ethtool jq linux-tools-common "linux-tools-$(uname -r)" > /dev/null 2>&1 || apt-get install -y -qq sysstat ethtool jq > /dev/null
mkdir -p /opt/fleet /etc/bench
curl -fsSL "$FLEET_URL" | tar -xz -C /opt/fleet --strip-components=1
install -m 0755 /opt/fleet/bin/fleet-gateway /usr/local/bin/fleet-gateway
head -c 32 /dev/urandom | base64 > /etc/bench/admin.token
fleet-gateway keys --file /etc/bench/keys.json create --name bench > /dev/null
cat > /etc/bench/xdp.toml <<'CONF'
listen = "0.0.0.0:80"
admin_listen = "127.0.0.1:9101"
admin_token_file = "/etc/bench/admin.token"
keys_file = "/etc/bench/keys.json"
[edge]
requests_per_minute_per_ip = 1000000000
max_connections = 1000000
max_connections_per_ip = 1000000
[[sites]]
kind = "proxy"
upstreams = ["http://10.80.1.30:8080"]
waf = "off"
[xdp]
interface = "eth0"
mode = "auto"
syn_per_second = 0
syn_cookies = true
drop_closed_ports = true
stats_file = "/run/fleet-xdp/stats.json"
CONF
fleet-gateway check --config /etc/bench/xdp.toml > /dev/null
ulimit -n 1000000
nohup fleet-gateway serve --config /etc/bench/xdp.toml > /var/log/fleet-serve.log 2>&1 &
cat > /usr/local/bin/xdp-on <<'S'
#!/usr/bin/env bash
pkill -f 'fleet-gateway xdp run' 2>/dev/null; sleep 1
nohup fleet-gateway xdp run --config /etc/bench/xdp.toml > /var/log/fleet-xdp.log 2>&1 &
sleep 4; ip -br link show eth0 >/dev/null; ip link show eth0 | grep -o 'prog/xdp[^ ]* id [0-9]*' || echo "not attached"
S
cat > /usr/local/bin/xdp-off <<'S'
#!/usr/bin/env bash
pkill -f 'fleet-gateway xdp run' 2>/dev/null; sleep 2; ip link show eth0 | grep -q prog/xdp && echo "still attached" || echo "detached"
S
chmod +x /usr/local/bin/xdp-on /usr/local/bin/xdp-off
sleep 2; curl -s -o /dev/null -w "proxy %{http_code}\n" http://127.0.0.1/1k
nproc; uname -r; ethtool -i eth0 | head -1; ip -br link
