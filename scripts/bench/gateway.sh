#!/usr/bin/env bash
# The machine under test: fleet-gateway (release tarball at $FLEET_URL), and
# nginx and Caddy as reference proxies. One of them holds :443 at a time
# (`bench-proxy <name>`), same certificate, same upstream.
set -euo pipefail
bash /tmp/bench/common.sh
apt-get install -y -qq nginx sysstat ethtool jq > /dev/null
systemctl disable --now nginx > /dev/null 2>&1 || true

# Caddy: the latest release.
url=$(curl -fsSL https://api.github.com/repos/caddyserver/caddy/releases/latest \
  | jq -r '.assets[] | select(.name | test("linux_amd64.tar.gz$")) | .browser_download_url')
curl -fsSL "$url" | tar -xz -C /usr/local/bin caddy

# fleet-gateway.
mkdir -p /opt/fleet && curl -fsSL "$FLEET_URL" | tar -xz -C /opt/fleet --strip-components=1
install -m 0755 /opt/fleet/bin/fleet-gateway /usr/local/bin/fleet-gateway

mkdir -p /etc/bench
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 7 -subj /CN=bench.test \
  -addext "subjectAltName=DNS:bench.test" -keyout /etc/bench/key.pem -out /etc/bench/cert.pem 2>/dev/null
head -c 32 /dev/urandom | base64 > /etc/bench/admin.token
fleet-gateway keys --file /etc/bench/keys.json create --name bench > /dev/null

base() {
cat <<CONF
listen = "0.0.0.0:443"
admin_listen = "127.0.0.1:9101"
admin_token_file = "/etc/bench/admin.token"
keys_file = "/etc/bench/keys.json"
[tls]
mode = "files"
cert_file = "/etc/bench/cert.pem"
key_file = "/etc/bench/key.pem"
[edge]
requests_per_minute_per_ip = 1000000000
max_connections = 1000000
max_connections_per_ip = 1000000
CONF
}
CRS=$(find /opt/fleet -path '*coreruleset/rules' -type d | head -1)
WAFDIR=$(dirname "$(find /opt/fleet -name fleet-engine.conf | head -1)")
{ base; cat <<CONF
[[sites]]
kind = "proxy"
upstreams = ["http://10.80.1.30:8080"]
waf = "off"
CONF
} > /etc/bench/fleet.toml
{ base; cat <<CONF
[waf]
mode = "block"
rules = ["$WAFDIR/fleet-engine.conf", "$(dirname "$CRS")/crs-setup.conf.example", "$WAFDIR/fleet-before-crs.conf", "$CRS/*.conf"]
[[sites]]
kind = "proxy"
upstreams = ["http://10.80.1.30:8080"]
CONF
} > /etc/bench/fleet-waf.toml
{ base; cat <<CONF
[[sites]]
kind = "proxy"
upstreams = ["http://10.80.1.30:8080"]
waf = "off"
cache = {}
CONF
} > /etc/bench/fleet-cache.toml
for f in fleet fleet-waf fleet-cache; do fleet-gateway check --config /etc/bench/$f.toml > /dev/null; done

cat > /etc/bench/nginx.conf <<'CONF'
user www-data;
worker_processes auto;
worker_rlimit_nofile 1000000;
pid /run/nginx-bench.pid;
events { worker_connections 65536; multi_accept on; }
http {
  access_log off;
  upstream backend { server 10.80.1.30:8080; keepalive 1024; }
  server {
    # nginx 1.24 (Ubuntu 24.04): http2 on the listen line.
    listen 443 ssl http2 reuseport backlog=65535;
    ssl_certificate /etc/bench/cert.pem;
    ssl_certificate_key /etc/bench/key.pem;
    ssl_protocols TLSv1.3;
    keepalive_requests 1000000;
    location / {
      proxy_pass http://backend;
      proxy_http_version 1.1;
      proxy_set_header Connection "";
      proxy_set_header Host $host;
      proxy_set_header X-Forwarded-For $remote_addr;
    }
  }
}
CONF
cat > /etc/bench/Caddyfile <<'CONF'
{
	auto_https off
	admin off
}
:443 {
	tls /etc/bench/cert.pem /etc/bench/key.pem
	reverse_proxy 10.80.1.30:8080
}
CONF

cat > /usr/local/bin/bench-proxy <<'CTL'
#!/usr/bin/env bash
# bench-proxy fleet|fleet-waf|fleet-cache|nginx|caddy|stop
pkill -f 'fleet-gateway[a-z-]* serve' || true
[ -f /run/nginx-bench.pid ] && kill "$(cat /run/nginx-bench.pid)" 2>/dev/null || true
pkill -x caddy || true
sleep 1
ulimit -n 1000000
case "$1" in
  fleet|fleet-waf|fleet-cache)
    nohup fleet-gateway serve --config /etc/bench/$1.toml > /var/log/bench-$1.log 2>&1 & ;;
  nginx) nginx -c /etc/bench/nginx.conf ;;
  caddy) nohup caddy run --config /etc/bench/Caddyfile --adapter caddyfile > /var/log/bench-caddy.log 2>&1 & ;;
  stop) exit 0 ;;
esac
for _ in $(seq 50); do
  curl -sk -o /dev/null https://127.0.0.1/1k -H 'Host: bench.test' && { echo "$1 up"; exit 0; }
  sleep 0.2
done
echo "$1 did not start"; tail -5 /var/log/bench-$1.log 2>/dev/null; exit 1
CTL
chmod +x /usr/local/bin/bench-proxy

# CPU busy % per second (all cores), for the report.
cat > /usr/local/bin/bench-cpu <<'CPU'
#!/usr/bin/env bash
prev=($(head -1 /proc/stat))
while sleep 1; do
  cur=($(head -1 /proc/stat))
  total=0; for i in 1 2 3 4 5 6 7 8; do total=$((total + cur[i] - prev[i])); done
  idle=$(( (cur[4] - prev[4]) + (cur[5] - prev[5]) ))
  soft=$(( cur[7] - prev[7] ))
  echo "$(date +%s) $(( 100 * (total - idle) / total )) $(( 100 * soft / total ))"
  prev=("${cur[@]}")
done
CPU
chmod +x /usr/local/bin/bench-cpu
nohup bench-cpu > /var/log/bench-cpu.log 2>&1 &
nproc; uname -r; ethtool -i eth0 | head -1; ip -br link | head -5
caddy version | head -1; nginx -v 2>&1; fleet-gateway version | head -1
