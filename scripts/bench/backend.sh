#!/usr/bin/env bash
# The upstream: nginx serving fixed bodies on :8080 (fast enough not to be
# what is measured).
set -euo pipefail
bash /tmp/bench/common.sh
apt-get install -y -qq nginx > /dev/null
mkdir -p /var/www/bench
head -c 1024 /dev/zero | tr '\0' 'a' > /var/www/bench/1k
head -c 16384 /dev/zero | tr '\0' 'b' > /var/www/bench/16k
cat > /etc/nginx/nginx.conf <<'CONF'
user www-data;
worker_processes auto;
worker_rlimit_nofile 1000000;
events { worker_connections 65536; multi_accept on; }
http {
  access_log off;
  keepalive_requests 1000000;
  keepalive_timeout 300;
  sendfile on;
  server {
    listen 8080 reuseport backlog=65535;
    root /var/www/bench;
    location /cached/ { alias /var/www/bench/; add_header Cache-Control "max-age=3600"; }
    location / { add_header Cache-Control "no-store"; }
  }
}
CONF
systemctl restart nginx
curl -sf http://127.0.0.1:8080/1k | wc -c
