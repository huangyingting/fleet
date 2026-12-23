#!/usr/bin/env bash
# Install or upgrade the Fleet gateway on a Linux host with systemd.
# Run from the unpacked release directory:  sudo ./install.sh
#
# First install: creates the fleet user, directories, an admin token, an
# empty key file and /etc/fleet/gateway.toml from the example, then stops so
# you can edit the configuration. Upgrades: replace the binary and WAF rules,
# validate the existing configuration, restart.
set -euo pipefail

[ "$(id -u)" = 0 ] || { echo "run as root (sudo $0)" >&2; exit 1; }
command -v systemctl >/dev/null || { echo "systemd is required" >&2; exit 1; }
HERE=$(cd "$(dirname "$0")" && pwd)
CONFIG=/etc/fleet/gateway.toml

id fleet >/dev/null 2>&1 || useradd --system --home-dir /var/lib/fleet --shell /usr/sbin/nologin fleet
install -d -m 0755 /etc/fleet /etc/fleet/waf /usr/share/fleet
install -d -m 0750 -o root -g fleet /etc/fleet/secrets
install -d -m 0750 -o fleet -g fleet /var/lib/fleet /var/lib/fleet/gateway /var/log/fleet

# Binary: atomic replacement, so a running process keeps its old inode.
install -m 0755 "$HERE/bin/fleet-gateway" /usr/local/bin/fleet-gateway.new
mv -f /usr/local/bin/fleet-gateway.new /usr/local/bin/fleet-gateway

install -m 0644 "$HERE"/waf/*.conf /etc/fleet/waf/
rm -rf /usr/share/fleet/coreruleset.new
cp -r "$HERE/coreruleset" /usr/share/fleet/coreruleset.new
chmod -R a+rX /usr/share/fleet/coreruleset.new
rm -rf /usr/share/fleet/coreruleset
mv /usr/share/fleet/coreruleset.new /usr/share/fleet/coreruleset

if [ ! -s /etc/fleet/secrets/gateway-admin.token ]; then
  umask 077
  head -c 32 /dev/urandom | base64 | tr -d '/+=' > /etc/fleet/secrets/gateway-admin.token
  chown root:fleet /etc/fleet/secrets/gateway-admin.token
  chmod 0640 /etc/fleet/secrets/gateway-admin.token
fi
[ -s /var/lib/fleet/gateway/keys.json ] || install -m 0640 -o fleet -g fleet /dev/stdin /var/lib/fleet/gateway/keys.json <<< '{"keys":[]}'

install -d -m 0755 /etc/systemd/system /etc/logrotate.d
install -m 0644 "$HERE/systemd/fleet-gateway.service" /etc/systemd/system/fleet-gateway.service
install -m 0644 "$HERE/logrotate/fleet" /etc/logrotate.d/fleet
systemctl daemon-reload

FIRST=0
if [ ! -f "$CONFIG" ]; then
  install -m 0640 -o root -g fleet "$HERE/gateway.example.toml" "$CONFIG"
  FIRST=1
fi

if [ "$FIRST" = 1 ]; then
  cat <<EOF

Installed fleet-gateway $(/usr/local/bin/fleet-gateway version | awk '{print $2}').
Next steps:
  1. Edit $CONFIG (sites, TLS contact, upstreams).
  2. Validate:  fleet-gateway check --config $CONFIG
  3. Start:     systemctl enable --now fleet-gateway
  4. API keys:  runuser -u fleet -- fleet-gateway keys create --name <client>
EOF
  exit 0
fi

echo "validating $CONFIG"
runuser -u fleet -- /usr/local/bin/fleet-gateway check --config "$CONFIG"
if systemctl is-active --quiet fleet-gateway; then
  systemctl restart fleet-gateway
  echo "fleet-gateway restarted"
else
  echo "fleet-gateway is not running; start it with: systemctl enable --now fleet-gateway"
fi
