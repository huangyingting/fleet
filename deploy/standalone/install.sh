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
install -d -m 0750 -o fleet -g fleet /var/lib/fleet /var/lib/fleet/gateway /var/lib/fleet/gateway/security /var/log/fleet
install -d -m 0755 -o fleet -g fleet /var/lib/fleet/models

# Binary: atomic replacement, so a running process keeps its old inode.
for bin in fleet-gateway fleet-edge; do
  [ -f "$HERE/bin/$bin" ] || continue
  install -m 0755 "$HERE/bin/$bin" "/usr/local/bin/$bin.new"
  mv -f "/usr/local/bin/$bin.new" "/usr/local/bin/$bin"
done

install -m 0644 "$HERE"/waf/*.conf /etc/fleet/waf/

# OWASP CRS: versioned directories, /usr/share/fleet/coreruleset a symlink to
# the one in use (as `fleet-gateway waf update-crs` maintains it). A newer
# CRS installed by update-crs is kept.
crs=/usr/share/fleet/coreruleset
bundled=$(sed -n "s/.*ver:'OWASP_CRS\/\([0-9.]*\)'.*/\1/p" "$HERE/coreruleset/rules/REQUEST-901-INITIALIZATION.conf" | head -1)
current=$(/usr/local/bin/fleet-gateway waf version --dir "$crs" 2>/dev/null || true)
if [ -z "$current" ] || { [ "$current" != "$bundled" ] && [ "$(printf '%s\n%s\n' "$current" "$bundled" | sort -V | head -1)" = "$current" ]; }; then
  rm -rf "$crs-$bundled"
  cp -r "$HERE/coreruleset" "$crs-$bundled"
  chmod -R a+rX "$crs-$bundled"
  [ -d "$crs" ] && [ ! -L "$crs" ] && rm -rf "$crs"
  ln -sfn "coreruleset-$bundled" "$crs.tmp" && mv -Tf "$crs.tmp" "$crs"
  echo "OWASP CRS $bundled installed"
else
  echo "keeping OWASP CRS $current"
fi

if [ ! -s /etc/fleet/secrets/gateway-admin.token ]; then
  umask 077
  head -c 32 /dev/urandom | base64 | tr -d '/+=' > /etc/fleet/secrets/gateway-admin.token
  chown root:fleet /etc/fleet/secrets/gateway-admin.token
  chmod 0640 /etc/fleet/secrets/gateway-admin.token
fi
[ -s /var/lib/fleet/gateway/keys.json ] || install -m 0640 -o fleet -g fleet /dev/stdin /var/lib/fleet/gateway/keys.json <<< '{"keys":[]}'

install -d -m 0755 /etc/systemd/system /etc/logrotate.d
install -m 0644 "$HERE/systemd/fleet-gateway.service" /etc/systemd/system/fleet-gateway.service
# Weekly CRS updates: systemctl enable --now fleet-crs-update.timer
install -m 0644 "$HERE/systemd/fleet-crs-update.service" "$HERE/systemd/fleet-crs-update.timer" /etc/systemd/system/
# Kernel packet filter (optional): set [xdp] in the configuration, then
# systemctl enable --now fleet-xdp
install -m 0644 "$HERE/systemd/fleet-xdp.service" /etc/systemd/system/
install -m 0644 "$HERE/logrotate/fleet" /etc/logrotate.d/fleet
install -d -m 0755 /etc/systemd/system/logrotate.timer.d
install -m 0644 "$HERE/logrotate/hourly.conf" /etc/systemd/system/logrotate.timer.d/fleet-hourly.conf
systemctl daemon-reload

FIRST=0
if [ ! -f "$CONFIG" ]; then
  install -m 0640 -o root -g fleet "$HERE/gateway.example.toml" "$CONFIG"
  FIRST=1
fi
[ -f /etc/fleet/security.toml ] || install -m 0640 -o root -g fleet "$HERE/security.example.toml" /etc/fleet/security.toml

if [ "$FIRST" = 1 ]; then
  cat <<EOF

Installed fleet-gateway $(/usr/local/bin/fleet-gateway version | awk '{print $2}').
Next steps:
  1. Edit $CONFIG (sites, TLS contact, upstreams) and /etc/fleet/security.toml.
  2. Validate:  fleet-gateway check --config $CONFIG
  3. Start:     systemctl enable --now fleet-gateway
  4. API keys:  runuser -u fleet -- fleet-gateway keys create --name <client>
  5. Optional:  systemctl enable --now fleet-crs-update.timer   (weekly CRS updates)
     Optional:  kernel packet filter (bans, block lists, SYN floods): set [xdp]
                in $CONFIG, then systemctl enable --now fleet-xdp
  6. Optional:  prompt-injection classifier (~740 MB):
                runuser -u fleet -- fleet-gateway guard fetch-model --dir /var/lib/fleet/models/prompt-injection
                then enable [llm.injection_model] in /etc/fleet/security.toml
EOF
  exit 0
fi

echo "validating $CONFIG"
runuser -u fleet -- /usr/local/bin/fleet-gateway check --config "$CONFIG"
if systemctl is-active --quiet fleet-gateway && [ -d /run/fleet-gateway ]; then
  # The running gateway hands over to the new binary without dropping a
  # connection.
  systemctl reload fleet-gateway && echo "fleet-gateway reloaded (no connection dropped)"
elif systemctl is-active --quiet fleet-gateway; then
  # Started by an older unit, which cannot hand over: restart once.
  systemctl restart fleet-gateway
  echo "fleet-gateway restarted"
else
  echo "fleet-gateway is not running; start it with: systemctl enable --now fleet-gateway"
fi
