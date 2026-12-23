#!/usr/bin/env bash
# Build a portable fleet-gateway release: a fully static (musl) binary plus
# WAF rules, systemd unit, installer and example configuration.
#
#   scripts/package-gateway.sh        ->  dist/fleet-gateway-<version>-linux-x86_64.tar.gz
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
VERSION=$(grep -m1 '^version' "$ROOT/Cargo.toml" | cut -d'"' -f2)
NAME="fleet-gateway-$VERSION-linux-x86_64"
STAGE="$ROOT/dist/$NAME"
TARGET="$ROOT/target/musl"

mkdir -p "$TARGET"
docker run --rm \
  -v "$ROOT":/src:ro -v "$TARGET":/target -v "$HOME/.cargo/registry":/usr/local/cargo/registry \
  -w /src -e CARGO_TARGET_DIR=/target rust:1-alpine \
  sh -c "apk add --no-cache musl-dev cmake make perl g++ clang >/dev/null \
         && cargo build --release --locked -p fleet-gateway \
         && chown -R $(id -u):$(id -g) /target"

BIN="$TARGET/release/fleet-gateway"
file "$BIN" | grep -q "static" || { echo "binary is not static" >&2; exit 1; }

rm -rf "$STAGE"
mkdir -p "$STAGE"/{bin,waf,systemd,logrotate}
install -m 0755 "$BIN" "$STAGE/bin/fleet-gateway"
cp "$ROOT"/deploy/gateway/waf/*.conf "$STAGE/waf/"
cp -r "$ROOT/third_party/coreruleset" "$STAGE/coreruleset"
cp "$ROOT"/deploy/gateway/systemd/{fleet-gateway.service,fleet-crs-update.service,fleet-crs-update.timer,fleet-xdp.service} "$STAGE/systemd/"
cp "$ROOT/deploy/gateway/logrotate-fleet" "$STAGE/logrotate/fleet"
cp "$ROOT/deploy/gateway/logrotate-hourly.conf" "$STAGE/logrotate/hourly.conf"
cp "$ROOT"/deploy/standalone/{gateway.example.toml,security.example.toml} "$STAGE/"
install -m 0755 "$ROOT/deploy/standalone/install.sh" "$STAGE/install.sh"
cp "$ROOT/docs/gateway.md" "$STAGE/README.md"

tar -C "$ROOT/dist" -czf "$ROOT/dist/$NAME.tar.gz" "$NAME"
(cd "$ROOT/dist" && sha256sum "$NAME.tar.gz" > "$NAME.tar.gz.sha256")
rm -rf "$STAGE"
echo "built dist/$NAME.tar.gz"
cat "$ROOT/dist/$NAME.tar.gz.sha256"
