#!/usr/bin/env bash
# Build a portable fleet-gateway release: fully static (musl) binaries
# (fleet-gateway, and fleet-edge: the same core without the LLM API) plus WAF
# rules, systemd unit, installer and example configuration.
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
         && cargo build --release --locked -p fleet-gateway -p fleet-edge \
         && chown -R $(id -u):$(id -g) /target"

for bin in fleet-gateway fleet-edge; do
  file "$TARGET/release/$bin" | grep -q "static" || { echo "$bin is not static" >&2; exit 1; }
done

rm -rf "$STAGE"
mkdir -p "$STAGE"/{bin,waf,systemd,logrotate}
install -m 0755 "$TARGET/release/fleet-gateway" "$TARGET/release/fleet-edge" "$STAGE/bin/"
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
