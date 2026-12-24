#!/usr/bin/env bash
# Run the OWASP CRS regression corpus through fleet-modsec.
#
#   scripts/crs-conformance.sh            # the pinned release (v4.32.0): exact pass-count gate
#   scripts/crs-conformance.sh v4.33.0    # any tag/commit: report passes and failing cases
#
# The CRS checkout is kept in crates/fleet-modsec/test-rules/crs (git-ignored).
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
PINNED=8721d76                     # v4.32.0, which MIN_PASSING in tests/crs_conformance.rs refers to
REF=${1:-$PINNED}
DIR="$ROOT/crates/fleet-modsec/test-rules/crs"

if [ ! -d "$DIR/.git" ]; then
  git clone --quiet https://github.com/coreruleset/coreruleset.git "$DIR"
fi
git -C "$DIR" fetch --quiet --tags origin
git -C "$DIR" -c advice.detachedHead=false checkout --quiet "$REF"
cp "$DIR/crs-setup.conf.example" "$DIR/crs-setup.conf"

report=""
if [ "$(git -C "$DIR" rev-parse --short=7 HEAD)" != "$PINNED" ]; then
  report=1
  echo "CRS $REF is not the pinned commit $PINNED: reporting only (no exact-count gate)."
fi
cd "$ROOT"
CRS_DIR="$DIR" CRS_CONFORMANCE_REPORT="$report" \
  CRS_CONFORMANCE_LIST="$report" \
  cargo test --release -p fleet-modsec --test crs_conformance -- --nocapture --test-threads=1
