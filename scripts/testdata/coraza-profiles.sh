#!/usr/bin/env bash
# Coraza's engine test profiles as JSON, for
# crates/wafi-modsec/tests/ext_coraza_engine.rs: the profiles registered by
# Coraza's testing/engine package, dumped by coraza-profiles/main.go built
# against a Coraza source tree (scripts/testdata/fetch.sh coraza), with the
# data files they read (testing/testdata).
#
#   scripts/testdata/coraza-profiles.sh [coraza source] [output dir]
#
# Defaults: $WAFI_TEST_DATA/_ref/coraza-v3.9.0 and $WAFI_TEST_DATA/coraza
# (WAFI_TEST_DATA defaults to ~/wafi-work/testdata). Needs Go.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
DATA=${WAFI_TEST_DATA:-$HOME/wafi-work/testdata}
SRC=$(cd "${1:-$DATA/_ref/coraza-v3.9.0}" && pwd)
OUT=${2:-$DATA/coraza}
mkdir -p "$OUT"
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
cp "$HERE/coraza-profiles/main.go" "$WORK/"
cd "$WORK"
cat >go.mod <<MOD
module wafi/coraza-profiles

go 1.25

require github.com/corazawaf/coraza/v3 v3.9.0

replace github.com/corazawaf/coraza/v3 => $SRC
MOD
GOFLAGS=-mod=mod go mod tidy >/dev/null 2>&1
GOFLAGS=-mod=mod go run . >"$OUT/profiles.json"
rm -rf "$OUT/testdata"
cp -r "$SRC/testing/testdata" "$OUT/testdata"
echo "$(python3 -c 'import json,sys; p=json.load(open(sys.argv[1])); print(len(p), "profiles,", sum(len(x["Tests"] or []) for x in p), "tests")' "$OUT/profiles.json") in $OUT"
