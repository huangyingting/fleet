#!/usr/bin/env bash
# The WAF head-to-head: wafi-modsec against libmodsecurity v3.0.19 (C++,
# PCRE2 with JIT) and Coraza v3.9.0 (Go), on the same rules (the shipped
# OWASP CRS, waf.conf.in) and the same requests (fixtures.json), each
# engine through its own API: connection, URI, headers, phases 1-2,
# logging. Every engine's verdicts are checked against the fixtures'
# before any timing counts.
#
#   scripts/bench/waf-compare/run.sh [rounds]
#
# Meant for a quiet VM (scripts/bench/verify-vm.sh <vm> <size>
# waf-compare ~/Fleet/scripts/bench/waf-compare/run.sh); builds the three
# engines once into $ENGINES (default /root/waf-engines, kept between
# runs; the Rust build is fresh every run). Rounds alternate the order of
# the engines; each run is pinned to one CPU. Results: results/*.txt and
# results.md in the current directory.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
REPO=$(cd "$HERE/../../.." && pwd)
ROUNDS=${1:-5}
ENGINES=${ENGINES:-/root/waf-engines}
OUT=$PWD
CPU=${CPU:-2}
MODSEC_VERSION=3.0.19
MODSEC_SHA256=4e8f62b55980e8fc922750878105be7720a8f3286faafa57a2bf8c3f5a68dc81
GO_VERSION=1.26.5
# Repetitions per fixture: about a second each per engine.
REPS_OURS=${REPS_OURS:-3000}
REPS_MODSEC=${REPS_MODSEC:-1500}
REPS_CORAZA=${REPS_CORAZA:-300}
mkdir -p "$ENGINES" "$OUT/results"

arch=$(uname -m)
case $arch in x86_64) goarch=amd64 ;; aarch64) goarch=arm64 ;; *) echo "unknown arch $arch" >&2; exit 1 ;; esac

# --- libmodsecurity ---------------------------------------------------------
if [ ! -x "$ENGINES/libmodsec_bench" ]; then
  export DEBIAN_FRONTEND=noninteractive
  apt-get update -q >/dev/null
  apt-get install -y -q build-essential pkg-config libpcre2-dev libxml2-dev libyajl-dev \
    libcurl4-openssl-dev liblmdb-dev libmaxminddb-dev zlib1g-dev python3 >/dev/null
  cd "$ENGINES"
  curl -fsSL -o modsec.tgz \
    "https://github.com/owasp-modsecurity/ModSecurity/releases/download/v$MODSEC_VERSION/modsecurity-v$MODSEC_VERSION.tar.gz"
  echo "$MODSEC_SHA256  modsec.tgz" | sha256sum -c -
  rm -rf modsec-src && mkdir modsec-src && tar -xzf modsec.tgz -C modsec-src --strip-components=1
  (cd modsec-src && ./configure --prefix="$ENGINES/modsec" --with-pcre2 --without-lua \
     --disable-doxygen-doc --disable-examples >../modsec-configure.log 2>&1 \
     && make -j"$(nproc)" >../modsec-make.log 2>&1 && make install >/dev/null 2>&1)
  cc -O2 -o "$ENGINES/libmodsec_bench" "$HERE/libmodsec_bench.c" -I"$ENGINES/modsec/include" \
    -L"$ENGINES/modsec/lib" -lmodsecurity -Wl,-rpath,"$ENGINES/modsec/lib"
  cd "$OUT"
fi

# --- Coraza -----------------------------------------------------------------
if [ ! -x "$ENGINES/go/bin/go" ]; then
  curl -fsSL "https://go.dev/dl/go$GO_VERSION.linux-$goarch.tar.gz" | tar -xz -C "$ENGINES"
fi
export GOPATH=$ENGINES/gopath GOCACHE=$ENGINES/gocache GOFLAGS=-mod=mod
(cd "$HERE/coraza" && "$ENGINES/go/bin/go" build -o "$ENGINES/coraza_bench" .)

# --- wafi-modsec (fresh: a tarball's mtimes can fool cargo) ------------------
source "$HOME/.cargo/env" 2>/dev/null || true
rm -rf "$ENGINES/target"
(cd "$REPO" && CARGO_TARGET_DIR=$ENGINES/target cargo build -q --release -p wafi-modsec --example waf_compare)
cp "$ENGINES/target/release/examples/waf_compare" "$ENGINES/ours_bench"

# --- inputs -----------------------------------------------------------------
sed "s|@CRS@|$REPO/third_party/coreruleset|" "$HERE/waf.conf.in" >"$OUT/waf.conf"
python3 - "$HERE/fixtures.json" "$OUT/fixtures.tsv" <<'EOF'
import json, sys
def esc(s): return s.replace("\\", "\\\\").replace("\n", "\\n").replace("\r", "\\r").replace("\t", "\\t")
with open(sys.argv[2], "w") as out:
    for f in json.load(open(sys.argv[1])):
        headers = "\x1f".join(f"{n}: {v}" for n, v in f["headers"])
        out.write("\t".join([f["name"], f["method"], f["uri"], headers, esc(f["body"])]) + "\n")
EOF
{
  echo "cpu: $(lscpu | sed -n 's/^Model name: *//p') ($(nproc) vCPU)"
  echo "kernel: $(uname -r)"
  echo "libmodsecurity: $MODSEC_VERSION ($(ls "$ENGINES"/modsec/lib/libmodsecurity.so.* | head -1 | xargs basename)), pcre2 $(pkg-config --modversion libpcre2-8)"
  echo "coraza: $(grep corazawaf/coraza/v3 "$HERE/coraza/go.mod" | awk '{print $2}'), $("$ENGINES/go/bin/go" version | awk '{print $3}')"
  echo "rustc: $(rustc --version)"
  echo "ours: $(sha256sum "$ENGINES/ours_bench" | cut -c1-16)"
  echo "crs: $(head -1 "$REPO/third_party/coreruleset/VERSION")"
} >"$OUT/environment.txt"
cat "$OUT/environment.txt"

run() { # engine round
  case $1 in
    ours) taskset -c "$CPU" "$ENGINES/ours_bench" "$OUT/waf.conf" "$HERE/fixtures.json" "$REPS_OURS" ;;
    libmodsecurity) taskset -c "$CPU" "$ENGINES/libmodsec_bench" "$OUT/waf.conf" "$OUT/fixtures.tsv" "$REPS_MODSEC" ;;
    coraza) GOMAXPROCS=1 taskset -c "$CPU" "$ENGINES/coraza_bench" "$OUT/waf.conf" "$HERE/fixtures.json" "$REPS_CORAZA" ;;
  esac >"$OUT/results/$1-$2.txt" 2>"$OUT/results/$1-$2.err"
}
orders=("ours libmodsecurity coraza" "coraza ours libmodsecurity" "libmodsecurity coraza ours")
for ((r = 1; r <= ROUNDS; r++)); do
  for engine in ${orders[$(((r - 1) % 3))]}; do
    echo "round $r: $engine"
    run "$engine" "$r"
  done
done

python3 - "$HERE/fixtures.json" "$OUT/results" "$ROUNDS" >"$OUT/results.md" <<'EOF'
import json, statistics, sys
from pathlib import Path
fixtures = json.load(open(sys.argv[1]))
results, rounds = Path(sys.argv[2]), int(sys.argv[3])
engines = ["ours", "libmodsecurity", "coraza"]
times, verdicts = {}, {}
for e in engines:
    for r in range(1, rounds + 1):
        for line in (results / f"{e}-{r}.txt").read_text().splitlines():
            kind, name, value = line.split()
            if kind == "check":
                verdicts.setdefault((e, name), set()).add(int(value))
            else:
                times.setdefault((e, name), []).append(float(value))
print("µs per request, median of", rounds, "rounds (min–max), one CPU\n")
print("| request | expected | " + " | ".join(engines) + " | libmodsecurity ÷ ours | coraza ÷ ours |")
print("|---|---|" + "---|" * (len(engines) + 2))
for f in fixtures:
    n = f["name"]
    cells, med = [], {}
    for e in engines:
        v = verdicts.get((e, n), set())
        ok = v == {f["expect"]}
        t = times.get((e, n), [])
        med[e] = statistics.median(t) if t else float("nan")
        cells.append(f"{med[e]:.1f} ({min(t):.1f}–{max(t):.1f})" + ("" if ok else f" **verdict {sorted(v)}**"))
    print(f"| {n} | {f['expect'] or 'pass'} | " + " | ".join(cells)
          + f" | {med['libmodsecurity'] / med['ours']:.2f}× | {med['coraza'] / med['ours']:.2f}× |")
EOF
cat "$OUT/results.md"
