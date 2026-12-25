#!/usr/bin/env bash
# Run every fuzz target for a bounded time each, from its seeds
# (fuzz/seeds/<target>, kept in the repository) and the corpus it grows
# (fuzz/corpus/<target>, not kept). A crash, a hang (-timeout) or running
# out of memory (-rss_limit_mb) stops that target and fails the run; its
# input is in fuzz/artifacts/<target>/.
#
#   fuzz/run.sh <seconds per target> [target...]
#
# e.g. fuzz/run.sh 60 (every target, a minute each), fuzz/run.sh 600 yaml.
# The codec targets run a second time at WAFI_SIMD=portable (the vector
# kernels and the plain code). Needs cargo-fuzz and a nightly toolchain.
# JOBS (default 1) runs that many fuzzing processes per target.
set -uo pipefail
cd "$(dirname "$0")" || exit 1
SECONDS_EACH=${1:?usage: fuzz/run.sh <seconds per target> [target...]}
shift
TARGETS=("$@")
if [ ${#TARGETS[@]} -eq 0 ]; then
  mapfile -t TARGETS < <(cargo +nightly fuzz list)
fi
JOBS=${JOBS:-1}

# Optimized, with debug assertions and overflow checks, under
# AddressSanitizer (cargo-fuzz's defaults). Built once, then run as they
# are (`cargo fuzz run` would build again whenever a source changed).
cargo +nightly fuzz build || exit 1
BIN=${CARGO_TARGET_DIR:-$PWD/target}/$(rustc +nightly -vV | sed -n 's/^host: //p')/release

# The seeds of a target: its own, or those of the target it compares.
seeds() {
  echo "seeds/${1#diff_}"
}

# More processes per target, each logging to fuzz-<n>.log.
parallel=()
if [ "$JOBS" -gt 1 ]; then
  parallel=(-jobs="$JOBS" -workers="$JOBS")
fi

failed=()
run() { # target [env...]
  local t=$1
  shift
  mkdir -p "corpus/$t" "artifacts/$t"
  local seed_dirs=()
  [ -d "$(seeds "$t")" ] && seed_dirs=("$(seeds "$t")")
  echo "== $t ($SECONDS_EACH s) $*"
  if ! env "$@" "$BIN/$t" "corpus/$t" "${seed_dirs[@]}" \
      -max_total_time="$SECONDS_EACH" -timeout=10 -rss_limit_mb=4096 \
      -max_len=65536 "${parallel[@]}" -print_final_stats=1 \
      -artifact_prefix="artifacts/$t/" 2>&1 | tail -n 25; then
    failed+=("$t $*")
  fi
}

for t in "${TARGETS[@]}"; do
  run "$t"
  case $t in
    codecs | diff_codecs) run "$t" WAFI_SIMD=portable ;;
  esac
done

if [ ${#failed[@]} -gt 0 ]; then
  echo "failed: ${failed[*]} (inputs in fuzz/artifacts/)"
  exit 1
fi
echo "all ${#TARGETS[@]} targets ran $SECONDS_EACH s each without a failure"
