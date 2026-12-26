#!/usr/bin/env bash
# Instructions per iteration of key benchmarks of tools/compare, ours and
# the crate each replaced, counted by valgrind's callgrind (which a shared
# CI runner's load does not change, as it changes times), against the
# stored baseline tools/compare/benches/callgrind-baseline.tsv.
#
#   scripts/bench/callgrind-check.sh            # check (exit 1 on a regression)
#   scripts/bench/callgrind-check.sh --update   # write the baseline anew
#
# Each benchmark runs twice under callgrind, n and 2n iterations
# (WAFI_BENCH_ITERS, the harness's fixed mode), so setup cancels out:
# per iteration = (I(2n) - I(n)) / n. Portable code on both sides
# (WAFI_SIMD=portable, --features soft): valgrind runs no AVX-512, and the
# runner's CPU must not decide the path. A benchmark fails when ours takes
# more than TOLERANCE (default 0.15) more instructions than the baseline
# and ours/theirs grew by as much too (a new toolchain, which moves both
# sides, is no regression of ours).
# Needs valgrind; x86-64 (the baseline's architecture).
set -euo pipefail
cd "$(dirname "$0")/../../tools/compare"
TOLERANCE=${TOLERANCE:-0.15}
BASELINE=benches/callgrind-baseline.tsv
export CARGO_TARGET_DIR=${CARGO_TARGET_DIR:-$PWD/target}
export WAFI_SIMD=portable
unset WAFI_TEST_GUARD_MODEL WAFI_TEST_MMDB WAFI_TEST_YAML_CORPUS

# bench | group (a filter naming one group) | ours | theirs | iterations
CASES=(
  "codec|hex::encode/1024/|ours|hex|2000"
  "codec|hex::decode/1024/|ours|hex|2000"
  "codec|base64::encode/1024/|ours|base64|2000"
  "codec|base64::decode/1024/|ours|base64|2000"
  "codec|percent::decode/query mixed/|ours|percent-encoding|5000"
  "codec|percent::parse_form/|ours|form_urlencoded|2000"
  "tools|httpdate::parse/IMF-fixdate/|ours|httpdate|10000"
  "tools|glob::matches/*.conf over 220 names/|ours|glob|200"
  "tools|ct_eq/1024/|ours|subtle|2000"
  "cache|lru/get hit, 1 thread/|ours|moka|10000"
  "cache|metrics/counter_vec 2 labels with_label_values().inc(), 1 thread/|ours|prometheus|10000"
  "text|yaml::to_json/CRS tests (61 files)/|ours|serde_yaml|4"
  "text|nfc/latin decomposed/|ours|icu_normalizer|500"
  "text|idna::to_ascii/unicode/|ours|idna|2000"
  "json|json::parse/medium valid (1685 B)/|ours|serde_json|500"
  "json|json_schema::validate body/draft 7 medium valid (1685 B)/|ours|jsonschema|300"
  "io|resp/HGETALL 50 fields/|ours|redis|500"
  "io|dns answer/8 A/|ours|hickory-proto|5000"
  "io|safetensors/parse/|ours|safetensors|50"
  "modsec|md5/1024/|ours|md-5|2000"
  "modsec|sha1/1024/|ours|sha1|2000"
  "modsec|htmlEntityDecode/some entities/|ours|html-escape|1000"
)

cargo bench --features soft --no-run -q
# The bench binaries, by name.
declare -A BIN
while IFS= read -r line; do
  name=$(sed -E 's|.*benches/([a-z]+)\.rs.*|\1|' <<<"$line")
  BIN[$name]=$(sed -E 's|.*\((.*)\)$|\1|' <<<"$line")
done < <(cargo bench --features soft --no-run 2>&1 | grep 'Executable benches/')

# Instructions of `bin` running benchmarks matching `filter`, `iters` each.
count() {
  local bin=$1 filter=$2 iters=$3 out
  out=$(mktemp)
  WAFI_BENCH_ITERS=$iters valgrind --tool=callgrind --callgrind-out-file="$out" \
    "$bin" --bench "$filter" >/dev/null 2>&1
  awk '/^summary:/ {print $2}' "$out"
  rm -f "$out"
}

per_iteration() {
  local bin=$1 filter=$2 n=$3 a b
  a=$(count "$bin" "$filter" "$n")
  b=$(count "$bin" "$filter" $((2 * n)))
  echo $(((b - a) / n))
}

results=()
for case in "${CASES[@]}"; do
  IFS='|' read -r bench group ours theirs n <<<"$case"
  o=$(per_iteration "${BIN[$bench]}" "$group$ours" "$n")
  t=$(per_iteration "${BIN[$bench]}" "$group$theirs" "$n")
  results+=("$group	$o	$t")
  printf '%-80s ours %12s  %-16s %12s\n' "$group" "$o" "$theirs" "$t"
done

if [ "${1:-}" = --update ]; then
  {
    echo "# group	ours (instructions/iteration)	theirs	(scripts/bench/callgrind-check.sh --update; WAFI_SIMD=portable, --features soft, x86-64)"
    printf '%s\n' "${results[@]}"
  } >"$BASELINE"
  echo "wrote $BASELINE"
  exit 0
fi

failed=0
for r in "${results[@]}"; do
  IFS=$'\t' read -r group o t <<<"$r"
  base=$(awk -F'\t' -v g="$group" '$1 == g {print $2 "\t" $3}' "$BASELINE")
  if [ -z "$base" ]; then
    echo "no baseline for $group (scripts/bench/callgrind-check.sh --update)"
    failed=1
    continue
  fi
  IFS=$'\t' read -r bo bt <<<"$base"
  verdict=$(awk -v o="$o" -v t="$t" -v bo="$bo" -v bt="$bt" -v tol="$TOLERANCE" 'BEGIN {
    worse = o > bo * (1 + tol)
    ratio = (t > 0 && bt > 0) && (o / t) > (bo / bt) * (1 + tol)
    if (worse && ratio) print "REGRESSION"; else if (o < bo * (1 - tol)) print "faster (update the baseline)"; else print "ok"
  }')
  printf '%-80s %s (ours %s, baseline %s; theirs %s, baseline %s)\n' "$group" "$verdict" "$o" "$bo" "$t" "$bt"
  [ "$verdict" = REGRESSION ] && failed=1
done
exit $failed
