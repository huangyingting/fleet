#!/usr/bin/env bash
# One measurement from the client, as a JSON line:
#   load.sh <label> h1 <path> <connections>     wrk, HTTP/1.1 keep-alive over TLS
#   load.sh <label> h2 <path> <connections>     h2load, HTTP/2 (10 streams each)
#   load.sh <label> tls <path> <connections>    wrk, a new TCP+TLS connection per request
# 5 s warm-up, then 30 s measured.
set -euo pipefail
label=$1 kind=$2 path=$3 conns=$4
target=${TARGET:-10.80.1.10}
secs=${SECS:-30}
ulimit -n 1000000
cat > /tmp/report.lua <<'LUA'
done = function(summary, latency, requests)
  local errors = summary.errors.connect + summary.errors.read + summary.errors.write
    + summary.errors.status + summary.errors.timeout
  io.write(string.format('{"requests":%d,"seconds":%.3f,"errors":%d,"p50_us":%d,"p90_us":%d,"p99_us":%d,"p999_us":%d}\n',
    summary.requests, summary.duration / 1e6, errors,
    latency:percentile(50), latency:percentile(90), latency:percentile(99), latency:percentile(99.9)))
end
LUA
url="${SCHEME:-https}://$target$path"
case $kind in
  h1|tls)
    extra=(); [ "$kind" = tls ] && extra=(-H "Connection: close")
    wrk -t8 -c"$conns" -d5s -H 'Host: bench.test' "${extra[@]}" "$url" > /dev/null 2>&1 || true
    start=$(date +%s)
    out=$(wrk -t8 -c"$conns" -d"${secs}s" -H 'Host: bench.test' "${extra[@]}" -s /tmp/report.lua "$url" | tail -1)
    end=$(date +%s)
    ;;
  h2)
    h2load -c"$conns" -m10 -t8 -D5 "$url" > /dev/null 2>&1 || true
    start=$(date +%s)
    raw=$(h2load -c"$conns" -m10 -t8 -D"$secs" "$url")
    end=$(date +%s)
    done=$(echo "$raw" | awk '/^requests:/ { print $8 }')
    failed=$(echo "$raw" | awk '/^requests:/ { print $10 + $14 }')
    mean=$(echo "$raw" | awk '/^time for request:/ { print $6 }')
    to_us() { case $1 in *us) echo "${1%us}";; *ms) awk -v v="${1%ms}" 'BEGIN { printf "%d", v * 1000 }';; *s) awk -v v="${1%s}" 'BEGIN { printf "%d", v * 1000000 }';; esac; }
    out=$(printf '{"requests":%d,"seconds":%d,"errors":%d,"mean_us":%s}' "$done" "$secs" "$failed" "$(to_us "$mean")")
    ;;
esac
echo "$out" | jq -c --arg label "$label" --arg kind "$kind" --arg path "$path" --argjson conns "$conns" \
  --argjson start "$start" --argjson end "$end" \
  '. + {label: $label, kind: $kind, path: $path, connections: $conns, start: $start, end: $end, rps: (.requests / .seconds | floor)}'
