#!/usr/bin/env python3
"""The XDP guard on Azure (Accelerated Networking): floods from
bench-attack (10.80.1.51, trafgen) at bench-xgw while bench-attack
(10.80.1.50, wrk) is a legitimate client; each scenario with the guard on
and off. Results in bench-results/xdp.json.

  scripts/bench/xdp.py
"""
from __future__ import annotations

import json
import os
import sys
import threading

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from run import OUT, run, stdout  # noqa: E402

ATTACKER_MAC = "00:22:48:e8:b3:33"
NEXT_HOP = "12:34:56:78:9a:bc"
VF = "enP33893s1"

FLOODS = {
    # One flow (fixed ports): the packet rate Azure passes, all dropped.
    "udp-one-flow": "udp(sp=40000, dp=9)",
    "syn-one-flow": "tcp(sp=40000, dp=80, seq=drnd(), syn, window=64240)",
    # New flows (random source ports): SYN cookies, closed ports.
    "syn-new-flows": "tcp(sp=drnd(), dp=80, seq=drnd(), syn, window=64240)",
    "syn-closed-port": "tcp(sp=drnd(), dp=9999, seq=drnd(), syn, window=64240)",
}

WRK_LUA = r"""cat > /tmp/report.lua <<'LUA'
done = function(summary, latency, requests)
  local errors = summary.errors.connect + summary.errors.read + summary.errors.write
    + summary.errors.status + summary.errors.timeout
  io.write(string.format('{"requests":%d,"seconds":%.3f,"errors":%d,"p50_us":%d,"p99_us":%d}\n',
    summary.requests, summary.duration / 1e6, errors, latency:percentile(50), latency:percentile(99)))
end
LUA"""


def attacker_script(flood: str | None) -> str:
    lines = [WRK_LUA, "ulimit -n 1000000"]
    if flood:
        lines.append(f"""cat > /tmp/flood.cfg <<'C'
{{
  eth(da={NEXT_HOP}, sa={ATTACKER_MAC}, type=0x0800),
  ipv4(sa=10.80.1.51, da=10.80.1.40, ttl=64, df),
  {FLOODS[flood]},
}}
C
timeout 33 taskset -c 0-3 trafgen --dev eth0 --conf /tmp/flood.cfg --cpus 4 -q > /tmp/tg.log 2>&1 &""")
    lines.append("""sleep 2
tx0=$(cat /sys/class/net/eth0/statistics/tx_packets); t0=$(date +%s.%N)
taskset -c 4-7 timeout 40 wrk -t4 -c64 -d30s -s /tmp/report.lua http://10.80.1.40/1k 2>/dev/null | grep '^{' | tail -1 > /tmp/wrk.json
# No connection at all: a zero line, not nothing.
[ -s /tmp/wrk.json ] || echo '{"requests":0,"seconds":30,"errors":-1,"p50_us":0,"p99_us":0}' > /tmp/wrk.json
ok=0; slow=0; total=0
for i in $(seq 20); do
  r=$(curl -s -o /dev/null -m 5 -w '%{http_code} %{time_total}' http://10.80.1.40/1k)
  set -- $r; [ "$1" = 200 ] && ok=$((ok+1)); total=$(awk -v a=$total -v b=$2 'BEGIN {print a+b}')
done
tx1=$(cat /sys/class/net/eth0/statistics/tx_packets); t1=$(date +%s.%N)
wait
jq -c --argjson ok $ok --argjson total $total --argjson tx $((tx1-tx0)) --arg t0 $t0 --arg t1 $t1 \\
  '. + {rps: (.requests/.seconds|floor), new_conn_ok: $ok, new_conn_avg_ms: ($total/20*1000|floor), sent_pps: ($tx/(($t1|tonumber)-($t0|tonumber))|floor), t0: ($t0|tonumber), t1: ($t1|tonumber)}' /tmp/wrk.json > /tmp/result.json
cat /tmp/result.json""")
    return "\n".join(lines)


SAMPLER = f"""cat > /usr/local/bin/xdp-sampler <<'S'
#!/usr/bin/env bash
# Every second: time, CPU busy and softirq %, the guard's counters, the VF's
# XDP counters, kernel SYN cookies.
prev=($(head -1 /proc/stat))
while sleep 1; do
  cur=($(head -1 /proc/stat))
  total=0; for i in 1 2 3 4 5 6 7 8; do total=$((total + cur[i] - prev[i])); done
  idle=$(( (cur[4] - prev[4]) + (cur[5] - prev[5]) )); soft=$(( cur[7] - prev[7] ))
  prev=("${{cur[@]}}")
  x=$(fleet-gateway xdp status 2>/dev/null | awk '{{printf "%s ", $2}}')
  [ -z "$x" ] && x="0 0 0 0 0 0 0 0 "
  v=$(ethtool -S {VF} | awk '$1=="rx_packets:"||$1=="rx_xdp_drop:"||$1=="rx_xdp_tx_xmit:" {{printf "%s ", $2}}')
  k=$(nstat -az TcpExtSyncookiesSent TcpExtListenOverflows TcpExtListenDrops TcpExtTCPReqQFullDrop 2>/dev/null | awk 'NR>1 {{printf "%s ", $2}}')
  echo "$(date +%s.%N) $(awk -v t=$total -v i=$idle 'BEGIN {{printf "%.1f", 100*(t-i)/t}}') $(awk -v t=$total -v s=$soft 'BEGIN {{printf "%.1f", 100*s/t}}') $x$v${{k:-0 0 0 0}}"
done
S
chmod +x /usr/local/bin/xdp-sampler
pkill -f xdp-sampler; nohup xdp-sampler > /var/log/xdp-sampler.log 2>&1 &
echo sampler started"""

# Columns of the sampler log after time, busy, soft.
COUNTERS = ["passed", "allowed", "denied", "syn_limited", "syn", "closed_port", "syn_cookie",
            "quic_limited", "vf_rx_packets", "vf_rx_xdp_drop", "vf_rx_xdp_tx_xmit", "kernel_syncookies",
            "listen_overflows", "listen_drops", "reqq_full_drops"]


def window(t0: float, t1: float) -> dict:
    """The gateway over [t0, t1]: average CPU, counter rates."""
    rows = []
    for line in stdout(run("bench-xgw", f"awk '$1 >= {t0 - 1} && $1 <= {t1 + 1}' /var/log/xdp-sampler.log")).splitlines():
        parts = line.split()
        if len(parts) >= 3 + len(COUNTERS):
            rows.append([float(x) for x in parts])
    if len(rows) < 3:
        return {}
    inner = [r for r in rows if t0 <= r[0] <= t1] or rows
    out = {"cpu_busy_pct": round(sum(r[1] for r in inner) / len(inner), 1),
           "cpu_softirq_pct": round(sum(r[2] for r in inner) / len(inner), 1)}
    first, last = rows[0], rows[-1]
    secs = last[0] - first[0]
    for i, name in enumerate(COUNTERS):
        out[f"{name}_per_s"] = int((last[3 + i] - first[3 + i]) / secs)
    return out


GATEWAY_PROBE = f"""
snap() {{
  fleet-gateway xdp status 2>/dev/null | awk '{{printf "\\"%s\\":%s,", $1, $2}}'
  ethtool -S {VF} | awk '$1=="rx_packets:"||$1=="rx_xdp_drop:"||$1=="rx_xdp_tx_xmit:" {{gsub(":","",$1); printf "\\"vf_%s\\":%s,", $1, $2}}'
  nstat -az TcpExtSyncookiesSent TcpExtListenOverflows TcpExtListenDrops 2>/dev/null | awk 'NR>1 {{printf "\\"%s\\":%s,", $1, $2}}'
  echo '"t":'$(date +%s.%N)
}}
sleep 4
echo "{{$(snap)}}" > /tmp/before.json
cpu=$(mpstat 1 25 | awk '/Average/ && $2=="all" {{print $3+$5, $8, $NF}}')
echo "{{$(snap)}}" > /tmp/after.json
set -- $cpu
jq -c -n --slurpfile b /tmp/before.json --slurpfile a /tmp/after.json --argjson busy $(awk -v i=$3 'BEGIN {{print 100-i}}') --argjson soft $2 \\
  '($a[0].t - $b[0].t) as $s | {{cpu_busy_pct: $busy, cpu_softirq_pct: $soft}} + ([$a[0] | to_entries[] | select(.key != "t") | {{key: (.key + "_per_s"), value: (((.value - $b[0][.key]) / $s) | floor)}}] | from_entries)'
"""


def scenario(name: str, flood: str | None, xdp: bool, prep: str = "") -> dict:
    gw = stdout(run("bench-xgw", ("xdp-on" if xdp else "xdp-off") + "\n" + prep))
    text = stdout(run("bench-attack", attacker_script(flood)))
    line = next((l for l in text.splitlines() if l.startswith("{")), None)
    if line is None:
        # run-command lost the output: the result stays on the machine.
        line = stdout(run("bench-attack", "cat /tmp/result.json")) or "{}"
    row = {"scenario": name, "flood": flood, "xdp": xdp, "setup": gw.splitlines()[-1:] or []}
    row["attack"] = json.loads(line)
    a = row["attack"]
    row["gateway"] = window(a["t0"], a["t1"]) if "t0" in a else {}
    g = row["gateway"]
    print(f"{name:34} xdp={'on ' if xdp else 'off'} sent={a.get('sent_pps', 0):>9}/s  "
          f"legit={a.get('rps', 0):>6} req/s p99={a.get('p99_us', 0) / 1000:.1f}ms err={a.get('errors')} "
          f"new_conn={a.get('new_conn_ok')}/20 {a.get('new_conn_avg_ms')}ms  "
          f"cpu={g.get('cpu_busy_pct')}% soft={g.get('cpu_softirq_pct')}%  "
          f"denied={g.get('denied_per_s', 0)}/s cookies={g.get('syn_cookie_per_s', 0)}/s "
          f"closed={g.get('closed_port_per_s', 0)}/s vf_xdp_drop={g.get('vf_rx_xdp_drop_per_s', 0)}/s "
          f"vf_rx={g.get('vf_rx_packets_per_s', 0)}/s kernel_cookies={g.get('kernel_syncookies_per_s', 0)}/s "
          f"listen_drops={g.get('listen_drops_per_s', 0)}/s", flush=True)
    return row


def main() -> int:
    token = "$(cat /etc/bench/admin.token)"
    ban = f"curl -s -X PUT -H \"Authorization: Bearer {token}\" -H 'content-type: application/json' -d '{{\"secs\":3600}}' http://127.0.0.1:9101/admin/v1/security/bans/10.80.1.51 > /dev/null; sleep 3"
    unban = f"curl -s -X DELETE -H \"Authorization: Bearer {token}\" http://127.0.0.1:9101/admin/v1/security/bans/10.80.1.51 > /dev/null; sleep 3"
    print(stdout(run("bench-xgw", SAMPLER)))
    rows = []
    for xdp in (True, False):
        rows.append(scenario("baseline (no flood)", None, xdp))
    for xdp in (True, False):
        rows.append(scenario("banned source, UDP, one flow", "udp-one-flow", xdp, ban))
    for xdp in (True, False):
        rows.append(scenario("banned source, SYN, one flow", "syn-one-flow", xdp, ban))
    for xdp in (True, False):
        rows.append(scenario("SYN flood, new flows (cookies)", "syn-new-flows", xdp, unban))
    for xdp in (True, False):
        rows.append(scenario("SYNs to a closed port, new flows", "syn-closed-port", xdp, unban))
    os.makedirs(OUT, exist_ok=True)
    with open(os.path.join(OUT, "xdp.json"), "w") as fh:
        json.dump(rows, fh, indent=1)
    print("written", os.path.join(OUT, "xdp.json"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
