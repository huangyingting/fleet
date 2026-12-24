# fleet-gateway performance report

Measured 2026-12-24 on Azure japaneast. Release: static musl build of
commit c87a00b (merged to `main` as 9170159;
`dist/fleet-gateway-0.1.0-linux-x86_64.tar.gz`, sha256 of the binary
`2487e5c6…`).

* Raw data: `proxies.json` (every run, with its `round`) and `xdp.json`
  (floods).
* Scripts: `scripts/bench/`, with `run.py proxies` and `xdp.py`.
* How the numbers were reached: `docs/performance-tuning.md`.

## Setup

| Machine | Role | Size |
| --- | --- | --- |
| bench-gw | proxy under test: fleet-gateway, nginx 1.24.0, Caddy 2.11.9 | Standard_D4s_v5, 4 vCPU, 16 GB |
| bench-client | load: wrk 4.1 (HTTP/1.1), h2load (HTTP/2) | Standard_D8s_v5, 8 vCPU |
| bench-backend | upstream: nginx, fixed 1 KB and 16 KB bodies | Standard_D4s_v5 |

* **Machines.** Ubuntu 24.04, kernel 7.0.0-1027-azure, Accelerated
  Networking (Mellanox VF, mlx5) on every VM, one subnet, Spot.
* **Same conditions for every proxy.**
  * TLS 1.3, the same P-256 certificate, the same upstream with keep-alive.
  * One proxy on :443 at a time.
  * 5 s warm-up, then 30 s measured; the gateway's CPU logged every second
    and averaged over each run.
* **Three rounds.** Each proxy ran every test three times, in a different
  order each round (fleet first, nginx first, fleet first), on the same
  VMs. The tables give the median; the ranges are below.
* **Proxy configuration.**
  * fleet-gateway: `[[sites]] kind = "proxy"`, WAF off unless stated.
  * nginx: `worker_processes auto`, upstream keepalive 1024, HTTP/2.
  * Caddy: `reverse_proxy` with defaults.
* **The upstream alone** served 189,119 req/s (plain HTTP, 256
  connections, p99 1.62 ms), so it limits none of the runs.

## Throughput and latency (median of three rounds)

| Test | fleet-gateway | nginx | Caddy |
| --- | --- | --- | --- |
| HTTP/1.1 keep-alive, 1 KB, 256 connections | **78,214 req/s**, p50 3.30 ms, p99 5.98 ms | 94,018 req/s, p50 2.76 ms, p99 3.77 ms | 20,071 req/s, p50 12.13 ms, p99 30.93 ms |
| HTTP/1.1 keep-alive, 16 KB, 256 connections | **48,326 req/s**, p99 8.84 ms | 47,798 req/s, p99 7.28 ms | 15,818 req/s, p99 38.49 ms |
| HTTP/2, 1 KB, 64 connections × 10 streams | **65,367 req/s**, mean 9.74 ms | 104,841 req/s, mean 6.11 ms | 13,724 req/s, mean 46.57 ms |
| New TLS connection per request, 64 at a time | **8,477/s**, p99 9.07 ms | 5,697/s, p99 16.43 ms | 5,975/s, p99 12.47 ms |
| Response cache hits, 1 KB, HTTP/1.1 / HTTP/2 | **142,782 / 165,022 req/s** | – | – |
| WAF on (OWASP CRS 4, blocking), 1 KB, HTTP/1.1 / HTTP/2 | 21,257 / 18,993 req/s | – | – |

All runs: 0 errors, gateway CPU 92–100% (the proxy is the bottleneck).

**Ranges over the three rounds (req/s):**

| Test | fleet-gateway | nginx | Caddy |
| --- | --- | --- | --- |
| HTTP/1.1, 1 KB | 71,825 – 78,521 | 90,123 – 97,489 | 19,688 – 20,101 |
| HTTP/1.1, 16 KB | 48,215 – 50,156 | 41,164 – 50,565 | 15,579 – 15,912 |
| HTTP/2, 1 KB | 62,741 – 68,420 | 92,327 – 108,675 | 13,653 – 13,750 |
| New TLS connections | 8,332 – 8,533 | 5,109 – 5,697 | 5,937 – 6,021 |

Spot VMs share hosts, so a round can run a few percent slower than
another; the third round was slower for nginx, the second faster for
fleet. The medians are what the comparisons below use.

## Compared with the others

| Test | fleet-gateway vs nginx | fleet-gateway vs Caddy |
| --- | --- | --- |
| HTTP/1.1, 1 KB | 83% | 3.9× |
| HTTP/1.1, 16 KB | **101%** (level) | 3.1× |
| HTTP/2, 1 KB | 62% | 4.8× |
| New TLS connections | **149%** | 1.4× |

* **Against nginx**, the reference.
  * New TLS connections: 49% more (8,477 against 5,697), at about half
    nginx's p99 (9.1 ms against 16.4 ms).
  * HTTP/1.1 keep-alive: level with nginx on 16 KB responses, 83% of it on
    1 KB responses, where the per-request cost weighs most.
  * HTTP/2: 62%. nginx multiplexes streams within one worker with no
    per-stream task; hyper's HTTP/2 server runs each stream as a task.
* **Against Caddy**, the server it replaces: 3.1–4.8× the throughput at
  about a fifth of its p99 latency.
* **Cache hits** are served faster than nginx proxies anything (143k and
  165k req/s).
* **The WAF.** The full OWASP Core Rule Set inspecting every request costs
  about 73% of throughput (78.2k to 21.3k req/s), about 5,300 inspected
  requests per second per vCPU. Sites that need no WAF set `waf = "off"`.

## Against the previous release (same VM sizes and harness)

| Test | 6cd1208 (earlier today) | c87a00b | Change |
| --- | --- | --- | --- |
| HTTP/1.1, 1 KB | 65,562 | 78,214 | +19% |
| HTTP/1.1, 16 KB | 45,513 | 48,326 | +6% |
| HTTP/2, 1 KB | 58,456 | 65,367 | +12% |
| New TLS connections | 8,475 | 8,477 | – |
| Cache hits, HTTP/1.1 / HTTP/2 | 121,488 / 140,097 | 142,782 / 165,022 | +18% / +18% |
| WAF, HTTP/1.1 / HTTP/2 | 18,885 / 17,210 | 21,257 / 18,993 | +13% / +10% |

What changed (`docs/performance-tuning.md`, lessons 11–14):

* Smaller request futures: rare branches boxed, so the common path moves
  less memory.
* One request pipeline: the edge guard calls the dispatcher directly,
  connection activity is tracked by the connection's own service, and
  without optional stages there is no router at all.
* Per-core upstream connections over hyper's low-level HTTP/1 client,
  instead of a general pool with a lock, a channel and a task per request.
* Allocations per proxied request down from 47 to 30.

## Tuning (same VM, keep-alive HTTP/1.1 unless stated)

| Step | HTTP/1.1 req/s | New TLS connections/s |
| --- | --- | --- |
| Start | 35,396 | 1,482 |
| Key exchange without P-384 (no HelloRetryRequest) | 35,396 | 7,675 |
| hyper upstream client, fewer allocations and copies | 46,283 | – |
| Only the middleware the configuration uses | 56,698 | – |
| A runtime per core (thread-local upstream client) | 68,422 | 9,297 |
| Release build 6cd1208 (musl, mimalloc) | 65,562 | 8,475 |
| **Release c87a00b: one pipeline, per-core upstream connections, 30 allocations per request** | **78,214** | **8,477** |

From start to release: HTTP/1.1 2.2×, new TLS connections 5.7×. The
profiling builds (glibc, frame pointers) ran a few percent faster than the
static release.

## XDP guard with Accelerated Networking

From `xdp.md` (separate gateway and attacker VMs, D4s_v5 and D8s_v5;
measured with release 4fc00fa, not repeated here as the XDP path did not
change):

* **It runs in the VF's driver.** The guard attaches in native mode on
  `eth0` (netvsc), and netvsc hands it to the Mellanox VF. The VF driver's
  own `rx_xdp_drop` counter (2,165,612/s) matched the guard's `denied`
  counter (2,165,578/s).
* **Banned source, 2.2 Mpps UDP flood.**
  * With the guard: all of it dropped in the driver. Legitimate keep-alive
    traffic kept p99 at 2.9 ms with 0 errors (34,358 req/s).
  * Without it: only 28% of the flood reached the stack, and legitimate
    packets were lost with the rest (p99 807 ms, 40 errors).
* **SYN flood.** SYN cookies were answered from the VF driver (XDP_TX), and
  the kernel sent none of its own.
  * Fresh legitimate connections: 20 of 20 in 1 ms with the guard; without
    it, 15 of 20, averaging 870 ms.
  * Azure shapes SYN floods to about 10,000–18,000 new flows/s per VM, so
    this path cannot be pushed to line rate on Azure.
* **SYNs to closed ports** were dropped in the driver.

## Caveats

* **One VM size.** A larger VM serves more; the numbers are for 4 vCPU.
* **Load generator.** wrk and h2load reuse TLS sessions differently from
  browsers. The "new TLS connection" test is a full handshake each time
  (X25519, TLS 1.3).
* **The upstream.** It answered from memory, with no application work. Real
  upstreams add their own latency, which narrows the differences between
  proxies.
* **What each proxy does per request.** nginx and Caddy only proxied.
  fleet-gateway also checked bans, policy and per-IP budgets, tracked each
  connection against slow clients, and counted metrics per site; the WAF
  was off.
* **Floods.** Azure's SDN shapes them before they reach the VM, and
  spoofed sources are dropped. The XDP numbers are what Azure lets through
  (see `xdp.md`).
