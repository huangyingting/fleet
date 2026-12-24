# fleet-gateway performance report

Measured 2026-12-24 on Azure japaneast. Release: static musl build of
commit 6cd1208 (`dist/fleet-gateway-0.1.0-linux-x86_64.tar.gz`, sha256 of
the binary `2387df5d…`).

* Raw data: `proxies.json` (proxies) and `xdp.json` (floods).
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
* **Proxy configuration.**
  * fleet-gateway: `[[sites]] kind = "proxy"`, WAF off unless stated.
  * nginx: `worker_processes auto`, upstream keepalive 1024, HTTP/2.
  * Caddy: `reverse_proxy` with defaults.
* **The upstream alone** served 184,469 req/s (plain HTTP, 256
  connections, p99 1.86 ms), so it limits none of the runs.

## Throughput and latency

| Test | fleet-gateway | nginx | Caddy |
| --- | --- | --- | --- |
| HTTP/1.1 keep-alive, 1 KB, 256 connections | **65,562 req/s**, p50 3.42 ms, p99 6.50 ms | 99,040 req/s, p99 3.69 ms | 19,761 req/s, p99 31.42 ms |
| HTTP/1.1 keep-alive, 16 KB, 256 connections | **45,513 req/s**, p99 9.89 ms | 52,694 req/s, p99 7.24 ms | 15,640 req/s, p99 40.49 ms |
| HTTP/2, 1 KB, 64 connections × 10 streams | **58,456 req/s** | 109,937 req/s | 13,424 req/s |
| New TLS connection per request, 64 at a time | **8,475/s**, p99 9.87 ms | 5,824/s, p99 14.74 ms | 6,076/s, p99 12.32 ms |
| Response cache hits, 1 KB, HTTP/1.1 / HTTP/2 | **121,488 / 140,097 req/s** | – | – |
| WAF on (OWASP CRS 4, blocking), 1 KB, HTTP/1.1 / HTTP/2 | 18,885 / 17,210 req/s | – | – |

All runs: 0 errors, gateway CPU 94–100% (the gateway is the bottleneck).

Compared with the others:

* **Against nginx**, the reference.
  * New TLS connections: 46% more (8,475 against 5,824), with lower p99.
  * HTTP/1.1 keep-alive: 66% of nginx's throughput with 1 KB bodies, and
    86% with 16 KB bodies.
  * HTTP/2: 53%.
* **Against Caddy**, the server it replaces: 3.3× the HTTP/1.1 throughput,
  2.9× with 16 KB bodies and 4.4× for HTTP/2, at a fifth of its p99
  latency.
* **Cache hits** are served faster than nginx proxies anything (121k and
  140k req/s).
* **The WAF.** The full OWASP Core Rule Set inspecting every request costs
  about 70% of throughput (65.6k to 18.9k req/s). That is about 4,700
  inspected requests per second per vCPU. Sites that need no WAF set
  `waf = "off"`.

## Tuning (same VM, keep-alive HTTP/1.1 unless stated)

| Step | HTTP/1.1 req/s | New TLS connections/s |
| --- | --- | --- |
| Start | 35,396 | 1,482 |
| Key exchange without P-384 (no HelloRetryRequest) | 35,396 | 7,675 |
| hyper upstream client, fewer allocations and copies | 46,283 | – |
| Only the middleware the configuration uses | 56,698 | – |
| A runtime per core (thread-local upstream client) | 68,422 | 9,297 |
| **Release build (musl, mimalloc)** | **65,562** | **8,475** |

From start to release: HTTP/1.1 1.85×, new TLS connections 5.7×. The
profiling builds (glibc, frame pointers) ran a few percent faster than the
static release.

## XDP guard with Accelerated Networking

From `xdp.md` (separate gateway and attacker VMs, D4s_v5 and D8s_v5):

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
* **Floods.** Azure's SDN shapes them before they reach the VM, and
  spoofed sources are dropped. The XDP numbers are what Azure lets through
  (see `xdp.md`).
