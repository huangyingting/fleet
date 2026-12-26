# Performance tuning wafi-gateway: a field course

What we learned taking the gateway from 35,000 to 78,000 proxied requests a
second, and new TLS connections from 1,482 to 8,500 a second, on the same
4-vCPU Azure VM (static release, median of three rounds;
`bench-results/README.md`). It is written as a course: each lesson is a symptom, how it
was found, the cause, the fix and what it bought, then the habit to keep.
The wrong turns are included, because they cost as much time as the fixes
and teach as much.

Results and raw data: `bench-results/`. Scripts: `scripts/bench/`.

## 0. The bench

| Machine | Role | Size |
| --- | --- | --- |
| bench-gw | the proxy under test (wafi-gateway, nginx 1.24, Caddy 2.11) | D4s_v5, 4 vCPU |
| bench-client | load: wrk (HTTP/1.1), h2load (HTTP/2), trafgen (packets) | D8s_v5, 8 vCPU |
| bench-backend | upstream: nginx serving fixed 1 KB / 16 KB bodies | D4s_v5 |

* **The machines.** All are Spot VMs with Accelerated Networking (the NIC's
  Mellanox VF), in one subnet, running Ubuntu 24.04 with kernel 7.0.
* **Fairness.**
  * TLS 1.3 with the same P-256 certificate.
  * The same upstream.
  * One proxy on :443 at a time (`bench-proxy <name>`).
  * Each run has a 5 s warm-up, then 30 s measured.
  * The gateway's CPU is logged every second and matched to each run's
    time window.
* **No SSH.** Everything runs through `az vm run-command`
  (`scripts/bench/run.py`). Binaries travel through a storage account with
  Entra-only access and short user-delegation SAS URLs.

**Habit: measure against a reference on the same machine.** A number alone
("35k req/s") says nothing. Next to nginx (102k) and Caddy (23k) on the same
VM, it says exactly how much is left on the table.

## 1. Read CPU before reading anything else

The first run gave 35k req/s for keep-alive traffic at 99% CPU, and **1,482
new TLS connections/s at 31% CPU**. Caddy did 6,323 at 98%.

* **High CPU, low throughput:** the code does too much per request, so
  profile it.
* **Low CPU, low throughput:** something waits (a sleep, a lock, a round
  trip, a queue), so look for the wait, not the hot loop.

Per-thread CPU (`top -H`) showed all four runtime threads at 30%: not one
thread holding everything up. Something made every handshake wait.

## 2. Lesson: the HelloRetryRequest trap (1,482 → 7,675 TLS connections/s)

**Finding it.**

1. **Time the phases.** `curl -w '%{time_connect} %{time_appconnect}'`
   under load showed the TCP connect fast (1 ms) and the TLS handshake slow
   (19 ms).
2. **Remove a layer.** The same gateway without TLS did 9,500 new
   connections/s. So the TLS path was guilty, not accepting connections.
3. **Look at the wire.** `tcpdump` showed five client segments per
   connection, two of them ClientHello-sized (407 and 478 bytes): the
   client was sending its hello twice.
4. **Ask the protocol.** `openssl s_client -trace` showed the client
   offering an X25519 key share, and the server answering with a
   HelloRetryRequest that demands P-384.

**Cause.** rustls 0.23 ranks key-exchange groups: post-quantum hybrids
first, then "non-weakened" curves (P-384, P-521, X448), then X25519 and
P-256. It picks by rank among the groups the client *lists*, not those it
sent a share for. Most clients (OpenSSL, curl, Python, many SDKs) send an
X25519 share and list P-384 too. Every handshake therefore cost an extra
round trip, a second hello, and P-384 arithmetic on both ends.

**Fix.** The server offers only X25519MLKEM768, X25519 and P-256
(`edge::server_provider`). P-256 is mandatory for TLS 1.3 clients
(RFC 8446 §9.1), so nobody is locked out. Post-quantum clients still get the
hybrid. A unit test pins the behaviour: an OpenSSL-like client gets X25519
with `HandshakeKind::Full`.

**Result.** 7,675 new connections/s, 5.2× more. With the later work: 9,297,
about 60% more than nginx's 5,835 on the same VM.

**Habits.**

* Defaults of security libraries change between versions. Check what was
  actually negotiated (`openssl s_client`), not what you assume.
* Isolate by removing one layer at a time (TLS off, upstream direct).
* When a number is low and the CPU is idle, count round trips.

## 3. Lesson: never sleep while waiting for bytes

The JA4 fingerprint peeks at the ClientHello before rustls reads it. When
the hello was incomplete, the code slept 5 ms and peeked again. Browsers'
post-quantum hellos (about 1.8 KB) span two TCP segments, so every browser
handshake paid 5 ms or more.

Why not simply wait for readiness again? tokio's readiness is edge
triggered, and it is cleared only when an operation returns `WouldBlock`. A
peek that returns data leaves it set, so `readable().await` would return at
once and spin.

**Fix.** A non-blocking `recv(MSG_PEEK)` inside `stream.try_io(...)`, which
returns `WouldBlock` while the record is incomplete. `try_io` then clears
exactly the readiness it observed. A segment arriving during the peek is
not lost, because it raises a new readiness event. A test sends a hello in
two parts 30 ms apart and expects it whole, promptly, still unconsumed.

**Habit:** a fixed `sleep` in an I/O path is almost always latency waiting
to be found under load.

## 4. Lesson: small kernel defaults

`ss -ltn` showed the listener's backlog at 128, the Rust standard library's
default; nginx asks for 511, and Go servers for `somaxconn`. Bursts of new
connections beyond the queue are dropped and retried a second later. The
listener now asks for 4096 (`handoff::deepen_backlog`; calling `listen()`
again on a listening socket only changes the backlog).

**Habit:** read what the process actually got (`ss -ltn`, `ulimit -n`,
`sysctl`), not what you think you configured.

## 5. Lesson: profiling Rust in production

The release binary is stripped, so perf shows addresses only. Two builds
made profiling possible:

```bash
# symbols, same optimisation
CARGO_PROFILE_RELEASE_STRIP=false CARGO_PROFILE_RELEASE_DEBUG=line-tables-only \
  cargo build --release -p wafi-gateway --target-dir target/prof
# call graphs: frame pointers (DWARF unwinding failed in user space)
RUSTFLAGS="-C force-frame-pointers=yes" CARGO_PROFILE_RELEASE_STRIP=false \
  CARGO_PROFILE_RELEASE_DEBUG=line-tables-only cargo build --release -p wafi-gateway --target-dir target/prof-fp
```

```bash
perf record -F 999 -g -p "$(pgrep -f 'wafi-gateway-prof serve')" -- sleep 8
perf report --no-children --sort dso        # kernel vs user split
perf report --no-children --sort symbol     # where the CPU is spent itself
perf report --children --sort symbol        # inclusive: what a function causes
```

**Pitfall: inclusive time in async code.** A middleware's inclusive
percentage does not include work done after its future returns. The
response body is polled later, from hyper's dispatcher. Subtracting nested
middleware percentages to get "the cost of each layer" gave wrong answers
in one round. Cross-check any conclusion with a measurement.

## 6. Lesson: the per-request tax (35,396 → 46,283 req/s)

The flat profile had no hot spot: the allocator (mimalloc) took about 10%,
and the rest was spread over dozens of functions. That shape means many
small costs per request. Fixes:

* **The upstream client.** Proxied requests went through reqwest, which
  parses a URL (`url::Parser`) and adds layers for every request. Now they
  go through a pooled hyper client with a pre-parsed `http::Uri`, and the
  bodies pass through as they are, with no stream adapters.
* **Work for disabled features.** The request-log record (several strings)
  was built even with no log configured. Now it is built only when a log is
  kept.
* **Copies.** Request headers were cloned for every attempt, even when no
  retry was possible, and response headers were rebuilt into a new map. Now
  the last attempt takes the headers, and hop-by-hop headers are removed in
  place.
* **Strings for nothing.** Status labels were formatted with `to_string()`
  for each request (now `StatusCode::as_str()`). The path was normalized
  for policy rules that did not exist.

**Habit:** in a proxy every allocation is paid per request. Ask of each
one: is it needed, is it needed now, can it be borrowed?

## 7. Lesson: pay only for what you use (46,283 → 56,698 req/s)

Each axum `from_fn` middleware boxes a future and clones the inner service,
for every request. The public router stacked six of them unconditionally:

* tracing, without a tracer;
* compression, for sites that never compress;
* Alt-Svc, without HTTP/3;
* site rules, without rules;
* security headers;
* connection tracking.

Now a layer is installed only when the configuration uses it, and the
security headers are set in the tracking layer, which every response
passes anyway. +22%.

**Pitfall: check what is running.** The first measurement of this round
showed no gain at all. The profile still listed the removed layers, so the
binary was stale. Downloading over a running executable had failed
(`ETXTBSY`), the `&&` chain stopped, and the next line started the old
binary. Download to a temporary file and `mv` it into place.

**Habit:** after every deploy, confirm the binary is the new one (a hash,
`--version`, or a symbol you just added) before believing a number, whether
it is a gain or a loss.

## 8. Lesson: count syscalls before blaming the kernel

The kernel took about 40% of CPU, so the obvious suspect was syscalls:

```bash
perf stat -e raw_syscalls:sys_enter -p <pids> -- sleep 8
```

wafi-gateway made 4.3 syscalls per request, nginx 6.3. So the gap was not
the number of syscalls but user-space CPU per request: about 95 µs against
nginx's 43 µs.

**Habit:** turn a hunch into a per-request number before acting on it.

## 9. Lesson: thread per core (57,998 → 68,422 req/s)

Two entries stood out in the profile: hyper's client channel (`Rx<Envelope>`)
and tokio's waker machinery.

* **Where the cost came from.** Each proxied request crosses from the
  connection's task to the upstream connection's task, and back. On tokio's
  work-stealing runtime those tasks often run on different cores. That
  means two cross-core wakeups per request (futexes, inter-processor
  interrupts) and caches that are always cold.
* **The nginx model.** nginx never does this: each worker is
  single-threaded and owns its connections.
* **Fix: `edge.per_core_runtime`, on by default.**
  * One single-threaded tokio runtime per core.
  * Each accepts from the same listening socket.
  * The upstream client is thread-local, so the upstream connections a
    request uses live on its core too.
  * Background tasks (health checks, exporters, HTTP/3, TCP proxies) stay
    on the main runtime.
* **Result.** Measured on the same binary both ways: HTTP/1.1 +18%,
  HTTP/2 +21%.

**Habit:** a runtime's scheduling model is a performance decision. Work
stealing balances uneven work; a proxy's requests are uniform and benefit
more from locality.

## 10. Lesson: XDP on Azure with Accelerated Networking

* **Prove the path.** Under Accelerated Networking, packets arrive through
  the Mellanox VF, not netvsc. netvsc passes the XDP program to the VF
  driver, and the VF does not list it in `ip link`. The proof is the VF's
  own counters: `ethtool -S eth0 | grep rx_xdp_drop` (2,165,612/s) matched
  the guard's `denied` counter (2,165,578/s).
* **Drop in the driver.** A 2.2 Mpps UDP flood from a banned source was
  dropped in the driver. Legitimate p99 stayed at 2.9 ms with no errors.
  Without the guard only 28% of the flood reached the stack, and the
  receive path dropped packets indiscriminately: p99 807 ms, 40 errors.
* **Know the platform.** Azure shapes SYN floods before they reach a VM,
  to about 10,000–18,000 new flows/s. Driver-level SYN cookies matter most
  where the network does not do this.
* **SYN cookies in the driver need a peer that accepts XDP_TX.** On a veth
  peer in tests, that means an XDP program on the peer. The first test
  failed because of this, not because of the cookies.

## 11. Lesson: a future is memory (+3–5%)

An `async fn`'s future holds the state of everything it awaits, so a
function that *can* call a large future carries its size in every
request, even when that branch never runs. Moving such a future (into a
box, a task, a slot of hyper's dispatcher) is a `memmove` of all of it;
`memmove` was the largest single user-space entry in the profile.

* **Measure sizes**: `RUSTFLAGS=-Zprint-type-sizes cargo +nightly build`
  lists every future's size and its largest variants.
* **Box the rare branches**: static files, gRPC, WebSockets, the WAF body
  phase, challenges, forward auth, the cache, upstream credentials. A rare
  branch then pays one allocation; the common path stops paying for its
  size.
* **Skip work the configuration rules out**: a site with no policy rules
  checks bans only, without the policy evaluation future.

Measured on one machine with pinned cores (`scripts/bench/local.sh`):
HTTP/1.1 +3.6%, HTTP/2 +4.8%.

**Habit:** in async Rust, size is a cost. Keep the hot path's futures
small and box what is rare.

## 12. Lesson: one pipeline, not a stack of layers (+11%)

After lesson 7, two `from_fn` layers were left on every request (the edge
guard and connection tracking), inside axum's router.

* **The guard calls the dispatcher directly.** It is generic over what
  runs next, so the router's handler is one function: guard, then
  dispatch.
* **Track the connection where it is known.** Tracking looked each
  request's connection up in a concurrent map by peer address, then
  wrapped the response body in a second box. The connection's own service
  holds its `Activity`, and the response body *is* the tracking body. An
  HTTP/1 response notes a stalled client on its connection (one response
  at a time), so it needs no per-response `Arc` or lock.
* **No router when nothing needs one.** Without rules, compression,
  HTTP/3 or tracing, the listener calls the pipeline directly
  (`PublicService::Direct`): one box per request instead of axum's route,
  service and handler futures.

Local bench: HTTP/1.1 +7.6% for the merge, +3% more without the router.

## 13. Lesson: own the upstream connections (+8–9%)

A general HTTP client pool, per request:

1. takes a lock to check a connection out;
2. races the checkout against a new connect;
3. sends the request through a channel to the connection's task;
4. spawns a task that waits for the connection to be idle again, to
   return it.

nginx keeps a plain list of idle upstream connections per worker.
`upstream_pool.rs` does the same, using hyper only for HTTP:

* Connections are hyper's low-level client connections
  (`hyper::client::conn::http1`), each driven by a task on the same core
  as the requests that use it (lesson 9).
* Idle connections wait in a per-thread list (most recently used first,
  expired after 90 s), with no lock.
* A connection goes back to the list when its response body is dropped
  after its end; a body dropped early closes it.
* An idle connection the upstream closed is replaced, and a request it
  could not take (nothing written) is sent on a new one.
* Origins are parsed once per upstream; the client's own request target is
  reused when it passes through whole.

Local bench: HTTP/1.1 +8%, HTTP/2 +9%.

**Habit:** a general-purpose component pays for cases you do not have.
Where it sits on every request, own the part that matters and keep the
library for the hard part (here, HTTP parsing).

## 14. Lesson: count allocations, not allocator time (47 → 30)

The allocator's share of a profile says little about which allocations
to remove. Counting them does: a uprobe on the allocator during a fixed
run, divided by the requests served.

```bash
sudo bpftrace -e 'uprobe:BIN:mi_malloc_aligned,uprobe:BIN:mi_zalloc_aligned,
  uprobe:BIN:mi_realloc_aligned /pid == PID/ { @[ustack(perf, 14)] = count(); }'
```

The stacks, resolved with `addr2line -i` against the frame-pointer build,
gave 47 allocations per proxied request, about 25 of them ours:

* The request's host was computed twice, three allocations each time
  (copy, strip the port, lowercase): now once, and once only.
* The proxy cloned the request context (three strings) where it could
  take it.
* Request ids, paths and the log's site name were copied where they could
  be formatted once or borrowed.
* `X-Forwarded-For` went through a `String`; empty bodies were boxed;
  ordering a single upstream built two vectors; every request carried the
  TLS details only client-certificate sites read.

**Habit:** make the number per request, then go after it line by line.
Async code makes line attribution coarse (an allocation shows on the
`await` that polls it), so read the code the stack points to.

## 15. What is left

The release stands at 83% of nginx on keep-alive HTTP/1.1, level with it
on 16 KB bodies, and 62% on HTTP/2. It is 49% ahead of nginx on new TLS
connections and 3–5× ahead of Caddy.

* **HTTP/2.** hyper's server runs each stream as a task and shares the
  connection through locks; nginx handles streams within one worker.
* **Allocation.** 30 allocations per request, most in hyper, http's header
  types and rustls. nginx allocates per request from a pool and frees it
  in one go.
* **Metrics.** Per-site counters are looked up by label for each request
  and incremented on a counter shared by all cores.
* **What nginx does not do.** The gateway checks bans, policy and rate
  limits, tracks every connection against slow-client attacks, counts
  metrics, and can run a WAF on every request. Some of that cost is the
  product.

## 16. Checklist

1. Same machine, same certificate, same upstream; a reference proxy beside
   yours.
2. Read CPU first: busy means profile, idle means find the wait.
3. Time the phases (connect, handshake, first byte) and remove layers one
   at a time.
4. Check what the protocol actually negotiated.
5. Profile with symbols and frame pointers; distrust inclusive percentages
   in async code.
6. Count per request: syscalls, allocations, wakeups.
7. Install only what the configuration uses.
8. Prefer locality (a runtime per core, connections per core) for
   uniform request work.
9. Keep hot futures small; box rare branches.
10. Count allocations per request, then remove them one by one.
11. After each deploy, prove the binary is the new one.
12. Change one thing, measure it on the same binary both ways, keep the
    number. On shared (Spot) machines, repeat in alternating order and
    report the median and range.
13. Algorithm and data layout first, CPU instructions second. Every SIMD
    path keeps a portable path that is fast on its own, and is compared
    portable against portable and best against best. When a reference
    beats yours without special instructions, find out why before
    changing anything.
14. Disassemble the hot async state machine (`objdump` / `perf annotate`)
    to check stack-frame size, stack probes, and code size. Async Rust
    unions every unboxed cold `.await` (TLS connect, streaming body,
    retries, WAF, auth) into every hot keep-alive request's future and
    stack frame.

---

## 17. Second round: replacing `hyper` with `wafi-http` and overtaking nginx

After Lesson 15, the remaining structural ceiling was `hyper` + `axum`:
separate per-stream Tokio tasks on HTTP/2, channel/lock handoffs between
connection and handler, and opaque header/body types that left ~59
allocations per proxied request on a pinned loopback benchmark.

We replaced `hyper` (HTTP/1.1 client/server, HTTP/2 server/client, router,
body) with our own `wafi-http` crate: inline same-task request handling,
per-thread upstream keep-alive pools, unzeroed pooled read/write buffers,
SIMD-accelerated (with portable fallback) framing/token scanning, and a
single-task multiplexed HTTP/2 engine.

That immediately put WaFi ahead of nginx 1.24 on HTTP/2 and new TLS
handshakes, yet on **plain HTTP/1.1 `/1k`** (`wrk -t4 -c128`, 2 pinned proxy
cores, 2 backend cores, 4 load cores), baseline `wafi-http` (`f347b7d`)
still sat at **39.6k req/s vs nginx's 52.0k req/s** (76% of nginx) —
despite nginx using zero special SIMD instructions. Following Rule 13, we
profiled until we knew every microsecond of that gap.

### Measurement discipline (pinned 3-way local rig)

All numbers below were measured on the same Linux x86_64 host with strict
CPU pinning (`taskset`):

* **Cores 6–7:** `bench_backend` (fixed 1 KB / 16 KB HTTP/1.1 origin)
* **Cores 2–3:** proxy under test (`WAFI_WORKERS=2`, `per_core_runtime = true`
  vs `nginx 1.24.0` with `worker_processes 2; worker_cpu_affinity 00000100 00001000; reuseport`)
* **Cores 0, 1, 4, 5:** load generator (`wrk` / `h2load`)
* **Symbols without bias:** `Cargo.toml` sets `strip = true` in release;
  profiling builds used `CARGO_PROFILE_RELEASE_STRIP=none CARGO_PROFILE_RELEASE_DEBUG=true`
  in a separate target directory so the measured release binary stayed identical.

## 18. Lesson: eliminate per-request work before touching SIMD (39.6k → 43.3k, 59.4 → 14.6 allocs/req)

**Finding it.** `perf` + `bpftrace` on `f347b7d` at 39.6k req/s showed
**37.8% user-space CPU (`18.1 µs/req`)**, **59.4 mimalloc allocations per
request**, and heavy time in vDSO `clock_gettime`, `http::Extensions`
hashing, `HeaderMap` rebuilding, `DashMap` emptiness probes, and `String`
clones for `host`, `peer_ip`, `request_id`, and `PoolKey`.

**Fixes (Batch 1 & Batch 2):**

1. **Short-slice inline path before SIMD (`wafi-http/src/simd.rs`).**
   HTTP header names are typically 4–16 bytes (`Host`, `Date`, `Connection`).
   Dispatching through an indirect function pointer + AVX2 lane setup cost
   more than scanning `< 16` bytes directly inline. Keeping the short-slice
   portable fast path inline and reserving SIMD for `>= 16` bytes improved
   both portable and AVX2 paths.
2. **Known-header O(1) lookup and single-pass hop-by-hop stripping
   (`wafi-http/src/headers.rs`, `h1/client.rs`).**
   `KnownHeader::to_header_name()` maps common headers straight to static
   `HeaderName` constants without hashing or byte validation;
   `to_header_map_stripped()` omits RFC 9110 §7.6.1 hop-by-hop headers and
   `Connection`-nominated headers during construction instead of inserting
   and removing them afterward (`send_proxied`).
3. **Reusable per-connection header scratch & `Copy` `PoolKey`
   (`wafi-http/src/h1/client.rs`, `h1/server.rs`).**
   Each pooled `UpstreamConn` keeps its own `ParsedHeaders` Vec across
   requests; `PoolKey` uses `Copy` IDs instead of cloning `(String, u16)` on
   every checkout; Slowloris `header_deadline` is armed lazily only when a
   read returns `Incomplete` (not on complete keep-alive requests).
4. **Coarse monotonic clock (`CLOCK_MONOTONIC_COARSE`) & atomic fast paths
   (`wafi-core/src/security/state.rs`, `security/mod.rs`, `balance.rs`).**
   Coarse epoch reads cut vDSO `clock_gettime` below 0.5%; atomic counters
   short-circuit empty bans, throttles, under-attack flags, and ASN flags
   without touching `DashMap` shards; `InFlight::maybe` skips atomic
   inc/dec when the balancer does not track concurrency.
5. **Zero-`Extensions` direct pipeline & in-place upstream header prep
   (`wafi-core/src/edge.rs`, `lib.rs`, `guard.rs`, `sites.rs`, `site_proxy.rs`).**
   `peer_ip` (`HeaderValue`) is formatted once per connection; `Site`,
   `Policy`, and `RequestContext` pass directly by argument instead of
   allocating an `http::Extensions` map on every request; `request_id` is
   generated lazily only when logging/auditing/header-rules need it;
   `Logged` boxes its disabled-by-default `RequestRecord`; and
   `prepare_upstream_headers_in_place` mutates the request's `HeaderMap` in
   place instead of allocating a second `HeaderMap` (verified by an
   equivalence unit test against the builder).

**Result.** Plain H1 `/1k` rose **39.6k → 43.3k req/s (+9.4%)**, `/16k`
rose **33.5k → 36.2k req/s (+8.0%, within 3% of nginx)**, user-space CPU
dropped **18.1 → 14.5 µs/req**, and heap allocations fell **75%
(`59.4 → 14.6` allocs/req)**.

## 19. Lesson: the `HeaderMap` resize cascade (14.6 → 5.78 allocs/req, 0 reallocs)

**Finding it.** We printed a size histogram of every `mi_malloc_aligned`
and `mi_realloc_aligned` call over 2 seconds (`N = 30,750` requests):

```text
malloc[4]:   2*N   malloc[8]:   2*N   malloc[16]:  2*N   malloc[32]:  2*N   (HeaderMap indices!)
malloc[104]: 1*N   malloc[208]: 1*N   realloc[208]: 1*N  realloc[312]: 2*N  realloc[624]: 2*N  (entries!)
```

**Cause.** **11 of the remaining 14.6 allocations per request** were two
`HeaderMap` resize cascades: `to_header_map` and `to_header_map_stripped`
called `HeaderMap::with_capacity(self.headers.len())` (often 1–2 headers).
When `prepare_upstream_headers_in_place` added 4 `X-Forwarded-*` headers
and `security_headers` added response headers, `http::HeaderMap` grew its
index table (`4 → 8 → 16 → 32`) and reallocated + rehashed its entry array
(`104 → 208 → 312 → 624`) **twice per request**.

Meanwhile, `perf` showed another `0.62%` CPU inside `parse_hdr` +
`StandardHeader::from_bytes` + `hash_elem_using::<HdrName>` caused by
`req.headers_mut().remove(PRINCIPAL_HEADER)` passing `&str` instead of a
`const HeaderName::from_static(...)`.

**Fix.**

* Pre-size request `HeaderMap` to `len + 6` (min 12) and response
  `HeaderMap` to `len + 4` (min 12) in `wafi-http/src/headers.rs`.
* Replace `&str` removals with `const HeaderName::from_static(...)` in
  `wafi-core/src/guard.rs`.

**Result.** **`mi_realloc` dropped to literally zero calls**, total heap
allocations fell to **5.78 allocs/req (-90.3% from `f347b7d`)**, and
`try_grow` / `parse_hdr` vanished from the profile.

## 20. Lesson: disassemble the async future — 49 KB stack frames and global `watch` lock (43.3k → 49.2k `/1k`, 40.5k `/16k`)

**Finding it.** Even after cutting allocations 75%, `perf report` on Batch
1+2 still showed `__memmove_avx_unaligned_erms` at `3.16%` and the top five
async closure symbols at `6.43%` (~10% of total CPU combined!). Running
`perf annotate` and `objdump -d` on the hot closures exposed a classic
Rust `async fn` trap:

| Function (`poll` state machine) | Stack frame (Batch 1+2) | Stack probes (`0x1000`) | Code size | Why |
|---|---:|---:|---:|---|
| `h1::server::serve` | **19,704 B** | **5** | ~32 KB | Embedded `Fut` twice across `match stream_pump` arms |
| `sites::dispatch_direct` | **9,464 B** | **2** | ~18 KB | Embedded both `site_proxy` and unboxed cold cache/filter/handler closure |
| `site_proxy::handle_inner` | **9,240 B** | **2** | **62 KB** | Unboxed files, gRPC, WebSocket, retries, body buffering, WAF, tracing |
| `guard::guarded_inner` | **8,264 B** | **2** | **44 KB** | Unboxed rules, auth, API spec, challenge, WAF — despite **never yielding** on the hot path |
| `h1::client::send_inner` | (inlined) | — | — | Unboxed `UpstreamConn::connect` (DNS + TCP + rustls handshake) + 2× `send_on_conn` + streaming write |

Every keep-alive request pushed **~49 KB of stack frames** (larger than the
32 KB L1 data cache!) with **11 stack-probe loops**, copying multi-KB
future enums via `__memmove_avx_unaligned_erms` on every poll.

In addition, `h1::server::read_request_head` created and dropped a fresh
`drain.changed()` future inside `tokio::select!` on every keep-alive
request — registering and unlinking a waiter on Tokio's global `watch`
`Notify` mutex **43,000 times per second** across cores.

**Fixes (Batch 3 & Batch 3b):**

1. **Pin `drain_watch.wait_for(|&d| d)` once per connection** outside the
   keep-alive loop in `wafi-http/src/h1/server.rs` (zero per-request mutex
   or waker churn; instant graceful drain preserved).
2. **Synchronous `try_guard_fast` in `wafi-core/src/guard.rs`.**
   Runs every applicable read-only security check synchronously (zero async
   state machine, zero `ctx.host` / `ctx.site` / `request_id` `String`
   allocations), falling back with zero side effects to
   `#[cold] #[inline(never)] Box::pin(guarded_direct_slow(...))` whenever
   any rule, ban, throttle, auth, CORS preflight, API spec, or WAF path
   applies.
3. **Lean `site_proxy::handle_fast` + `sites::dispatch_fast`.**
   Copies the request host into a 256-byte stack buffer (dropped before the
   sole `.await`), mutates headers in place, and forwards directly with
   only `(app, site, upstream, in_flight, first_byte, request)` crossing
   `.await`. Cold features (`forward_auth`, custom `SiteHandler`, cache,
   WASM filters, retries, bodies, files, gRPC, WebSockets, origin auth,
   upstream TLS/auth, tracing, cookie LB) box to `#[cold] #[inline(never)]`
   helpers.
4. **Box cold transport paths in `wafi-http`.**
   `drive_streaming_handler` (`h1/server.rs`), `dial_and_send` and
   `write_streaming_body` (`h1/client.rs`) are `#[cold] #[inline(never)]`
   and invoked via `Box::pin(...)`, keeping DNS/TCP/rustls connect and
   streaming-body loops off the keep-alive hot path.

### Final 3-way benchmark scoreboard (pinned 2 proxy cores, 4 load cores, 2 backend cores)

| Workload | WaFi `f347b7d` (Before) | **WaFi Optimized (Batch 1–3b)** | Gain vs `f347b7d` | Nginx 1.24.0 | **WaFi vs Nginx** |
|---|---:|---:|---:|---:|---:|
| **Plain H1 `/1k`** (`wrk -t4 -c128`) | 39,602 req/s | **49,237 req/s** (peak 49,686) | **+24.3%** | 51,952 req/s | **94.8%** |
| **Plain H1 `/16k`** (`wrk -t4 -c128`) | 33,426 req/s | **40,547 req/s** (peak 41,127) | **+21.3%** | 37,609 req/s | **1.08× (+7.8%)** |
| **HTTPS H1 `/1k`** (TLS 1.3, `wrk -t4 -c64`) | 32,851 req/s | **41,153 req/s** (p99 3.78 ms) | **+25.3%** | 36,381 req/s | **1.13× (+13.1%)** |
| **HTTPS H1 `/16k`** (TLS 1.3, `wrk -t4 -c64`) | 25,929 req/s | **30,339 req/s** (p99 4.77 ms) | **+17.0%** | 20,022 req/s | **1.52× (+51.5%)** |
| **HTTPS H2 `/1k` m10** (`h2load -c32 -m10`) | 49,653 req/s | **63,089 req/s** (peak 64,032) | **+27.1%** | 42,123 req/s | **1.50× (+49.8%)** |
| **HTTPS H2 `/1k` m50** (`h2load -c32 -m50`) | 47,265 req/s | **61,586 req/s** (peak 62,205) | **+30.3%** | 27,889 req/s | **2.21× (+120.8%)** |
| **HTTPS H2 `/16k` m50** (`h2load -c32 -m50`) | 25,366 req/s | **29,157 req/s** (steady) | **+14.9%** | 14,692 req/s | **1.98× (+98.5%)** |
| **New TLS 1.3/s** (P-256, `Conn: close`) | 4,702 req/s | **4,941 req/s** (peak 4,984) | **+5.1%** | 3,008 req/s | **1.64× (+64.3%)** |
| **WAF CRS Block** (SQLi 403, `wrk -c64`) | 8,224 req/s | **8,508 req/s** | **+3.5%** | — | — |
| **WAF CRS Clean Pass** (`/1k` 200, `wrk -c64`) | 10,798 req/s | **11,266 req/s** | **+4.3%** | — | — |
| **User-space CPU** (Plain H1 `/1k`, `perf`) | 18.1 µs/req | **11.0 µs/req** (**72.6% kernel**) | **-39.3%** | — | — |
| **Heap allocations** (Plain H1 `/1k`, `bpftrace`) | 59.4 allocs/req | **5.78 allocs/req** (**0 reallocs**) | **-90.3%** | — | — |

WaFi now **beats nginx 1.24.0 on 7 of 8 proxying workloads** (+8% on Plain
H1 `/16k`, +13% to +52% on HTTPS H1, +50% to +121% on HTTPS HTTP/2, +64%
on new TLS 1.3 handshakes/sec) and sits at **94.8% of nginx on Plain H1
`/1k`** while keeping every security gate, zero `unsafe` in `wafi-core`,
and a portable SIMD fallback.

## 21. What is left now (and when to stop)

At 49.2k req/s on loopback, **72.6% of CPU is the Linux kernel** (TCP
stack + `nftables` conntrack), leaving only **11.0 µs/req in user space**
and **5.78 heap allocations/req** (1 KB response body `Bytes`, `Date`
header, `Host` header, `Uri`, and two `HeaderMap` backing tables). Closing
the last ~5% on Plain H1 `/1k` against nginx's C arena pool would require
bypassing the `http::HeaderMap` / `http::Uri` crate types entirely with a
custom raw-slice wire proxy. That is a steep complexity trade-off for a 5%
loopback delta when real HTTPS and HTTP/2 workloads are already **1.13× to
2.21× faster than nginx**. Stop polishing the HTTP/1.1 micro-hot-path here
and invest the next round in architectural resilience (slow-upstream
isolation, L4 TCP/DB/SSH proxying, and production operational hardening).
