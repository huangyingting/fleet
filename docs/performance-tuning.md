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
