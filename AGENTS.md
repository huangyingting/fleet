# AGENTS.md: how WaFi is run, and how to carry on

This is for any AI coding agent (or person) taking over work on WaFi. It
covers what the project is after, how work is done and verified, how test
machines are brought up, and where things stand. The details live in the
documents it links; read those before changing the area they cover.

## 1. What WaFi is

WaFi is a self-built gateway: a reverse proxy with a ModSecurity-compatible
WAF running the OWASP CRS, TLS, edge protection (rate limits, bots, XDP),
auth, an OpenAI-compatible LLM API with a pure-Rust prompt-injection
classifier, and proxy-wasm plugins. It began as "Fleet", a multi-region
Spot GPU LLM service for Asia (README.md); the gateway grew into the product.

| Crate | What it holds |
| --- | --- |
| `wafi-common` | in-house replacements: codecs, LRU (S3-FIFO), metrics, YAML, Unicode/IDNA, ECMA-262 regex checker, SIMD level selection (`simd`), httpdate/glob/rand/ct_eq |
| `wafi-core` | gateway core: proxy, WAF glue, TLS, edge security, JSON + JSON Schema, Redis/DNS clients, MaxMind reader, L4 protocol inspectors |
| `wafi-modsec` | the WAF engine: SecLang parser, ModSecurity v3.0.19 semantics, operators, transformations, libinjection port |
| `wafi-guard` | DeBERTa prompt-injection classifier and tokenizer, with per-CPU kernels |
| `wafi-http` | the HTTP/1.1 and HTTP/2 serving stack (owned by another machine, see §3) |
| `wafi-auth`, `wafi-llm`, `wafi-wasm` | gateway modules |
| `wafi-gateway`, `wafi-edge` | the two binaries (with and without the LLM API) |
| `tools/compare` | differential tests and benchmarks against the crates we replaced (own workspace) |
| `fuzz/` | cargo-fuzz targets (own workspace) |

## 2. Goals

1. **Security first.** Hostile input must not crash the process, exhaust
   CPU or memory, or change a WAF/security verdict. Every security fix
   gets a regression test.
2. **Own the code on the request path.** Third-party crates on the hot or
   untrusted-input path were replaced with in-house code. A replacement is
   kept only if it is (a) conformant (official suites, differential tests
   against the crate it replaced), (b) safe (fuzzed, limits tested), and
   (c) **faster than the crate it replaced in every measured case**:
   single-threaded, on the portable (no-SIMD) path alone, and on every CPU
   family (docs/testing.md).
3. **Best in class, not just better than the old crate.** Benchmark and
   read the code of the fastest implementation in each class:
   nginx (HTTP, `ngx_http_parse.c`, pools, upstream keepalive),
   simdjson/sonic-rs (JSON), Hyperscan/Vectorscan (multi-pattern regex),
   libmodsecurity/Coraza (WAF semantics), llama.cpp/ggml/oneDNN (CPU
   inference), simdutf/aklomp-base64 (codecs), hiredis (RESP),
   Caffeine/quick_cache (caches). Borrow techniques freely; verbatim code
   needs a licence check and a NOTICE.
4. **Gateway throughput vs nginx.** Last Azure report (issue #42, D4s_v5
   gateway): HTTP/1.1 1 KB at 83% of nginx, 16 KB at parity, HTTP/2 at 62%,
   new TLS connections at 149%. Closing the HTTP/1.1 and HTTP/2 gap is the
   other machine's work; the WAF cost (full CRS: 50–80% of gateway CPU,
   issue #91) is this side's.

### Optimisation policy (issue #95)

- Algorithm and data layout first. CPU instructions second.
- The portable path must win on its own. If a third-party crate is faster
  without SIMD, find out why (read its source in
  `~/.cargo/registry/src/*/<crate>-<ver>/`) before closing the gap.
- CPU instructions are selected at run time per CPU family (AVX2,
  AVX-512, VNNI, AMX, SHA-NI, NEON, bf16, i8mm), cached once, with a
  portable fallback. `WAFI_SIMD=portable` forces the plain code; tests run
  every path against the portable one.
- In `#![deny(unsafe_code)]` crates, allow one narrow, `SAFETY`-commented
  call site per kernel; keep the crate-wide deny.
- Classifier precision: `f16` is the default (identical verdicts);
  `bf16`/`int8` are opt-in (they flip 1–2 / 37–46 of 779 evaluation texts).
  bf16x3 is safe. See docs/gateway.md and issue #98.

## 3. Branches, commits and the other machine

- Work happens on **`security/hardening`** (pushed to
  `huangyingting/wafi`). `main` is merged by pull request only. A PR of the
  whole branch into `main` is planned once the security work is complete
  and `cargo fmt --all --check` is clean.
- **Another machine works on the same branch.** It owns the HTTP serving
  stack: `crates/wafi-http`, hyper/h2, per-connection and per-stream
  handling (and has also pushed `wafi-core` `protocols.rs`, `tcp.rs`,
  `edge.rs`, `upstream_*`). Don't edit that code here; pass profiling
  numbers about it on instead (issue #83).
- **Commit and push after every verified unit** so the other machine can
  sync. Verified means: it builds, the relevant tests and suites pass,
  clippy is clean for the touched crates.
- Before pushing: `git fetch`, rebase local commits onto
  `origin/security/hardening` (in a scratch worktree if the working tree
  has unrelated edits), then `git reset --keep <rebased>`. Never force
  push, never stash over others' edits, never push to `main`.
- To commit part of a dirty tree: create a worktree from `HEAD`
  (`git worktree add ~/wafi-work/commit-wtN HEAD`), apply only the wanted
  diffs, run the gates there, commit, then move the branch to that commit
  keeping the live copies of those files. Always create the worktree from
  the current `HEAD`; a stale base drops commits.
- Commit messages: a subject naming the crate and the change; a body that
  says what changed and what verified it (suite counts).

## 4. Where files go

| What | Where |
| --- | --- |
| scripts, test runners, docs | the repository |
| results, reports, test data, fuzz corpora, secrets, scratch worktrees | `~/wafi-work/` (`testdata/`, `reports/`, `profile/`, `verify/`, `fuzz/`, `issues/`) |
| build caches only | `/tmp` (e.g. `CARGO_TARGET_DIR=/tmp/wafi-…`); it is wiped on reboot |

Never commit secrets or `~/wafi-work` content.

## 5. The public-repo rule

The repository is **public**. Do not publish details of an unfixed security
bug anywhere in it (code comments, tests, `.known` files, docs, commit
messages, issues) until the fix is pushed. Keep findings in
`~/wafi-work/reports/`. Ship the fix and its regression test together, then
write it up. Some conformance runners and their known-failure lists stay
local for this reason until the gaps they list are fixed.

## 6. Verifying a change

The development machine is shared and has 8 cores: timing on it is noisy.
Use instruction counts or a quiet VM for performance claims (§8).

```bash
# Build and unit tests
cargo test --release -p <crate>
WAFI_SIMD=portable cargo test --release -p <crate>      # the portable path
cargo clippy --workspace --all-targets -- -D warnings
cargo fmt --all --check        # pending: a workspace-wide fmt commit before the PR

# External conformance suites (pinned, SHA-256 checked)
scripts/testdata/fetch.sh                                # into ~/wafi-work/testdata
WAFI_TEST_DATA=~/wafi-work/testdata cargo test --release -p wafi-common --test 'ext_*'
WAFI_TEST_JSON_SCHEMA=~/wafi-work/testdata/jsts/JSON-Schema-Test-Suite-main/validation \
  cargo test --release -p wafi-core --lib json_schema -- --nocapture

# WAF: OWASP CRS regression corpus, exact count gate (5463 of 5463)
scripts/crs-conformance.sh

# Differential tests against the replaced crates
(cd tools/compare && cargo test --release)

# Fuzzing (nightly toolchain, cargo-fuzz)
fuzz/run.sh 60                          # every target, a minute each
```

- **Ratchets:** `crates/wafi-modsec/tests/data/*.known` list known
  failures of the ModSecurity suites with a severity and reason. Counts
  only go down; a runner prints `FEWER FAILURES` when one can be lowered.
- **Recursion** is tested on a 2 MiB thread (tokio's stack) in release
  builds; debug builds get more where frames are larger.
- **Flaky (timing) tests** that pass on rerun under load:
  `deployments_share_threat_intelligence`,
  `virtual_patches_detect_then_block`, `http3_serves_the_same_router`,
  `admin_auth::roles_decide_what_operators_may_do`.
- Full details: docs/testing.md.

## 7. Profiling

- `scripts/profile/profile.sh [scenario]`: the gateway under wrk/h2load
  with perf, per-crate CPU shares (`by_crate.py`). Scenarios: GET with a
  query, POST JSON, POST form, a blocked SQL injection (full CRS), HTTP/2,
  streamed LLM completions. `WAFI_PROFILE_WAF=off|block`. Port 28443.
  Output in `~/wafi-work/profile/waf-<mode>/`. Use `sudo perf report -f`.
- `scripts/bench/callgrind-check.sh`: instructions per iteration of key
  `tools/compare` benchmarks against a stored baseline (load-independent;
  CI uses it).
- For the WAF, compare instructions per transaction (callgrind) before and
  after a change; JSON POST went from 3,113 to 4,925 req/s end to end, with
  −56% instructions per transaction.
- Pitfalls and lessons: docs/performance-tuning.md, issue #93.

## 8. Azure test machines

Constraints that hold in the subscriptions used:
- **No SSH** (governance closes port 22): run commands with
  `az vm run-command`.
- **No storage account keys**: Entra auth and user-delegation SAS only.
  Scripts read the account from `$WAFI_BENCH_STORAGE`.
- **No NAT gateway** (too expensive): each test VM gets a public IP for
  outbound access, with no inbound rules.
- **No paid DDoS IP Protection or Front Door.**
- Test VMs are **Spot**, created freely for CPU testing and **deleted (or
  deallocated) as soon as results are in**. The production gateway VM is
  kept deallocated except for tests.
- Spot quota: the Quota API returns a fake 429; raise quota through
  support tickets (`az support in-subscription tickets create`), which are
  auto-approved.

Scripts (each documents its usage at the top):

| Script | Use |
| --- | --- |
| `scripts/bench/verify-vm.sh <vm> <size> <bench dir> <cmd>` | run a benchmark from `~/wafi-work/<bench dir>` on a quiet Spot VM (RG `wafi-cpubench-jpe`, japaneast); results in `~/wafi-work/verify/<vm>/`; `delete <vm>` afterwards |
| `scripts/bench/rig.sh up|gateway|down` | three-VM rig (gateway D4s_v5, client D8s_v5 with wrk/h2load, nginx backend) for end-to-end runs against nginx; `scripts/package-gateway.sh` builds the tarball |
| `scripts/bench/run.py`, `xdp.py` | drive the rig |
| `fuzz/vm.sh start|status|fetch|delete` | long fuzz campaigns on a big Spot VM (e.g. D48s_v5) |

CPU families and which VM series to use for each: docs/azure-vm-sizes.md
(Intel Ice Lake Dv5, Emerald Rapids Dsv6 with AMX, Granite Rapids Dsv7;
AMD zen3/4/5 Dasv5/v6/v7; Arm Altra Dpsv5, Cobalt 100 Dpsv6, Cobalt 200
Dpsv7).

**A/B on VMs:** tarballs keep file mtimes, so cargo can reuse stale
artifacts from a different build. Wipe the target directory for every A/B
build and make each binary print something that identifies its version;
check it before trusting a comparison.

## 9. Recording lessons

- Write findings up as you go: performance lessons as GitHub issues (index
  #97; #84–#98 cover the classifier, kernels, tokenizer, YAML/NFC/IDNA,
  JSON Schema, Redis, codecs/LRU/metrics, the WAF, measuring, profiling,
  replacing crates, the optimisation policy, Azure CPUs, precision), and
  durable how-tos in `docs/`.
- Respect §5: write-ups of security bugs wait until the fix is pushed.

## 10. How the work was run, and what we learned about it

- Up to five AI sub-agents worked in parallel on one working tree (WAF
  engine, request bodies, JSON Schema, classifier, test hardening). It was
  **not faster**: their edits interleaved in shared files, so every commit
  waited for all of them to pause and was re-verified as a combined
  snapshot, and their builds competed for the 8 cores. Work sequentially
  in one session now; parallelise only on separate machines or separate
  files.
- Review the user's standing decisions before acting (no NAT gateway, no
  paid DDoS, public repo, commit continuously, HTTP stack elsewhere).

## 11. State on 2026-12-25 and next steps

Done and pushed (selection):
- JSON Schema validator and reader beat the `jsonschema` crate in all 126
  benchmark cases; JSON Schema Test Suite 7500 passed, 0 failed; cyclic
  `$ref`s end.
- YAML 1.2 fixes; yaml-test-suite 307 passed, 0 failed.
- Classifier: Arm 62–74% faster, start-up faster everywhere; per-CPU
  kernels (AMX, BFMMLA, SDOT/VNNI int8).
- Codecs and LRU at best-in-class; other replacements beat their crates on
  three CPU families.
- Security fixes found by the new suites and fuzzing (regex nesting,
  Punycode, MaxMind offsets, uniqueItems, JSON argument amplification,
  libinjection, multipart, decoders, @ipMatch, YAML/safetensors/RESP/DNS/
  httpdate strictness).

Next, in order:
1. Commit the combined `wafi-modsec` work (MATCHED_VARS v3 scope, body
   limits incl. `SecRequestBodyJsonDepthLimit`, transformation fixes, quoted
   collection keys, request-target forms, SERVER_NAME/REMOTE_HOST/AUTH_TYPE)
   after CRS 5463/5463, the ModSecurity suites, portable tests and clippy
   pass. Exclusions (`ctl:ruleRemoveTarget*`) keep exact argument-name
   matching on purpose: an exclusion must never widen.
2. Close the remaining medium items in the private findings
   (`~/wafi-work/reports/`), then publish the held runners and lessons.
3. Workspace-wide `cargo fmt` (coordinate with the other machine), then the
   PR `security/hardening` → `main`.
4. End-to-end Azure benchmark against nginx with `scripts/bench/rig.sh`;
   update docs/azure-vm-sizes.md and docs/gateway.md (int8 on SDOT/VNNI).
5. WAF CPU: multi-pattern matching in the style of Hyperscan, fewer
   per-transaction allocations (issue #91). JSON reader: an iterative
   (non-recursive) reader toward sonic-rs, which is still 2–6× faster on
   structured bodies; its arena DOM would need an API change.
