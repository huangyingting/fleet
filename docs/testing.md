# Testing: proving the in-house code correct, safe and fast

WaFi replaced many third-party crates with its own code:
- parsers: JSON, JSON Schema, YAML, MaxMind DB, safetensors, RESP, DNS;
- codecs: hex, Base64, percent-encoding, forms;
- Unicode and IDNA, an ECMA-262 regex checker and a tokenizer;
- metrics and an LRU cache;
- the WAF engine's transformations, operators and libinjection port.

Each replacement has to show three things, continuously and not just once:

1. **Correct.** It does what the specification, or the code it replaced, does.
2. **Safe.** Hostile input can't crash the process, exhaust CPU or memory, or
   change a security decision.
3. **Fast.** It beats the code it replaced, on the portable path alone and at
   the CPU's best level.

This page describes the tools for each. Parts are still being built. They
are marked *in progress*.

## 1. Conformance suites

Specifications come with official test suites. They catch what our own
tests don't think of.

### Suites with their own variables

| Suite | Code under test | Variable | Where |
| --- | --- | --- | --- |
| JSON-Schema-Test-Suite, required and optional | JSON Schema validator | `WAFI_TEST_JSON_SCHEMA` | `crates/wafi-common/src/json_schema/mod.rs` |
| Unicode 18 data: IdnaTestV2, NormalizationTest, GraphemeBreakTest | IDNA, NFC, grapheme segmentation | `WAFI_TEST_UCD` | `crates/wafi-common/src/{idna,unicode}.rs`, `crates/wafi-guard/src/tokenizer/graphemes.rs` |
| PyTorch outputs of the model; Hugging Face tokenizer ids | the classifier and its tokenizer | `WAFI_TEST_GUARD_MODEL` | `crates/wafi-guard/tests/{reference,tokenizer}.rs` |
| libfuzzy (ssdeep) digests and scores, against 800 generated inputs | `wafi_common::ssdeep` (`@fuzzyHash`) | `WAFI_SSDEEP_REF` (built by `scripts/testdata/ssdeep-ref.sh`) | `crates/wafi-common/src/ssdeep.rs` |
| OWASP CRS regression corpus (5463 cases) | the WAF engine with CRS | — | `scripts/crs-conformance.sh` (in CI) |

### Suites fetched by one script

These are run by `crates/*/tests/ext_*.rs`, read from `WAFI_TEST_DATA`.
`scripts/testdata/fetch.sh` downloads each at a pinned commit or URL and
checks its SHA-256 before extracting. It is idempotent, so CI can cache the
directory.

| Suite | Code under test | Runner |
| --- | --- | --- |
| nst/JSONTestSuite | JSON reader | `wafi-core/tests/ext_jsontestsuite.rs` |
| ModSecurity v3.0.19 unit tests, secrules-language-tests | WAF transformations and operators | `wafi-modsec/tests/ext_modsec_unit.rs` |
| ModSecurity v3.0.19 and v3.0.14 regression tests | the WAF engine | `wafi-modsec/tests/ext_modsec_regression.rs` |
| libinjection test data | the libinjection port | `wafi-modsec/tests/ext_libinjection.rs` |
| NIST and RFC 1321 vectors | MD5, SHA-1 | `wafi-modsec/tests/ext_digests.rs` |
| tc39/test262 RegExp syntax | ECMA-262 regex checker | `wafi-common/tests/ext_test262_regexp.rs` |
| WPT `toascii.json`, RFC 3492 | IDNA, Punycode | `wafi-common/tests/ext_wpt_idna.rs` |
| WPT base64, percent-encoding, urlencoded parser | codecs | `wafi-common/tests/ext_wpt_codec.rs` |
| yaml/yaml-test-suite | YAML (a subset) | `wafi-common/tests/ext_yaml_test_suite.rs` |
| date and glob cases | httpdate, glob | `wafi-common/tests/ext_tools.rs` |
| MaxMind-DB test-data and bad-data | MMDB reader | `wafi-core/tests/ext_maxmind.rs` |
| safetensors header cases | safetensors reader | `wafi-guard/tests/ext_safetensors.rs` |

```bash
scripts/testdata/fetch.sh                      # every suite into ~/wafi-work/testdata
WAFI_TEST_DATA=~/wafi-work/testdata cargo test -p wafi-modsec --test 'ext_*' -- --nocapture
```

Each runner skips cleanly when its variable is unset, so a plain
`cargo test` is unaffected. The glob/httpdate and safetensors runners carry
their cases in the repository, so they always run. It prints passed, failed and unsupported counts,
with reasons.

Where only a subset is supported (YAML, some ModSecurity features), every
case is classed as one of:
- supported and passing;
- supported and failing (a bug);
- unsupported, which must give a clean error rather than wrong data.

### Redis tests

The Redis client tests need real servers: one plain, one with a password and
an ACL user, and one over TLS. Point them at the servers with:
- `WAFI_TEST_REDIS_URL`
- `WAFI_TEST_REDIS_AUTH_URL`
- `WAFI_TEST_REDIS_ACL_URL`
- `WAFI_TEST_REDIS_TLS_URL`, with `WAFI_TEST_REDIS_CA`
- `WAFI_TEST_REDIS_PASSWORD` (`wafi-gateway/tests/shared_state.rs`)

CI sets only `WAFI_TEST_REDIS_URL` today.

### Known bugs and deliberate deviations

Some runners carry a list of cases they expect to fail. For the ModSecurity
regression runner it is `crates/wafi-modsec/tests/data/ext_modsec_regression.known`.
Each entry has a reason:
- a reported bug, with its severity;
- or a deliberate deviation, with why.

The run stays green while those cases fail. A new failure fails the run. So
does a listed case that starts passing: the fix is noticed and the entry is
removed.

## 2. Differential tests against the replaced crates

`tools/compare/` is a separate Cargo workspace. It depends on our crates by
path and on the original crates, pinned at the versions replaced (the
workspace's `Cargo.lock` at `6c09ae0`). So the originals never return to the
main `Cargo.lock`.

- **Inputs:** each test feeds both implementations random and generated
  input, edited valid input, and edge cases.
- **Agreement:** results and errors must agree, apart from deliberate
  differences. Those are listed with their reasons in each test file's
  module documentation. A README collecting them is *in progress*.
- **SIMD levels:** tests of SIMD code run at every level the CPU has.

The benchmarks in `tools/compare/benches/` compare speed. *In progress:* more
tests and benchmarks per replacement.

```bash
cd tools/compare && cargo test --release
```

## 3. Fuzzing, limits and hostile input

*In progress:*
- **`fuzz/`:** cargo-fuzz targets for every parser and decoder that sees
  untrusted input, plus differential targets against the original crates.
  Each target checks that nothing panics and that limits hold.
- **Private parsers:** the RESP reply reader and the DNS answer parser are
  reached through `redis::read_replies` and `dns::parse_answer`. They exist
  only with the `test-hooks` feature of `wafi-core`, which production builds
  leave off.
- **Limits and security tests** in the crates' `tests/`:
  - every depth, size and count limit;
  - truncated, oversized and deeply nested input;
  - crafted offsets in MMDB and safetensors files;
  - DNS answer validation;
  - regex size limits for schema patterns;
  - a statistical constant-time check of `ct_eq`;
  - every SIMD kernel against the portable code.

### Recursion runs on a 2 MiB stack

tokio's worker threads have 2 MiB stacks, so recursion tests run on a thread
of that size, in release and in debug builds. A parser that recurses without
a bound aborts the whole process there.

A nesting of about 10,000 `(` did exactly that in the ECMA-262 regex checker
(fixed in `7fbdb3d`, now limited to 256 levels).

### Time must grow with input, not faster

A function that takes 10× longer for 10× the input is fine. One that takes
100× longer is a denial of service waiting for a long enough input.

The sweep times each function on input of 1 KB, 10 KB and 100 KB, and flags
any whose time grows more than about 15× per 10× of input. It covers the WAF
transformations, multipart, the URL and form decoders, the tokenizer, YAML
and glob.

Punycode decoding was quadratic: 3 s for a 50 KB label, reachable from a
request body (fixed in `d1df19a`). *In progress:* the sweep itself.

## 4. Oracles

Where a reference implementation exists, run it beside ours:

| Ours | Reference |
| --- | --- |
| classifier | PyTorch (`crates/wafi-guard/scripts/reference.py`) |
| tokenizer | Hugging Face tokenizers |
| libinjection port | the C libinjection built from its pinned release |
| WAF engine behaviour | ModSecurity v3 source, pinned with its tests |

A difference from the oracle is a bug in ours, a bug in theirs, or a
deliberate deviation. Each must be decided and written down.

## 5. Performance

The rules (the checklist in [performance tuning](performance-tuning.md)):

- **Two comparisons, reported as separate tables:**
  - **Portable vs portable:** our code with `WAFI_SIMD=portable` (or
    `WAFI_GUARD_ISA=portable`) against the original crate's portable path,
    e.g. `sha1` built with `force-soft`.
  - **Best vs best:** each side's fastest path on the CPU.
- **Alternate A and B within each round** and report medians.
- **Use load-independent measures on a shared machine:**
  - instruction counts from `valgrind --tool=callgrind`;
  - CPU time per operation.

  Run a null A/B (the same code on both sides) first, to see the noise.
- **Confirm on a quiet machine.** Results from the shared development
  machine are rechecked on a quiet Azure Spot VM before they count, and
  multi-threaded results in particular:

  ```bash
  scripts/bench/verify-vm.sh <vm> <size> <bench dir under ~/wafi-work> <command>
  ```

  It ships the working tree and the bench directory there through
  run-command and brings the results back to `~/wafi-work/verify/<vm>/`.

  Twice a result flipped on the quiet VM:
  - an LRU workload that had won on the busy machine lost (0.89×);
  - Redis `HSET` at 256 tasks did the same (0.93–0.96×).
- **Benchmarks of our own code** live in the repository, such as
  `crates/wafi-modsec/benches/`, with the harness in `benches/harness/`.
  Comparisons against the original crates live in `tools/compare/`.

## 6. CI

`.github/workflows/ci.yml` runs:
- the unit and integration tests;
- the CRS conformance script;
- the shared-state tests against a Redis service.

*In progress:*
- a job that runs `scripts/testdata/fetch.sh`, caches the data and runs the
  `ext_*` runners and the variable-gated suites, with a Redis that has AUTH,
  ACL and TLS;
- the `tools/compare` differential tests;
- a nightly, time-bounded fuzzing job;
- an instruction-count regression check on a few key benches.
