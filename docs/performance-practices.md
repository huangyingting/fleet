# Performance practices: what optimising WaFi taught

The rules this project optimises by, each with the measurement that taught
it. They come from replacing about thirty crates and from tuning the
gateway against nginx. The details are elsewhere:

- [performance-tuning.md](performance-tuning.md): the gateway's serving path
  lesson by lesson (TLS, syscalls, allocations, futures, thread per core,
  replacing hyper). Its §16 checklist is the network-side companion to this
  page.
- [testing.md](testing.md): how every gate runs.
- The issues indexed by #97: one per area. #84–#86 cover the classifier,
  kernels and tokenizer; #87 YAML/NFC/IDNA; #88 JSON Schema; #89 Redis; #90
  codecs/LRU/metrics; #91 the WAF; #92 measuring; #93 profiling; #94
  replacing crates; #95 the policy; #96 Azure CPUs; #98 precision. Final
  numbers are in #100.

## 1. Decide what to work on

1. **Profile with the feature on and off before choosing.** With the WAF off
   (#83) and on (#91), the gateway's profiles point at different work; the
   full CRS is 50–80% of the gateway's CPU with it on. The profile, not
   intuition, sets the order.
2. **Rank replacements twice: by packages that leave the tree, and by time
   on the request path.** Intuition picked `sha2`, `thiserror`, `arc-swap`
   and `indexmap` as easy wins for the supply chain; each removes 0
   packages, because hyper, rustls or wasmtime keep them (#94).
3. **Test real inputs, not only the suite.** JSON Schema passed its whole
   conformance suite while one real OpenAPI description took 49.5 s to
   compile (now 151 ms). A corpus of 13 public files found it in one run
   (#88).
4. **Look for whole steps done twice before slow steps.** Phase 1 of the
   WAF ran twice on every POST: about a quarter of a small form's WAF work
   (#91).

## 2. Measure so the number means something

The development machine is shared (8 cores, other builds running), and its
timings lie.

1. **Run a null A/B first.** Identical binaries differed by up to 13.5% in
   wall time there (#91). If a null A/B isn't flat, switch to a measure the
   load does not move:
   - **instructions** from callgrind (±0.1%, catches 4% changes): see
     `scripts/bench/callgrind-check.sh`;
   - **CPU time per operation** for concurrent work (#89).
2. **Instructions can mislead when an allocator is in the loop.** Measured
   by difference (n vs 2n iterations), the same benchmark moved by ±20%
   between runs because glibc's malloc took different paths
   (`malloc_consolidate`) as the heap's shape changed. For code that
   allocates, count separately:
   - the instructions of the code under test, without the allocator;
   - the **number of allocator calls**, which is exact.

   The ordered map that replaced indexmap looked 19% slower by total
   instructions in one run and 12% faster in the next. Split this way, its
   own code took 5.6k vs 7.7k instructions and it made 100 vs 104
   allocator calls: faster on both counts.

   Randomized hashing moves whole-program counts too: one WAF binary
   measured 1.603M, 1.605M and 1.612M instructions per request in three
   callgrind runs, because each process seeds its hash maps differently.
   A change of under 1% needs three runs per side, compared by mean and
   range; a single run can show a regression that isn't there.
3. **Alternate the sides within each round, report medians and ranges,
   conclude on ratios.** Keep three columns: the original, ours before, ours
   now (#92).
4. **Single-threaded and contended are separate results.** Every LRU design
   won one and lost the other until the per-thread recall table; a single
   `Mutex` was fastest at 1 thread and collapsed at 8 (#90).
5. **Confirm on a quiet VM of each CPU family** before claiming a result,
   above all contended ones. The LRU's 8-thread case was a 1.62× win on the
   busy machine and a 0.89× loss on a quiet one (#90). Use
   `scripts/bench/verify-vm.sh` and the families in
   [azure-vm-sizes.md](azure-vm-sizes.md).
6. **Use the shipping build profile and the real shapes.** Kernels tuned on
   large square products, in a scratch crate with default settings, or on
   cache-hot samples gave answers production never sees (#85).
7. **Time each input size separately.** Short and long inputs have
   different bottlenecks. f16 helped short classifier inputs and hurt
   553-token ones (#84). "1.8× faster" on a mixed corpus hid 0.6× on
   English (#86).
8. **Prove which binary you measured.** Tarballs keep mtimes and cargo
   reuses stale artifacts, so wipe the target directory for every A/B build
   and print a version (AGENTS.md §8).
9. **Make the harness fail loudly.** Check every load run's status codes
   before reading its profile, refuse a summary that parsed nothing, and
   give test servers their own ports (#93).

## 3. Find the cause before fixing

1. **When a reference wins without special instructions, find out why
   before changing anything.** Read its source (`~/.cargo/registry/src/`)
   and name the technique. "Use SIMD to cover it" is not an answer. The
   cases so far:

   | Reference | Why it won | Issue |
   | --- | --- | --- |
   | ICU4X (NFC, IDNA) | code-point tries and quick-check tables | #87 |
   | RustCrypto SHA-1, portable | a fully unrolled round, rolling schedule | #91 |
   | HF tokenizers | nothing of theirs: our hash-map trie, hashed per byte | #86 |
   | gemm, AVX-512 | k unrolled by 4; our panels only 4-byte aligned | #85 |
   | jsonschema, validate-only | specialised validators, no error bookkeeping | #88 |
   | foldhash | the length folded in by rotating a secret (1 cycle), one multiply up to 16 bytes | this page, §4 |
   | nginx, HTTP/1.1 | no per-request allocations, small state | performance-tuning.md §18–20 |

2. **"Level with the reference" needs a reason.** "The same instructions"
   (a single `fetch_add`) or "the same algorithm" (wyrand) are reasons.
   "Both are table-bound" was not: better scalar tables then made the
   portable Base64 path win by 1.02–1.25× (#90).
3. **Read the assembly when a kernel loses.** Four causes were visible only
   there: pointers spilled under LTO, accumulators forced to memory by
   `.skip()`, a scalar saturating cast, and a split-line load from a
   4-byte-aligned `Vec` (#85). For async code, disassemble the state
   machine: unboxed cold `.await`s made a 49 KB stack frame on every
   keep-alive request (performance-tuning.md §20).
4. **Check alignment before blaming a kernel.** Our own kernel brought
   nothing until its panels were 64-byte aligned. The same cause came back
   in attention a day later (#84, #85).
5. **Write hypotheses down first, and make them algorithmic.** Five of the
   WAF's seven were "do the same work once instead of hundreds of times"
   (#91).
6. **A slowdown in code nobody changed is a lead, not noise.** With LTO
   and one codegen unit, a change elsewhere can move inlining decisions:
   libinjection's `parse_word`, untouched, cost 735 more instructions per
   call after the WAF's variables batch. Diff instructions per function
   (callgrind, symbols on, paths normalised) and check the call counts
   match; if they do, the work is the same and the code generation moved.
   There the cause was a `contains()` over a 33-byte set for every input
   byte, whose speed depended on how it was inlined: a 256-entry table made
   it one load a byte and faster than before.

## 4. Fix: algorithm and data layout first

1. **The data structure is usually the answer.** The largest gains used no
   special instructions:
   - a double-array trie for the tokenizer (0.6× → 5–14×, #86);
   - compiling a schema once per document (49.5 s → 151 ms, #88);
   - quick-check tables for NFC (1.08–3.6× over ICU, #87);
   - a per-thread recall table for the LRU (#90);
   - a transformation cache in the WAF (#91).
2. **Do less work, not the same work faster:**
   - Skip what cannot change: text below the first character NFC can alter
     is copied as is (#87).
   - Keep the common case off the general path. Most WAF collections hold
     fewer than 9 entries, so the ordered map scans its stored hashes and
     builds an index table only past 8; a new key is placed by the probe
     that missed it, not a second probe.
   - Validate once. The WebSocket reader checks UTF-8 incrementally per
     frame and does not check the whole message again.
   - Read lazily. The form reader yields pairs as asked; the writer writes
     into the output with no intermediate pairs.
3. **Count allocations per operation, then remove them one by one:**
   59.4 → 5.78 per proxied request (performance-tuning.md §14, §18–19).
   `Cow` where the input usually needs no change (XML attribute values),
   capacity reserved where the final size is known, buffers reused.
4. **Cache what is derived and asked for repeatedly.** The X.509 subject
   string is built once at parse time; OIDs stay as bytes until someone
   asks for text.
5. **Keep linear what an attacker can make quadratic.** The XML reader's
   duplicate-attribute check scans up to 8 names and uses a set beyond
   that; the scan alone made a hostile body take 734 s, against 8.8 s now.
   Every parser gets a "grows linearly" test (`bodies_grow_linearly`).
6. **Revert what doesn't measure.** A fused attention kernel and packed
   keys were correct and plausible, and slower; they went (#84, #88).
7. **Revisit earlier decisions when the surroundings change.** Packed A was
   right until partial tiles stopped being copied, then wrong at every
   level (#85).
8. **A feature nobody uses must not cost the requests that do not use it.**
   Persistent collections and `%{rule.*}`, which CRS never touches, first
   added 1–3.5% per request: a larger transaction struct, a check on every
   setvar, a per-transaction `Arc` clone, bookkeeping before every rule.
   Moving the rare work into one `#[inline(never)]` function called only
   on a match, a byte compare for the common case (`tx`), borrowing instead
   of cloning, and recording state only where it is read brought the batch
   back below where it started.
9. **Watch what a hot closure captures.** Adding `ctl:` removals by
   message to the WAF cost 1–2% per request though no request used them.
   The cost had two parts:
   - The closure the resolver is handed for every target grew three
     captures, and moving it became a `memcpy` call per target.
   - A larger per-transaction struct shifted glibc's allocation paths.

   The fix:
   - Capture one reference and call an `#[inline(never)]` helper on the
     rare path.
   - Box the rarely used state.
   - Gate the checks on two flags set when a removal is applied.

   Measure the allocator's share apart: callgrind totals that exclude
   `malloc`/`free` separate the code's cost from the heap's state.
10. **Lay out an automaton for where it spends its time.** The WAF's
   multi-literal matcher (`wafi_common::multi_literal`) replaced
   aho-corasick at 1.5–2.2× its speed:
   - A full DFA with premultiplied state ids and the matching states
     numbered last, so a byte costs two loads and an add, and "did this
     byte end a string" is one comparison.
   - Its NFA (used past the memory budget) first lost to aho-corasick's by
     up to 1.85×, because it binary-searched sparse rows from the root
     down. Numbering states breadth first and giving the shallow ones,
     those that fit the budget, full DFA rows fixed it: a state's failure
     link is always shallower, so any breadth-first prefix is closed under
     failure and needs no failure walk. Most bytes of a value never leave
     those states.

## 5. CPU instructions second

1. **The portable path must win on its own.** Every SIMD path has a
   portable twin, forced with `WAFI_SIMD=portable`, tested against it, and
   compared against the reference's portable path in its own table (#95).
2. **Detect standard levels at run time, never vendors or models,** once
   (`OnceLock`): x86-64-v2/v3/v4 and extensions (VBMI, VNNI, SHA), Armv8
   NEON/SHA/dot/BF16/I8MM. SSE2 and NEON are baseline and need no
   dispatch (`crates/wafi-common/src/simd.rs`).
3. **A feature being present doesn't make it fastest.** zen4's AVX-512
   loses to its AVX2 on long classifier inputs; SVE2 on Cobalt is no wider
   than NEON. Choose per size by measurement (`crates/wafi-guard/src/cpu.rs`
   calibrates) (#85, #96).
4. **Every vector kernel has a break-even size.** Keep the plain code below
   it: Base64 decode under 32 characters, VBMI under 256 bytes (#90).
5. **Stop when the scan is no longer the cost.** AVX2 for YAML line finding
   would have gained under 2% (#87).
6. **Where instructions were the answer (after the algorithm):** SHA-NI for
   SHA-1, AVX2/AVX-512 VBMI for long Base64 (4–10×), AVX-512 VNNI for int8
   weights (1.4–1.6×), AMX/BFMMLA for bf16x3 (#95, #98).
7. **Keep `unsafe` narrow:** one `SAFETY`-commented call site per kernel in
   crates that otherwise deny it.

## 6. Replacing a crate: the procedure

A replacement is kept only if it is conformant, safe, and faster than the
crate it replaced in every measured case (AGENTS.md §2).

1. **Conformance:** the official suite where one exists (WHATWG URL,
   NormalizationTest, IdnaTestV2, JSONTestSuite, JSON-Schema-Test-Suite,
   yaml-test-suite, ModSecurity's regression and unit tests, the CRS
   corpus). Pin the data versions; tables generated from another Unicode
   release than the reference's give rare script-specific differences
   (#86).
2. **A differential test against the replaced crate** in `tools/compare`
   (its own workspace, so the old crates never return to the main lock
   file): random and mutated inputs, `COMPARE_SEED`, `COMPARE_SCALE`.
   Compare on what the caller observes (values, order, accept/refuse).
3. **Every difference is a decision.** Follow the original, or keep ours and
   write down why in `tools/compare/README.md`. The direction matters: ours
   accepting what the original refuses (in a security parser) is fixed;
   ours refusing what the original accepts is kept only with a reason (for
   the XML reader: libxml2, ModSecurity's parser, refuses it too).
4. **Check the oracle's configuration.** The reference tokenizer's file
   truncated at 512 tokens and produced 93 false "bugs". Printing where two
   outputs first diverge exposed it in one step (#86).
5. **Originals have bugs too.** The comparisons found a label-hash collision
   in prometheus and a vulnerable feature in maxminddb (#90, #94).
6. **A benchmark per case the caller uses**, in `tools/compare/benches`,
   portable and best, and a callgrind baseline for the important ones.
7. **Fuzz it** (`fuzz/`), fast path against slow path where there is one.
8. **Done means the original is gone from `cargo tree`** (a dev-dependency
   for building test inputs is fine).

## 7. Security and speed together

1. **Hash keys that come from requests with a keyed hash.** A fast unkeyed
   hash is fine only where the key set is ours (#90). `FastState` (keys
   drawn per thread, varied per map) costs one multiply per short key, as
   foldhash does.
2. **Suspiciously fast security code needs a second look.** `ct_eq` came out
   9–36× faster than `subtle`; it was accepted only after the assembly showed
   no data-dependent branch, and a test checks every single-byte difference
   (#90).
3. **Limits are part of the design, not an afterthought:** message and frame
   limits in the WebSocket reader, depth and size limits in every parser,
   bounded metadata in the tar reader. Each is tested.
4. **A cancel-safe read keeps its state outside the future.** A `select!`
   over a future holding partial I/O state lost Redis replies; a resumable
   parser over a buffer fixed the bug and was faster (#89).

## 8. Precision (the classifier)

1. **Judge a reduced precision by the verdicts it changes,** on a set built
   to change them (near-threshold texts), not by average error (#98).
2. **Emulate a numeric scheme in the existing code before writing kernels
   for it.** It took minutes, and settled which of seven schemes could ever
   be a default (#98).
3. **Keep a numeric oracle in the loop** (`scripts/reference.py` →
   `tests/reference.rs`), so every speed change is also an accuracy check
   (#84).

## 9. Keep the results reproducible

| What | Command | Compared against |
| --- | --- | --- |
| each replaced component | `cd tools/compare && cargo bench --bench <name>` | the replaced crate |
| instruction gate (CI) | `scripts/bench/callgrind-check.sh` | stored baseline |
| WAF engine | `cargo bench -p wafi-modsec` (`libmodsec-compare` feature) | libmodsecurity v3 |
| whole gateway | `scripts/bench/rig.sh up`, `scripts/bench/run.py proxies` | nginx, Caddy |
| profiles | `scripts/profile/profile.sh [scenario]` | before/after |

- Scripts go in the repository; results, profiles and test data in
  `~/wafi-work/`; `/tmp` holds build caches only.
- Write each finding up as it happens: an issue for a lesson (indexed by
  #97), a section here or in performance-tuning.md for a practice.
