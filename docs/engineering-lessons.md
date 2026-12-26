# Engineering lessons: security fixes, differential tests, shared branches

Lessons from WaFi's development that are not about speed (those are in
[performance-practices.md](performance-practices.md)). Each one comes from
something that went wrong or nearly did.

## 1. Security fixes

1. **A hardening change can lower detection.** Gate every WAF change on
   the CRS corpus (5463/5463), the ModSecurity regression and unit suites,
   and their `.known` ratchets, as for any other change. One round of
   parser hardening refused rule files ModSecurity v3 loads (a quoted value
   that unescapes to a lone quote; several rules sharing an id), and
   stopped flagging a malformed multipart separator. The unit tests passed;
   only the suites showed it.
2. **Strict for untrusted input, compatible for operator input.** The same
   check can be right in one place and wrong in another. Virtual patches
   arrive through the API, so they keep the strict checks (balanced quotes,
   one id); rule files are the operator's, and load as v3 loads them.
3. **The direction of a difference matters.** When ours and the reference
   disagree on an input:
   - ours accepting what the reference refuses, in a parser on the request
     path, is treated as a bug and fixed;
   - ours refusing what the reference accepts is kept only with a written
     reason (for the XML reader: libxml2, ModSecurity's own parser, refuses
     it too) and recorded in `tools/compare/README.md` or a `.known` file
     as a `deviation`.
4. **Match a media type by prefix, case-insensitively, the same way
   everywhere.** An exact match on `application/x-www-form-urlencoded` let
   `...; charset=utf-8` past a limit that the multipart check, which
   matched by prefix, applied. When one detector of a family is fixed,
   check the others (AGENTS.md §2, "fix the whole bug class").
5. **Anything an attacker sizes must grow linearly.** A duplicate-attribute
   check that compared each attribute with all before it made one hostile
   XML body take 734 s. Each parser has a test that doubles the input and
   checks the time roughly doubles (`bodies_grow_linearly`).
6. **Limits need tests at the boundary:** one byte under, at, and over,
   for frames, messages, entries, depth and totals.

## 2. Differential tests

1. **Compare what the caller observes:** values, order, accept or refuse,
   and where an error stops the input. Not internal structures.
2. **Make a mismatch readable.** Print the first divergence, with paths as
   text and data as length and digest. A dump of byte arrays hides the
   difference; printing where two tokenizers first diverged showed a
   93-case "bug" was the reference's own truncation setting (#86).
3. **The generator must not fail.** A generator that panics (an empty
   range after a random cut) looks like a failure of the code under test.
4. **Get past the outer checks.** Random mutations of a tar header nearly
   always break its checksum, so they never reach the parsing behind it.
   Fix the checksum up half the time, and lengths and counts likewise.
5. **Write each accepted difference into the test, with its reason.** For
   example, ours refuses GNU sparse tar entries, so the test cuts the
   reference's entries at the first sparse one. Nothing is filtered
   silently.
6. **Before calling it done, run other seeds and a larger scale**
   (`COMPARE_SEED`, `COMPARE_SCALE=10`). Several mismatches appeared only
   past the default count.
7. **Check the oracle's configuration** and pin its version (#86, #94).
8. **"It loads" is not "it is supported".** The feature inventory first
   reported all 21 `ctl:` options as supported, because any `ctl:` name
   loads; 11 do something. A claim of support needs a test that fails
   without the feature. The same goes for hand-computed expectations: a
   check digit worked out by hand was wrong, and the test caught the test.
9. **Pin the reference and follow it.** The conformance target is a
   release (ModSecurity v3.0.19, Coraza v3.9.0, CRS 4.32.0); both engines
   ship about monthly. Re-run the suites and the head-to-head on each new
   release rather than letting the pin age.

## 3. Several machines, one branch

1. **Fetch before starting and before committing.** Another machine pushes
   to `security/hardening` while this one works. Overlapping files are the
   norm, not the exception.
2. **Gate a snapshot, not the working tree.** A full gate run takes about
   an hour, and the tree keeps changing in that time. Make a worktree from
   `HEAD`, apply the change, run the gates there, commit there, rebase onto
   the fetched branch, and re-run the gates of the crates both sides
   touched before pushing (AGENTS.md §3).
3. **Keep units small enough to land.** A change that waits a day collides
   with a day of the other machine's work.
4. **Parallel agents on one 8-core machine were not faster.** Builds
   compete for the same cores and disk, and merging their edits cost more
   than it saved. Work sequentially, and parallelise only across machines
   or disjoint files.
5. **Clean up what you start.** Stale background wait loops piled up
   unnoticed, and debug builds filled the disk. Stop background jobs once
   their result is read, and keep one target directory per purpose.
6. **Two machines on one function lose each other's work.** The WAF's
   Content-Type handling was rewritten in four successive waves on one
   machine while the other fixed what each wave broke in the ModSecurity
   suite; each fix was rewritten away by the next wave. Give a module one
   owner at a time, and make the gate symmetric: a machine that cannot run
   a suite (no test data: `scripts/testdata/fetch.sh`) cannot see what it
   breaks. The suites belong in CI for the same reason.
7. **Decide the compatibility rule once.** Hardening and v3 compatibility
   pull apart. The rule applied: a loss of detection is never accepted; a
   deviation that fails closed (stricter than v3) is accepted when it is
   recorded in the `.known` ratchet with its reason. Undecided cases are
   listed for the owner (docs/waf-feature-parity.md), not settled
   silently.
8. **Tests must remove what they create.** About forty test files make
   directories under the system temp directory and do not all remove them,
   and 2,183 had piled up in `/tmp`. A test's scratch directory belongs to
   a guard that deletes it on drop, so it goes even when the test fails.
