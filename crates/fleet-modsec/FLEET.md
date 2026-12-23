# fleet-modsec

Fleet's own copy of the [zentinel-modsec](https://github.com/zentinelproxy/zentinel-modsec)
ModSecurity engine (0.20.0, Apache-2.0), so it can be fixed and extended in
step with new OWASP Core Rule Set releases. The gateway uses it through
`crates/fleet-gateway/src/waf.rs`.

## Working on it

```bash
cargo test -p fleet-modsec                            # unit and engine tests (~900)
scripts/crs-conformance.sh                            # CRS regression corpus, pinned commit
scripts/crs-conformance.sh v4.32.0                    # the corpus of another CRS release
```

The conformance suite runs every case of the CRS regression corpus
(`tests/regression`, ~5,000 cases) through the engine. Against the pinned
release it must pass an exact count (`EXPECTED_PASSES` in
`tests/crs_conformance.rs`): raise it with the fix that earns it, never lower
it without naming the rules that regressed. Against other releases the script
reports the count and the failing cases, which is where to start when a new
CRS release needs engine work; then check the release in the gateway with
`fleet-gateway waf update-crs --file ...` or the smoke test in
`crates/fleet-gateway/tests/crs_update.rs`.

## Changes from upstream 0.20.0

| Change | Why |
| --- | --- |
| Renamed to fleet-modsec / fleet_modsec | Distinguish it from the upstream crate |
| rustfmt with the workspace toolchain | CI formatting check |
| Corpus tests skip when neither `CRS_DIR` nor a local checkout exists; mandatory when `CRS_DIR` is set | `cargo test --workspace` works without the corpus; CI sets `CRS_DIR` |
| `CRS_CONFORMANCE_REPORT=1` makes the corpus test report without asserting the pinned count; `CRS_CONFORMANCE_LIST=1` lists every failing case | Measure other CRS releases (`scripts/crs-conformance.sh <ref>`) |
| `REQBODY_PROCESSOR` is set from Content-Type (MULTIPART, URLENCODED) when request headers are processed, and by `ctl:requestBodyProcessor` as soon as the action runs | As libmodsecurity v3; CRS 920400 tests it in phase 1 |
| `SecRequestBodyVariable Always\|Processor` (default `Always`); `ctl:forceRequestBodyVariable` honoured | `Processor` is ModSecurity v2's `REQUEST_BODY` (form bodies, or forced for unknown types), which CRS assumes; `REQBODY_PROCESSOR` is then empty rather than absent without a processor, so CRS 901340 can force it |
| `SecJsonArgNames V3\|V2` (default `V3`) | `V2` names JSON arguments as ModSecurity v2 (`a.b`, `list.list`), which CRS assumes |

## Conformance

`scripts/crs-conformance.sh` pins CRS **v4.32.0**: all 5463 corpus stages the
engine can be judged on pass, none are skipped, and 21 stages that only check
an HTTP status set by the web server (Apache's 400 for a malformed request)
are counted separately. The harness reproduces the reference setup: go-ftw's
request building, Apache's framing and header merging, the albedo backend for
response rules, the regression plugins, the logging phase, v2 body semantics
and v2-format log lines for `match_regex`. The gateway runs the engine with
the same body semantics (`deploy/gateway/waf/fleet-engine.conf`).
