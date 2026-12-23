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
commit it must pass an exact count (`EXPECTED_PASSES` in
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
| `CRS_CONFORMANCE_REPORT=1` makes the corpus test report without asserting the pinned count | Measure other CRS releases (`scripts/crs-conformance.sh <ref>`) |
