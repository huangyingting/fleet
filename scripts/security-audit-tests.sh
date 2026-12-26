#!/usr/bin/env bash
# Run all systematic security-invariant, adversarial-matrix, and wire-fuzz
# test suites across the WaFi workspace in one command.
#
# Usage:
#   ./scripts/security-audit-tests.sh
#   WAFI_TEST_DATA=~/wafi-work/testdata ./scripts/security-audit-tests.sh --with-ext
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

WITH_EXT=0
if [[ "${1:-}" == "--with-ext" ]]; then
    WITH_EXT=1
fi

echo "==> [1/9] wafi-common: tar/PAX, Unicode/IDNA, S3-FIFO LRU, YAML/regex/codecs invariants"
cargo test -p wafi-common --test security_invariants --test limits

echo "==> [2/9] wafi-auth: auth/strip_credentials differential, lockout, SSRF/config invariants"
cargo test -p wafi-auth --test security_invariants

echo "==> [3/9] wafi-modsec: chain symmetry, persistent TTL/overflow, RFC 9110 CT, transform fuzz, hostile bodies"
cargo test -p wafi-modsec --test security_invariants --test hostile_bodies --test persistent_collections

echo "==> [4/9] wafi-http: H1/H2 server+client smuggling, floods, wire fuzzing, router traversal, userinfo"
cargo test -p wafi-http --test h1_security --test h2_server_security --test h2_client --test router_security --test client

echo "==> [5/9] wafi-core: decompression/polyglot, CRS/CT agreement, SSRF, SQL lexer, X.509 fuzz, origin, parser limits"
cargo test -p wafi-core --test security_invariants --test dns_validation --test json_limits --test mmdb_crafted --test redis_limits --test schema_recursion --test operational_hardening

echo "==> [6/9] wafi-guard: crafted safetensors & tokenizer resource-bound invariants"
cargo test -p wafi-guard --test safetensors_crafted --test tokenizer_limits

echo "==> [7/9] wafi-llm: Unicode/SSE/schema/streaming/combinatorial cross-surface split discovery"
cargo test -p wafi-llm --test guard_invariants

echo "==> [8/9] wafi-wasm: WASM plugin sandbox isolation & resource limits"
cargo test -p wafi-wasm --test plugins

echo "==> [9/9] wafi-gateway: end-to-end edge, auth, CRS updater, LLM guard & security integration"
cargo test -p wafi-gateway --test security --test edge_security --test admin_auth --test upstream_auth --test crs_update --test llm_guard

if [[ "$WITH_EXT" == "1" ]]; then
    if [[ -z "${WAFI_TEST_DATA:-}" ]]; then
        echo "ERROR: --with-ext requires WAFI_TEST_DATA to point to fetched testdata (see scripts/testdata/fetch.sh)" >&2
        exit 1
    fi
    echo "==> [EXT 1/4] wafi-common external conformance (IDNA/WPT/YAML/Test262)"
    cargo test --release -p wafi-common --test 'ext_*'
    echo "==> [EXT 2/4] wafi-core external conformance (JSONTestSuite/MaxMind/protocols)"
    cargo test --release -p wafi-core --test 'ext_*'
    echo "==> [EXT 3/4] wafi-guard external conformance (safetensors)"
    cargo test --release -p wafi-guard --test 'ext_*'
    echo "==> [EXT 4/4] wafi-modsec upstream ModSecurity / libinjection / digest regression suites"
    cargo test --release -p wafi-modsec --test 'ext_*'
fi

echo "ALL SECURITY AUDIT TEST SUITES PASSED."
