# The WAF against libmodsecurity and Coraza

How wafi-modsec compares with the two other ModSecurity-compatible engines:
libmodsecurity v3 (C++, the reference implementation) and Coraza v3 (Go).
Same rules, same requests, each engine through its own API.

## Method

`scripts/bench/waf-compare/run.sh` on a quiet Azure Spot VM:

```bash
scripts/bench/verify-vm.sh wafcmp Standard_D4s_v5 waf-compare \
  "/root/Fleet/scripts/bench/waf-compare/run.sh 5"
scripts/bench/verify-vm.sh delete wafcmp
```

- **Engines:**
  - libmodsecurity 3.0.19, built from the release tarball (SHA-256 checked) with PCRE2 and its JIT;
  - Coraza 3.9.0, default build (Go's `regexp`; the optional `coraza-wasilibs` regex plugin not used);
  - wafi-modsec from the working tree, built fresh on the VM.
- **Rules:** `waf.conf.in`, identical for all three:
  - the engine settings of ModSecurity's `modsecurity.conf-recommended` that matter for a request (bodies on, the XML/JSON body processor rules, audit log off);
  - then the shipped OWASP CRS (`third_party/coreruleset`), paranoia level 1.
- **Requests:** `fixtures.json`: a browser GET with cookies, a form POST, a small and a 2 KB JSON POST, a multipart upload, a SQL injection and an XSS attempt.
- **Lifecycle per request:** connection, URI, headers, phases 1 and 2, logging. Each harness first checks every fixture's verdict (pass, or 403) and the report flags a mismatch.
- **Timing:** one CPU (`taskset`), warm-up, then repeated requests. Five rounds with the order of the engines rotated; the median and range per request.

## Results

Intel Xeon Platinum 8370C (Ice Lake, D4s_v5), 2026-12-26. µs per request, median of 5 rounds (range in brackets). All three engines gave every expected verdict.

| request | wafi-modsec | libmodsecurity 3.0.19 | Coraza 3.9.0 | libmodsecurity ÷ ours | Coraza ÷ ours |
| --- | --- | --- | --- | --- | --- |
| GET | 105 (105–107) | 1,565 (1,561–1,568) | 1,820 (1,794–1,846) | 14.8× | 17.3× |
| form POST | 129 (128–129) | 1,561 (1,560–1,565) | 2,015 (1,961–2,035) | 12.1× | 15.7× |
| JSON | 99 (99–101) | 1,642 (1,638–1,647) | 1,965 (1,949–2,001) | 16.6× | 19.8× |
| JSON, 2 KB | 643 (641–644) | 7,782 (7,773–7,808) | 14,425 (14,304–14,852) | 12.1× | 22.4× |
| multipart | 137 (135–138) | 1,241 (1,237–1,245) | 1,763 (1,732–1,810) | 9.1× | 12.9× |
| SQL injection (blocked) | 110 (109–112) | 1,173 (1,172–1,180) | 1,368 (1,331–1,369) | 10.7× | 12.4× |
| XSS (blocked) | 121 (120–122) | 1,351 (1,350–1,358) | 1,633 (1,588–1,642) | 11.2× | 13.5× |

## Where the difference comes from

- **Coraza** spends about 40% of its time in Go's standard `regexp` (profile: `regexp.(*machine).add`, `step`, `tryBacktrack`). Its optional `coraza-wasilibs` plugin swaps in RE2 and would narrow the gap.
- **wafi-modsec** avoids work the other two repeat on every request:
  - the TX-only setup rules at the start of phase 1 run once, when the rules load, and their result is restored per request;
  - a rule whose targets a request lacks is skipped (target presence and width plans);
  - transformation chains are cached per value within a transaction;
  - literal prefilters run before regexes;
  - few allocations per transaction (#91).

  Each of these is gated on the CRS corpus (5463/5463) and the ModSecurity suites.

## Caveats

- One CPU family so far. AMD (Dasv5/v6) and Arm (Dpsv5/v6) runs are to follow (docs/azure-vm-sizes.md).
- Request phases only. Response inspection (phases 3 and 4) is not in this run.
- Paranoia level 1. Higher levels run more rules and regexes.
- Speed is not coverage. The engines differ in the ModSecurity features they implement (`scripts/waf-feature-inventory.py` lists them).

Results of each run are kept in `~/wafi-work/reports/waf-compare/`.
