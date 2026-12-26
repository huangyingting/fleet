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

2026-12-26, after the multi-literal matcher (`4a7178e`). µs per request, median of 5 rounds (range in brackets), one CPU. All three engines gave every expected verdict on every CPU.

**Intel Xeon Platinum 8370C (Ice Lake, D4s_v5)**

| request | wafi-modsec | libmodsecurity 3.0.19 | Coraza 3.9.0 | libmodsecurity ÷ ours | Coraza ÷ ours |
| --- | --- | --- | --- | --- | --- |
| GET | 105 (104–106) | 1,594 (1,590–1,597) | 1,887 (1,874–1,906) | 15.1× | 17.9× |
| form POST | 129 (128–131) | 1,591 (1,587–1,595) | 2,064 (2,012–2,103) | 12.3× | 16.0× |
| JSON | 99 (98–101) | 1,670 (1,668–1,673) | 2,057 (1,994–2,117) | 16.9× | 20.8× |
| JSON, 2 KB | 599 (597–603) | 8,038 (7,976–8,303) | 14,922 (14,753–15,618) | 13.4× | 24.9× |
| multipart | 138 (136–139) | 1,269 (1,265–1,294) | 1,805 (1,797–1,865) | 9.2× | 13.1× |
| SQL injection (blocked) | 110 (109–111) | 1,201 (1,198–1,210) | 1,385 (1,350–1,418) | 10.9× | 12.6× |
| XSS (blocked) | 123 (121–125) | 1,380 (1,379–1,383) | 1,643 (1,606–1,693) | 11.2× | 13.4× |

**AMD EPYC 9V74 (Zen 4, D4as_v6)**

| request | wafi-modsec | libmodsecurity 3.0.19 | Coraza 3.9.0 | libmodsecurity ÷ ours | Coraza ÷ ours |
| --- | --- | --- | --- | --- | --- |
| GET | 92 (91–93) | 1,263 (1,256–1,270) | 1,511 (1,478–1,527) | 13.7× | 16.4× |
| form POST | 112 (109–113) | 1,260 (1,245–1,263) | 1,705 (1,622–1,723) | 11.3× | 15.3× |
| JSON | 85 (84–86) | 1,317 (1,300–1,323) | 1,640 (1,632–1,661) | 15.5× | 19.3× |
| JSON, 2 KB | 440 (434–446) | 6,267 (6,227–6,327) | 12,344 (12,250–12,926) | 14.2× | 28.0× |
| multipart | 115 (113–115) | 997 (992–1,012) | 1,489 (1,455–1,519) | 8.7× | 13.0× |
| SQL injection (blocked) | 96 (95–96) | 950 (946–962) | 1,109 (1,102–1,127) | 9.9× | 11.6× |
| XSS (blocked) | 105 (104–106) | 1,104 (1,101–1,113) | 1,338 (1,298–1,366) | 10.5× | 12.7× |

**Azure Cobalt 100 (Arm Neoverse N2, D4ps_v6)**

| request | wafi-modsec | libmodsecurity 3.0.19 | Coraza 3.9.0 | libmodsecurity ÷ ours | Coraza ÷ ours |
| --- | --- | --- | --- | --- | --- |
| GET | 140 (139–142) | 1,537 (1,536–1,542) | 1,662 (1,656–1,682) | 11.0× | 11.9× |
| form POST | 175 (173–177) | 1,530 (1,528–1,536) | 1,852 (1,846–1,858) | 8.7× | 10.6× |
| JSON | 130 (129–133) | 1,613 (1,610–1,618) | 1,892 (1,883–1,895) | 12.4× | 14.6× |
| JSON, 2 KB | 553 (552–558) | 7,704 (7,694–7,748) | 13,428 (13,333–13,467) | 13.9× | 24.3× |
| multipart | 187 (186–188) | 1,223 (1,220–1,227) | 1,713 (1,666–1,729) | 6.5× | 9.2× |
| SQL injection (blocked) | 162 (159–163) | 1,171 (1,167–1,173) | 1,293 (1,246–1,316) | 7.2× | 8.0× |
| XSS (blocked) | 172 (170–173) | 1,346 (1,345–1,353) | 1,507 (1,469–1,552) | 7.8× | 8.8× |

Against the first Ice Lake run (before the matcher), the 2 KB JSON request went from 643 to 599 µs; the small requests did not move beyond the run-to-run range.

## Where the difference comes from

- **Coraza** spends about 40% of its time in Go's standard `regexp` (profile: `regexp.(*machine).add`, `step`, `tryBacktrack`). Its optional `coraza-wasilibs` plugin swaps in RE2 and would narrow the gap.
- **wafi-modsec** avoids work the other two repeat on every request:
  - the TX-only setup rules at the start of phase 1 run once, when the rules load, and their result is restored per request;
  - a rule whose targets a request lacks is skipped (target presence and width plans);
  - transformation chains are cached per value within a transaction;
  - literal prefilters run before regexes: the strings each rule's regex
    needs, for all the rules with one transformation chain, are found in
    one pass over a value by an in-house multi-literal DFA
    (`wafi_common::multi_literal`, about 2× aho-corasick on the CRS's
    groups), and a rule none of whose strings occur is passed over;
  - few allocations per transaction (#91).

  Each of these is gated on the CRS corpus (5463/5463) and the ModSecurity suites.

## Caveats

- Three CPU families: Intel Ice Lake, AMD Zen 4 and Arm Neoverse N2. The lead is smallest on Arm, where our per-request time is highest relative to the others; Zen 5, Emerald/Granite Rapids and Cobalt 200 are not measured yet (docs/azure-vm-sizes.md).
- Request phases only. Response inspection (phases 3 and 4) is not in this run.
- Paranoia level 1. Higher levels run more rules and regexes.
- Speed is not coverage. The engines differ in the ModSecurity features they implement (`scripts/waf-feature-inventory.py` lists them).

Results of each run are kept in `~/wafi-work/reports/waf-compare/`.
