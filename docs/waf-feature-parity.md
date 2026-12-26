# WAF engine: feature parity with ModSecurity v3 and Coraza

What wafi-modsec supports of the SecLang features that ModSecurity v3.0.19
(libmodsecurity, the reference) and Coraza v3.9.0 implement, what is
missing, and what differs on purpose. Status as of 2026-12-26 (`a941ccc`);
the work is tracked in #109, one issue per gap below.
Speed against the two is in [waf-comparison.md](waf-comparison.md).

## How it is measured

- **`scripts/waf-feature-inventory.py`** collects every name the two
  engines know: directives, operators, actions, `ctl:` options,
  transformations and variables. It reads them from v3's scanner and
  Coraza's registries, then asks this engine what it makes of each
  (`crates/wafi-modsec/examples/feature_probe.rs`). The full table goes to
  `~/wafi-work/reports/waf-features.tsv`.
- **The ModSecurity v3.0.19 regression and unit suites, and the CRS
  corpus** (docs/testing.md) check behaviour. Every remaining failure is
  listed with a reason in `crates/wafi-modsec/tests/data/*.known`.

| kind | supported | accepted, no effect | not known |
| --- | --- | --- | --- |
| transformations | 38 | 0 | 0 |
| variables | 118 | 2 (GEO, FILES_TMPNAMES) | 1 (FILES_TMP_CONTENT) |
| operators | 36 (+8 that need a file, a dataset or a valid argument) | 0 | 0 |
| actions | 42 | 0 | 6 (v3 does not run them either) |
| `ctl:` options | 18 | 3 (`debugLogLevel`, Coraza's hash options) | 0 |
| directives | 22 (+11 the probe gave a bad argument) | 55 | 0 |

Suites:
- **ModSecurity v3.0.19 regression:** 885 cases pass, 561 pass in part, 127 are known failures (mostly deviations and log-text differences, below), and 163 are unsupported.
- **ModSecurity unit tests:** 4,508 pass.
- **CRS corpus:** 5463/5463.

## Done recently

| Feature | Commit |
| --- | --- |
| SecArgumentSeparator, FULL_REQUEST(_LENGTH), header blanks trimmed, quoted `maturity`/`accuracy` | `136f589` |
| HIGHEST_SEVERITY, RULE and `%{rule.*}`, ENV + `setenv`, REMOTE_USER, URLENCODED_ERROR, STATUS(_LINE), RESPONSE_PROTOCOL, RESPONSE_CONTENT_LENGTH, MODSEC_BUILD, MSC_PCRE_ERROR | `be0bc3b` |
| `@rxGlobal`, `@verifySVNR`, `%{COLLECTION:key}` macros | `be0bc3b` |
| Persistent collections: IP, SESSION, USER, GLOBAL, RESOURCE; `initcol`, `setsid`, `setuid`, `setrsc`, `expirevar`; SESSIONID, USERID, WEBAPPID; SecWebAppId, SecCollectionTimeout | `a941ccc` |
| Coraza's `SecDataset` with `@pmFromDataset` and `@ipMatchFromDataset`; `@validateNid`; `@restpath` with ARGS_PATH (also in ARGS, ARGS_NAMES, ARGS_COMBINED_SIZE); blanks around an action's value (`id: 2`) as Coraza reads them | `befc4d2` |
| Coraza's ARGUMENTS_LIMIT_REACHED, URI_PARSE_ERROR and REQUEST_XML | `a5b946d` |
| Coraza's `ctl:ruleRemoveByMsg`, `ctl:ruleRemoveTargetByMsg`, `ctl:requestBodyLimit`, `ctl:responseBodyAccess`, `ctl:responseBodyLimit`, `ctl:forceResponseBodyVariable`; key regexes in `ctl:` target removals; target removals that reach a chain's links | `ed3be41` |
| `@geoLookup`, GEO, SecGeoLookupDb (MaxMind DB); `@rbl`, SecHttpBlKey; the MaxMind reader moved to `wafi_common::mmdb` | `f3b6d03` |
| Uploads on disk: SecUploadDir, SecUploadKeepFiles, SecTmpSaveUploadedFiles, SecUploadFileLimit, SecUploadFileMode, FILES_TMPNAMES, FILES_TMP_CONTENT, MULTIPART_FILE_LIMIT_EXCEEDED; `@inspectFile` | `863efb3` |
| A key selector matches regardless of case (v3; it matched exactly); PCRE's octal escapes; cookie values kept as sent (v3); response header values trimmed as request ones | `44b5c61` |
| Arguments and cookies found under their PHP names; `@pm` phrases that are not ASCII also in lower case; `lowercase`/`uppercase` change `A-Z`/`a-z` only and `removeWhitespace` drops v3's bytes (0xA0, 0xC2); `normalizePathWin` drops directory streams; `skipAfter` to a rule id; a `,` separates rule targets as v3's scanner reads it (`ARGS:a,ARGS:b` was one key) | `4b72d51` |
| A cookie pair without `=` is also a value | `09d10b0` |
| Coraza's `@validateSchema` with a JSON Schema; the JSON Schema validator moved to `wafi_common::json_schema` | `0c32eed` |
| `@fuzzyHash` (ssdeep, in-house) | this change |
| Coraza's response body processor (`ctl:responseBodyProcessor=JSON` fills RESPONSE_ARGS; XML, as Coraza's, reads nothing into RESPONSE_XML), RES_BODY_PROCESSOR, RES_BODY_ERROR(_MSG), RES_BODY_PROCESSOR_ERROR(_MSG), SecResponseBodyJsonDepthLimit; SecIgnoreRuleCompilationErrors (a faulty rule is left out with its whole chain); the JSON variable (empty, as Coraza's) | this change |

## Missing

Ordered by what to do first. "Both" means v3 and Coraza implement it.

### 1. Coraza's extensions (#101)

Done but for `ctl:debugLogLevel`, which comes with the debug log (#105).
Coraza's own engine tests (`testing/engine`, 165 profiles) run locally
against this engine; their differences are the deviations below and the
other gaps of this list.

### 2. GEO and `@geoLookup`, `@rbl` (#102)

Done: `@geoLookup` with SecGeoLookupDb (a MaxMind DB, read by
`wafi_common::mmdb`) fills GEO as v3 does from one; `@rbl` with
SecHttpBlKey asks the resolver the host gives the engine
(`ModSecurity::with_dns_resolver`; `SystemResolver` blocks as v3 does, the
gateway's `RblCache` never waits on DNS). Not done: v3's legacy GeoIP
(`.dat`) databases, a format MaxMind retired.

### 3. File uploads (both) (#103)

Done: with SecUploadKeepFiles On or SecTmpSaveUploadedFiles On, file parts
go to SecUploadDir under names of the engine's own (created new, mode
SecUploadFileMode), up to SecUploadFileLimit (MULTIPART_FILE_LIMIT_EXCEEDED
and REQBODY_ERROR past it), and are removed with the transaction unless
kept; FILES_TMPNAMES and FILES_TMP_CONTENT name them. `@inspectFile` runs a
program as v3 does (output starting with 1 approves the value; anything
else, none, a NUL byte in the value, or a program that cannot run is a
match), killed after 10 s, 4 KiB of its output read. Not done: Lua
approvers (`.lua` is refused at load, as all Lua). SecTmpDir is accepted
and unused (v3 uses it only for its own temporary files).

### 4. Validation and fuzzy hashing (#104)

- **`@validateSchema`:** Coraza's JSON Schema form is done: a `.json` operand is a schema file, compiled at load by `wafi_common::json_schema` (drafts 4 to 2020-12, `$ref`s to files, none fetched); a value that is not JSON, repeats a member name, or violates the schema matches. v3's form, an XML Schema (`.xsd`), is not implemented (the operator does not match).
- **`@validateDTD`:** v3 only; not implemented. It, v3's XML Schema `@validateSchema`, `@validateHash`, `@gsbLookup` and `@rsub` never match, and say so in a warning when the rules load.
- **`@fuzzyHash`:** done, as v3 (`<file of ssdeep digests> <threshold>`): the value's digest (`wafi_common::ssdeep`, written from the algorithm and checked against libfuzzy digest for digest and score for score, `scripts/testdata/ssdeep-ref.sh`) scores at least the threshold against one of the file's.
- **SecXmlExternalEntity:** not planned. This engine never fetches external entities, and that stays so.

### 5. ModSecurity audit and debug logs (both) (#105)

- **Missing:** SecAuditEngine, SecAuditLog(2), SecAuditLogParts, SecAuditLogType, SecAuditLogFormat, SecAuditLogStorageDir, SecAuditLogRelevantStatus, SecAuditLogDirMode, SecAuditLogFileMode and SecAuditLogPrefix; SecDebugLog and SecDebugLogLevel; `ctl:debugLogLevel`.
- **Today:** these are accepted and ignored. The gateway writes its own audit log instead.
- **Plan:** ModSecurity's JSON and native formats, serial and concurrent, as an output, so tools that read ModSecurity audit logs work.

### 6. PCRE-only regular expressions (v3) (#106)

- **What's refused:** look-around, backreferences, `\K`, atomic groups and possessive quantifiers. Our regexes are linear-time (RE2 syntax, as CRS 4 is written), so a rule using these is refused at load. MSC_PCRE_LIMITS_EXCEEDED never fires, because there is no match limit to reach.
- **Plan:** a bounded backtracking matcher used only for patterns that need it, with a step limit that sets MSC_PCRE_LIMITS_EXCEEDED as PCRE's match limit does. Linear-time matching stays the default.

### 7. Configuration errors and remaining v3.0.19 suite gaps (#107)

| Gap | Suite cases |
| --- | --- |
| Directives v3 refuses at load ("not yet supported"), which this engine accepts and ignores: SecConnEngine, SecHash\*, SecGsbLookupDb, SecGuardianLog, SecContentInjection, SecStream\*BodyInspection, SecRuleInheritance, SecRulePerfTime, SecSensorId, SecServerSignature, SecCacheTransformations, SecChrootDir, SecCookieV0Separator, SecStatusEngine, SecInterceptOnError, SecConn\*StateLimit, SecDisableBackendCompression | part of 14 |
| Other configuration errors v3 reports | rest of 14 |
| Multipart strictness flags (Content-Disposition syntax, quoting, boundaries, charsets) | 8 |
| XML into ARGS (`SecParseXmlIntoArgs`): attributes, namespace declarations, mixed text, SecArgumentsLimit | 9 |
| Response bodies: default SecResponseBodyLimit (512 KiB) and its action, buffering with access or MIME types off | 5 |
| JSON depth directive, empty XML, nested Include paths, non-UTF-8 phrase files, XPath | 5 |
| SecArgumentsLimit / NoFilesLimit for multipart fields, JSON and part headers | 1 |

### 8. Not planned without a need

- **`exec` / SecRuleScript (Lua):** v3 runs Lua; Coraza accepts and ignores it. It would need an embedded interpreter on the request path; WASM plugins (`wafi-wasm`) cover custom logic.
- **SecRemoteRules:** v3 fetches rules over HTTPS at load; Coraza refuses it. The gateway's CRS updater fetches and verifies rule sets instead.
- **SecDataDir:** v3's on-disk (LMDB) collections. Collections are in memory per process today; a store shared across gateway processes or hosts (Redis, which the gateway already speaks) is the useful next step.
- **Not implemented by either engine:** `sanitiseArg` / `sanitiseMatched` / `sanitiseMatchedBytes` / `sanitiseRequestHeader` / `sanitiseResponseHeader`, `append`, `prepend`, `proxy`, `pause`, `deprecatevar`, `@validateHash`, `@gsbLookup` and `@rsub`. v3 marks them "not yet supported" and Coraza lacks them.

## Different on purpose

Each is in the `.known` ratchets with its reason.

| This engine | v3 / Coraza | Why |
| --- | --- | --- |
| Linear-time regexes; no PCRE match limit | PCRE with limits (v3), RE2 (Coraza) | no regex denial of service |
| ENV holds only what `setenv` set | v3 exposes the process environment | it holds the gateway's secrets |
| `block` with no SecDefaultAction denies | both let it pass | a rule that says block should block (the owner's decision, 2026-12-26) |
| Reading a whole persistent collection reads this transaction's record | v3 lists every record in the store | one client must not read another's |
| A setvar on a collection no rule named does nothing | v3 writes to one record every request shares | as ModSecurity v2 |
| Collections are bounded: 100,000 records, timeout, 256 variables of 64 KiB | v3's in-memory store is unbounded | keys come from requests |
| A malformed response Content-Type has its body inspected | v3 skips it | fails closed |
| A lone `%` in an action's text is kept | v3's scanner drops it | a lexer quirk |
| `drop` reports 444 | v3 reports 403 | nginx's close-the-connection status |
| A quoted string a rule file never closes is refused | v3 reads to the end of the file | a silent half-rule is worse |
| Exclusions match argument keys exactly | v3 ignores case | never widens past what was written |
| A negated `@rx` reads `^` and `$` as the start and end of the whole value (unless the pattern writes `(?m)`) | v3 compiles every `@rx` multi-line | an allowlist (`!@rx ^[0-9]+$`) would pass `12\nattack` on its clean first line (as Coraza) |
| A key selector also folds Unicode case (`ARGS:is_admin` takes `iſ_admin`) | v3 folds ASCII case only | a backend comparing names that way reads it as `is_admin` (as Coraza) |
| A multipart field sent quoted-printable or base64 is inspected decoded as well as raw | v3 inspects the raw value | a backend that decodes it reads the decoded one (as Coraza) |
| Urlencoded body arguments over SecArgumentsLimit are a body error (REQBODY_ERROR) | v3 drops them unreported; Coraza as here | they would go uninspected |
| SecArgumentsLimit counts the query's and the body's arguments together | Coraza counts each source apart | as v3; a long query leaves less room for the body, which then errs |
| `@inspectFile` kills a program after 10 s (a match) | v3 waits for it | a request is not held forever |
| A raw `#` ends the request target (URI_PARSE_ERROR is set) | Coraza keeps the query after it | rules written for v3 match the values without it; a rule can reject on the flag |
| REQBODY_PROCESSOR_ERROR is REQBODY_ERROR | Coraza leaves it 0 for arguments over the limit | a rule blocking on it keeps blocking |
| A `ctl:ruleEngine=On` after `Off` turns the engine back on | Coraza keeps it off for the transaction | the rules after it still run |
| A body with no Content-Type has no REQBODY_PROCESSOR | Coraza names it URLENCODED | as v3 |
| `@geoLookup` without a database, or for an address it lacks, does not match | Coraza's always matches and fills nothing | as v3 |
| A key or regex selector on ARGS, ARGS_GET, ARGS_POST (a form, not JSON or XML), REQUEST_COOKIES or the FILES collections also finds what was sent under a name PHP files under it (`user.id`, ` user id`, `user[id` are `user_id`); the `*_NAMES` lists hold both names | v3 knows the name as sent | a PHP backend reads `$_GET['user_id']` (as Coraza, which does not do it for cookies) |
| A cookie pair without `=` is also a value (under an empty name), besides a name with an empty value | v3 keeps the name only | some backends read `{{payload}}` in `a=1; {{payload}}` as a value (as Coraza) |
| `@pm` also looks for a phrase that is not ASCII in lower case (`Админ`, `админ`) | v3 folds ASCII case only | as Coraza |
| `removeWhitespace` also drops the Unicode spaces of three bytes (U+2000 to U+200A, U+3000 and others) | v3 drops `isspace`, 0xA0 and 0xC2 bytes | as Coraza; both v3's bytes and these go |
| `normalizePathWin` drops a directory stream (`::$INDEX_ALLOCATION`, `:$I30:$INDEX_ALLOCATION`) from a segment a separator follows | v3 keeps it | Windows opens the directory: `.ssh::$INDEX_ALLOCATION\id_rsa` is `.ssh/id_rsa` (as Coraza; its other Windows rewrites, trailing dots and streams on the last segment, would hide `wp-config.` from CRS's file lists, so they are left out) |
| `removeComments` ends a `/*` or `<!--` comment at either `*/` or `-->` | Coraza ends each only at its own | as v3: either way hides something, and v3's way hides nothing v3 sees |
| `skipAfter` naming a rule id, not a marker, resumes after that rule (and its chain; where it would be in another phase, or was if removed at load) | v3 skips the rest of the phase | as Coraza; it runs more rules, never fewer |
| A number beyond 64 bits saturates in `@gt`, `@eq` and the others | Coraza compares it exactly | as v3 (`atoll`) |
| In the gateway, `@rbl` answers "not listed" for a name until its DNS answer arrives (asked in the background, at most 256 at once, kept for its TTL) | v3 waits on DNS in the request | a request never waits on DNS |

## Regenerating

```bash
python3 -I scripts/waf-feature-inventory.py          # gaps table; full TSV in ~/wafi-work/reports
WAFI_TEST_DATA=~/wafi-work/testdata cargo test --release -p wafi-modsec --test 'ext_*' -- --nocapture
scripts/crs-conformance.sh
```
