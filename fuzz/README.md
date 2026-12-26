# fuzz: libFuzzer targets for what WaFi reads from outside

This directory has one target per parser or decoder that sees untrusted input,
and differential targets against the crates WaFi replaced. It is a cargo-fuzz
workspace of its own (excluded from the main one), built with
AddressSanitizer, debug assertions and overflow checks.

```sh
cargo install cargo-fuzz             # once; targets need a nightly toolchain
fuzz/run.sh 60                       # every target, a minute each
fuzz/run.sh 600 yaml json_schema     # some, longer
JOBS=8 fuzz/run.sh 3600              # 8 processes per target, on a VM
cargo +nightly fuzz run yaml fuzz/corpus/yaml fuzz/seeds/yaml   # one, by hand
```

- **Seeds** are in `seeds/<target>` (small, kept in the repository).
  Differential targets use the seeds of the target they compare (`diff_yaml`
  uses `seeds/yaml`).
- **Corpora** grow in `corpus/<target>` (not kept).
- **Crashes, hangs** (over 10 s) and runs out of memory (4 GiB) land in
  `artifacts/<target>/`. To reproduce one:
  `cargo +nightly fuzz run <target> artifacts/<target>/<file>`.
- **CI** runs every target nightly (`.github/workflows/nightly.yml`).

## Targets

Every target asserts that nothing panics (and, through libFuzzer's limits, that
nothing hangs or exhausts memory). Each also checks:

| target | what it reads | also checks |
| --- | --- | --- |
| `resp` | Redis RESP2 replies, through the connection's reader (`redis::read_replies`, `--features test-hooks`), in fuzz-chosen read sizes | nesting within the limit; replies written again the shortest way are no longer and read back the same |
| `dns` | DNS answers (`dns::parse_answer`), asked the question they hold | names end in their dot, within the bound; TXT no longer than the message |
| `mmdb` | MaxMind DB files (`security::Geo`): lookups and network listings | country codes upper case; no runaway listing |
| `yaml` | YAML (`yaml::to_json`) | nesting ≤ 128, ≤ 1M values with aliases expanded; the JSON of what it read reads back the same |
| `json` | JSON request bodies (`json_schema::Value::parse_bytes`) | nesting ≤ 128; written again, reads back the same |
| `json_schema` | a schema (compiled) and an instance (validated), split at a 0xff byte | `is_valid` agrees with the errors; error limit kept; bytes and value give the same errors |
| `safetensors` | safetensors files (`safetensors::Tensors::parse`) | each tensor's bytes match its shape and type; together they are the data, exactly |
| `tokenizer` | prompts (`tokenizer::Tokenizer`, on `data/tokenizer-mini.json`: the model's tokenizer.json, vocabulary cut to 3000) | ids within the vocabulary |
| `idna` | domain names: UTS #46 ToASCII/ToUnicode, IDNA2008 host names, Punycode | ToASCII gives ASCII within DNS lengths and is idempotent; Punycode round trip |
| `codecs` | hex, Base64 (both alphabets), percent-encoding, forms; also run at `WAFI_SIMD=portable` | round trips both ways (the decoders are strict); percent-decoding never grows; form values read back |
| `httpdate` | HTTP dates (three forms) | a date read, written, reads back the same |
| `ecma_regex` | ECMA-262 patterns (`format: regex` on request strings) | no stack overflow; `is_valid` agrees with `check` |
| `glob` | glob patterns and names, split at NUL | an escaped name matches itself |
| `html_entities` | `t:htmlEntityDecode` | `leaves_unchanged` keeps its promise |
| `waf_transformations` | chains of the WAF's transformations (chosen by the first bytes) on a value | each keeps its `leaves_unchanged` promise; the pipeline gives what they give one after another |
| `multi_literal` | string sets and a text (NUL-separated; the first byte picks case folding and DFA, NFA or a hybrid) | all strings found and the first one found are what a naive search finds |
| `waf_request` | whole requests (request line, headers, body) through the gateway's rules (OWASP CRS, `third_party/coreruleset`, the gateway's tuning) | an intervention's status is a status |
| `diff_codecs` | against hex, base64, percent-encoding, form_urlencoded | |
| `diff_json` | against serde_json | |
| `diff_yaml` | against serde_yaml | |
| `diff_idna` | against idna (UTS #46, Punycode) | |
| `diff_nfc` | against icu_normalizer and unicode-normalization | |
| `diff_httpdate` | against httpdate | |
| `diff_tokenizer` | against tokenizers, on `data/tokenizer-mini.json` | |

The differential targets use the comparisons of `tools/compare`'s tests
(`tools/compare/src/diff`). The deliberate differences are listed there and in
`tools/compare/README.md`. Inputs that hit them pass.
