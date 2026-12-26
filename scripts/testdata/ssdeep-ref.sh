#!/usr/bin/env bash
# A reference for wafi_common::ssdeep: libfuzzy's fuzzy_hash_buf and
# fuzzy_compare (ssdeep, pinned commit, SHA-256 checked) behind a small
# program, built into $WAFI_TEST_DATA/ssdeep-ref (default
# ~/wafi-work/testdata). Then:
#
#   WAFI_SSDEEP_REF=~/wafi-work/testdata/ssdeep-ref/ssdeep-ref \
#     cargo test --release -p wafi-common --lib ssdeep
#
# Needs curl and a C compiler. libfuzzy is GPL-2.0: it is built here for
# testing only, never linked into the gateway.
set -euo pipefail
DATA=${WAFI_TEST_DATA:-$HOME/wafi-work/testdata}
OUT=$DATA/ssdeep-ref
COMMIT=5ae3e5363281eacfac6292aebe77ebb0bde18c6e
mkdir -p "$OUT/src"
cd "$OUT/src"
while read -r sum file; do
  [ -f "$file" ] || curl -sfL -o "$file" \
    "https://raw.githubusercontent.com/ssdeep-project/ssdeep/$COMMIT/$file"
  echo "$sum  $file" | sha256sum -c --quiet -
done <<'SUMS'
69e5b82cc657aa895a581fac6a00a2875607c9bd4dff91a9392d9b5e1eb11fc2 fuzzy.c
38471c0934a51ec487bd221e2500e54074c3e4cff52637d978e540feb632a9fb edit_dist.c
62c763cd83ca9600dd1ec78f971ecd8fe94c2bd7879199168ba5599e3e06b5d9 sum_table.h
d078cfc138737efabe53cfa4bb36cac18c83323b831bd2f978239d21e00b38f4 fuzzy.h
e0969235e5637c109e66ed320067b53f5155655f6574b489adccb3b096f2cbd3 edit_dist.h
SUMS
cat >main.c <<'C'
#include <stdio.h>
#include <string.h>
#include "fuzzy.h"
/* ssdeep-ref hash <file> | ssdeep-ref compare <a> <b> */
int main(int argc, char **argv) {
  if (argc == 3 && !strcmp(argv[1], "hash")) {
    FILE *f = fopen(argv[2], "rb");
    if (!f) return 2;
    static unsigned char buf[1 << 24];
    size_t n = fread(buf, 1, sizeof buf, f);
    fclose(f);
    char out[FUZZY_MAX_RESULT];
    if (fuzzy_hash_buf(buf, (uint32_t)n, out)) return 3;
    puts(out);
    return 0;
  }
  if (argc == 4 && !strcmp(argv[1], "compare")) {
    printf("%d\n", fuzzy_compare(argv[2], argv[3]));
    return 0;
  }
  return 1;
}
C
cc -O2 -I . -o ../ssdeep-ref main.c fuzzy.c edit_dist.c
echo "built $OUT/ssdeep-ref"
