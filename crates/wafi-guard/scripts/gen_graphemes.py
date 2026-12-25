#!/usr/bin/env python3
"""Generate src/tokenizer/grapheme_data.rs: the Unicode properties extended
grapheme clusters (UAX #29) are found with, packed one byte per code point
in a two-level table (a code point's block of 128, then its byte).

Usage (Unicode 18.0.0, the version of unicode-segmentation 1.14, which the
`tokenizers` library the models are published with splits text by):
    U=https://www.unicode.org/Public/18.0.0/ucd
    curl -fsSLO $U/auxiliary/GraphemeBreakProperty.txt
    curl -fsSLO $U/emoji/emoji-data.txt
    curl -fsSLO $U/DerivedCoreProperties.txt
    python3 -I scripts/gen_graphemes.py . > src/tokenizer/grapheme_data.rs

The output must be byte-identical to the committed file; CI does not run
this, so regenerate and diff when moving to another Unicode version.
"""
import hashlib
import os
import re
import sys

base = sys.argv[1]


def ranges(name, keep):
    raw = open(os.path.join(base, name), "rb").read()
    out = []
    for line in raw.decode("utf-8").splitlines():
        line = line.split("#", 1)[0].strip()
        if not line:
            continue
        fields = [f.strip() for f in line.split(";")]
        value = keep(fields)
        if value is None:
            continue
        lo, _, hi = fields[0].partition("..")
        out.append((int(lo, 16), int(hi or lo, 16), value))
    out.sort()
    # Merge adjacent ranges with the same value.
    merged = []
    for lo, hi, v in out:
        if merged and merged[-1][2] == v and merged[-1][1] + 1 == lo:
            merged[-1] = (merged[-1][0], hi, v)
        else:
            merged.append((lo, hi, v))
    return merged, hashlib.sha256(raw).hexdigest()


gcb, gcb_sha = ranges("GraphemeBreakProperty.txt", lambda f: f[1])
pict, pict_sha = ranges("emoji-data.txt", lambda f: "" if f[1] == "Extended_Pictographic" else None)
incb, incb_sha = ranges(
    "DerivedCoreProperties.txt",
    lambda f: f[2] if len(f) >= 3 and f[1] == "InCB" else None,
)

# The order of the Break and Incb enums in graphemes.rs.
BREAKS = ["Other", "CR", "LF", "Control", "Extend", "ZWJ", "Regional_Indicator",
          "Prepend", "SpacingMark", "L", "V", "T", "LV", "LVT"]
INCBS = ["None", "Consonant", "Extend", "Linker"]
BLOCK = 128
props = bytearray(0x110000)
for lo, hi, v in gcb:
    for c in range(lo, hi + 1):
        props[c] |= BREAKS.index(v)
for lo, hi, v in incb:
    for c in range(lo, hi + 1):
        props[c] |= INCBS.index(v) << 4
for lo, hi, _ in pict:
    for c in range(lo, hi + 1):
        props[c] |= 1 << 6
blocks, index = {}, []
for start in range(0, len(props), BLOCK):
    block = bytes(props[start:start + BLOCK])
    index.append(blocks.setdefault(block, len(blocks)))
assert len(blocks) <= 256


def byte_string(name, values, width=24):
    """A byte string static, `width` bytes a line (rustfmt leaves it)."""
    print(f"pub(super) static {name}: [u8; {len(values)}] = *b\"\\")
    for i in range(0, len(values), width):
        end = "\\" if i + width < len(values) else "\";"
        print("    " + "".join(f"\\x{v:02X}" for v in values[i:i + width]) + end)


header = open(os.path.join(base, "GraphemeBreakProperty.txt"), encoding="utf-8").readline()
version = re.search(r"-(\d+\.\d+\.\d+)\.txt", header).group(1)
print(f"// @generated from Unicode {version} by scripts/gen_graphemes.py. Do not edit by hand.")
print(f"// GraphemeBreakProperty.txt sha256 {gcb_sha}")
print(f"// emoji-data.txt sha256 {pict_sha}")
print(f"// DerivedCoreProperties.txt sha256 {incb_sha}")
print("//")
print("// Each code point's properties in a byte: Grapheme_Cluster_Break in bits")
print("// 0-3 and Indic_Conjunct_Break in bits 4-5 (in the order of the Break and")
print("// Incb enums), Extended_Pictographic in bit 6. PROPS holds the distinct")
print(f"// blocks of {BLOCK} code points; BLOCKS names each block's.")
print()
print(f"pub(super) const BLOCK: usize = {BLOCK};")
print()
byte_string("BLOCKS", index)
print()
byte_string("PROPS", [b for block in blocks for b in block])
