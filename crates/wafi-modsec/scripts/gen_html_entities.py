#!/usr/bin/env python3
"""Generate src/transformations/html_entities.rs: the HTML named character
references that end in `;`, from the WHATWG list, sorted for binary search.

Usage:
    curl -fsSLO https://html.spec.whatwg.org/entities.json
    python3 -I scripts/gen_html_entities.py entities.json > src/transformations/html_entities.rs

The output must be byte-identical to the committed file; CI does not run this,
so regenerate and diff when the list changes (it rarely does).
"""
import hashlib
import json
import sys

raw = open(sys.argv[1], "rb").read()
entities = json.loads(raw)
names = sorted(
    (name[1:-1].encode("ascii"), entry["characters"])
    for name, entry in entities.items()
    if name.startswith("&") and name.endswith(";")
)


def literal(text):
    return "".join(f"\\u{{{ord(c):04X}}}" for c in text)


print("// @generated from https://html.spec.whatwg.org/entities.json")
print(f"// (sha256 {hashlib.sha256(raw).hexdigest()}) by")
print("// scripts/gen_html_entities.py. Do not edit by hand.")
print("//")
print("// The named character references that end in `;`, sorted by name for")
print("// binary search.")
print()
print(f"pub static NAMED: [(&[u8], &str); {len(names)}] = [")
for name, text in names:
    print(f'    (b"{name.decode()}", "{literal(text)}"),')
print("];")
