#!/usr/bin/env python3
"""Generate src/unicode_data.rs: the Unicode tables of `idna` (IDNA2008 and
UTS #46 host names), `normalize` (NFC, NFKC), UTS #39 skeletons and
`ecma_regex` (ECMAScript pattern syntax), from the Unicode Character
Database and confusables.txt.

Usage (Unicode 18.0.0):
    U=https://www.unicode.org/Public/18.0.0
    mkdir -p ucd && cd ucd
    for f in UnicodeData.txt PropertyValueAliases.txt PropList.txt Scripts.txt \\
             DerivedNormalizationProps.txt DerivedCoreProperties.txt Blocks.txt \\
             HangulSyllableType.txt extracted/DerivedJoiningType.txt \\
             extracted/DerivedBidiClass.txt extracted/DerivedCombiningClass.txt \\
             extracted/DerivedGeneralCategory.txt; do curl -fsSLO $U/ucd/$f; done
    curl -fsSLO $U/idna/IdnaMappingTable.txt
    curl -fsSLO $U/security/confusables.txt
    # Optional check of the IDNA2008 derivation against IANA's table:
    curl -fsSLO https://www.iana.org/assignments/idna-tables-12.0.0/idna-tables-properties.csv
    cd .. && python3 -I scripts/gen_unicode.py ucd > src/unicode_data.rs

The output must be byte-identical to the committed file; CI does not run
this, so regenerate and diff when moving to another Unicode version.
"""
import hashlib
import os
import re
import sys

base = sys.argv[1]
MAX = 0x110000


def path(name):
    return os.path.join(base, name)


def records(name):
    """(first, last, fields) of a UCD file's data lines."""
    with open(path(name), encoding="utf-8") as f:
        for line in f:
            line = line.split("#", 1)[0].strip()
            if not line:
                continue
            fields = [x.strip() for x in line.split(";")]
            lo, _, hi = fields[0].partition("..")
            yield int(lo, 16), int(hi or lo, 16), fields[1:]


def table(name, keep=lambda f: f[0]):
    """A code point -> value map of a property file."""
    out = {}
    for lo, hi, fields in records(name):
        value = keep(fields)
        if value is not None:
            for cp in range(lo, hi + 1):
                out[cp] = value
    return out


def ranges(values, wanted=lambda v: True):
    """Sorted (first, last, value) runs of equal values."""
    out = []
    for cp in sorted(values):
        v = values[cp]
        if not wanted(v):
            continue
        if out and out[-1][1] == cp - 1 and out[-1][2] == v:
            out[-1][1] = cp
        else:
            out.append([cp, cp, v])
    return out


def version():
    with open(path("DerivedGeneralCategory.txt"), encoding="utf-8") as f:
        return re.search(r"-(\d+\.\d+\.\d+)\.txt", f.readline()).group(1)


gc = table("DerivedGeneralCategory.txt")
props = {}
for lo, hi, fields in records("PropList.txt"):
    for cp in range(lo, hi + 1):
        props.setdefault(cp, set()).add(fields[0])
for lo, hi, fields in records("DerivedCoreProperties.txt"):
    if len(fields) == 1:
        for cp in range(lo, hi + 1):
            props.setdefault(cp, set()).add(fields[0])
for lo, hi, fields in records("DerivedNormalizationProps.txt"):
    if len(fields) == 1:
        for cp in range(lo, hi + 1):
            props.setdefault(cp, set()).add(fields[0])
blocks = table("Blocks.txt")
hangul = table("HangulSyllableType.txt")
ccc = table("DerivedCombiningClass.txt", lambda f: int(f[0]))
bidi = table("DerivedBidiClass.txt")
joining = table("DerivedJoiningType.txt")
scripts = table("Scripts.txt")


def has(cp, prop):
    return prop in props.get(cp, ())


# RFC 5892, section 3: the derived property value of each code point.
EXCEPTIONS = {}
for cp in [0x00DF, 0x03C2, 0x06FD, 0x06FE, 0x0F0B, 0x3007]:
    EXCEPTIONS[cp] = "Pvalid"
for cp in [0x00B7, 0x0375, 0x05F3, 0x05F4, 0x30FB, *range(0x0660, 0x066A), *range(0x06F0, 0x06FA)]:
    EXCEPTIONS[cp] = "ContextO"
for cp in [0x0640, 0x07FA, 0x302E, 0x302F, *range(0x3031, 0x3036), 0x303B]:
    EXCEPTIONS[cp] = "Disallowed"
IGNORABLE_BLOCKS = {"Combining Diacritical Marks for Symbols", "Musical Symbols", "Ancient Greek Musical Notation"}


def idna2008(cp):
    category = gc.get(cp, "Cn")
    if cp in EXCEPTIONS:
        return EXCEPTIONS[cp]
    if category == "Cn" and not has(cp, "Noncharacter_Code_Point"):
        return "Unassigned"
    if cp == 0x2D or 0x30 <= cp <= 0x39 or 0x61 <= cp <= 0x7A:
        return "Pvalid"
    if has(cp, "Join_Control"):
        return "ContextJ"
    if has(cp, "Changes_When_NFKC_Casefolded"):
        return "Disallowed"
    if has(cp, "Default_Ignorable_Code_Point") or has(cp, "White_Space") or has(cp, "Noncharacter_Code_Point"):
        return "Disallowed"
    if blocks.get(cp) in IGNORABLE_BLOCKS:
        return "Disallowed"
    if hangul.get(cp) in ("L", "V", "T"):
        return "Disallowed"
    if category in ("Ll", "Lu", "Lo", "Nd", "Lm", "Mn", "Mc"):
        return "Pvalid"
    return "Disallowed"


idna = {cp: idna2008(cp) for cp in range(MAX)}
# Unassigned code points are disallowed too, for this table.
idna = {cp: ("Disallowed" if v == "Unassigned" else v) for cp, v in idna.items()}

iana = path("idna-tables-properties.csv")
if os.path.exists(iana):
    differ = 0
    with open(iana, encoding="utf-8") as f:
        next(f)
        for line in f:
            cps, prop = line.split(",")[:2]
            lo, _, hi = cps.partition("-")
            for cp in range(int(lo, 16), int(hi or lo, 16) + 1):
                if prop == "UNASSIGNED":
                    continue
                ours = {"Pvalid": "PVALID", "ContextJ": "CONTEXTJ", "ContextO": "CONTEXTO", "Disallowed": "DISALLOWED"}[idna[cp]]
                if ours != prop:
                    differ += 1
                    print(f"IDNA2008 differs from IANA (Unicode 12) at U+{cp:04X}: {ours} vs {prop}", file=sys.stderr)
    if differ:
        sys.exit(f"{differ} code points differ from IANA's IDNA2008 table")

# UTS #46: status and mapping.
uts46 = {}
mappings = []
mapping_at = {}
for lo, hi, fields in records("IdnaMappingTable.txt"):
    status = fields[0]
    target = "".join(chr(int(x, 16)) for x in fields[1].split()) if len(fields) > 1 and fields[1] else ""
    if status == "mapped":
        if target not in mapping_at:
            mapping_at[target] = sum(len(m.encode("utf-8")) for m in mappings)
            mappings.append(target)
        value = ("Mapped", mapping_at[target], len(target.encode("utf-8")))
    else:
        value = ({"valid": "Valid", "ignored": "Ignored", "deviation": "Deviation", "disallowed": "Disallowed"}[status],)
    for cp in range(lo, hi + 1):
        uts46[cp] = value

# Canonical decompositions and compositions.
decompositions = {}
with open(path("UnicodeData.txt"), encoding="utf-8") as f:
    for line in f:
        fields = line.split(";")
        cp = int(fields[0], 16)
        d = fields[5]
        if d and not d.startswith("<"):
            decompositions[cp] = [int(x, 16) for x in d.split()]
compositions = []
for cp, parts in sorted(decompositions.items()):
    if len(parts) == 2 and not has(cp, "Full_Composition_Exclusion"):
        compositions.append((parts[0], parts[1], cp))
compositions.sort()

# Full compatibility decompositions (NFKD), where they differ from the full
# canonical ones (NFD); Hangul syllables are decomposed in code.
any_decomposition = {}
with open(path("UnicodeData.txt"), encoding="utf-8") as f:
    for line in f:
        fields = line.split(";")
        d = fields[5]
        if d:
            any_decomposition[int(fields[0], 16)] = [int(x, 16) for x in d.split(">")[-1].split()]


def full(cp, mapping):
    if 0xAC00 <= cp < 0xAC00 + 11172:
        s = cp - 0xAC00
        out = [0x1100 + s // 588, 0x1161 + (s % 588) // 28]
        if s % 28:
            out.append(0x11A7 + s % 28)
        return out
    if cp not in mapping:
        return [cp]
    return [x for part in mapping[cp] for x in full(part, mapping)]


compat = {}
for cp in sorted(any_decomposition):
    kd = full(cp, any_decomposition)
    if kd != full(cp, decompositions):
        compat[cp] = kd

# UTS #39 confusables: each source's prototype.
confusables = {}
with open(path("confusables.txt"), encoding="utf-8-sig") as f:
    for line in f:
        line = line.split("#", 1)[0].strip()
        if not line:
            continue
        fields = [x.strip() for x in line.split(";")]
        confusables[int(fields[0], 16)] = [int(x, 16) for x in fields[1].split()]

nfc_qc = {}
for lo, hi, fields in records("DerivedNormalizationProps.txt"):
    if fields[0] == "NFC_QC":
        for cp in range(lo, hi + 1):
            nfc_qc[cp] = fields[1]

# Property names ECMAScript accepts in \p{...}: General_Category and Script
# values (short and long names, aliases).
gc_names, script_names = set(), set()
with open(path("PropertyValueAliases.txt"), encoding="utf-8") as f:
    for line in f:
        line = line.split("#", 1)[0].strip()
        if not line:
            continue
        fields = [x.strip() for x in line.split(";")]
        if fields[0] == "gc":
            gc_names.update(x for x in fields[1:] if x)
        elif fields[0] == "sc":
            script_names.update(x for x in fields[1:] if x)

out = []
w = out.append
w(f"// @generated from Unicode {version()} by scripts/gen_unicode.py. Do not edit by hand.")
for name in ["UnicodeData.txt", "DerivedGeneralCategory.txt", "PropList.txt", "DerivedCoreProperties.txt",
             "DerivedNormalizationProps.txt", "Blocks.txt", "HangulSyllableType.txt", "Scripts.txt",
             "DerivedJoiningType.txt", "DerivedBidiClass.txt", "DerivedCombiningClass.txt",
             "PropertyValueAliases.txt", "IdnaMappingTable.txt", "confusables.txt"]:
    with open(path(name), "rb") as f:
        w(f"// {name} sha256 {hashlib.sha256(f.read()).hexdigest()}")
w("//")
w("// Sorted, non-overlapping code point ranges (first, last[, value]).")
w("")
w("use crate::unicode::{Bidi, Idna, Joining, Script, Uts46};")
w("")


def emit_set(name, doc, values):
    rs = ranges({cp: True for cp in values})
    w(f"/// {doc}")
    w(f"pub(crate) static {name}: [(u32, u32); {len(rs)}] = [")
    for lo, hi, _ in rs:
        w(f"    (0x{lo:04X}, 0x{hi:04X}),")
    w("];")
    w("")


def emit_map(name, doc, ty, values, render):
    rs = ranges(values)
    w(f"/// {doc}")
    w(f"pub(crate) static {name}: [(u32, u32, {ty}); {len(rs)}] = [")
    for lo, hi, v in rs:
        w(f"    (0x{lo:04X}, 0x{hi:04X}, {render(v)}),")
    w("];")
    w("")


emit_set("ID_START", "ID_Start (ECMAScript identifiers: group names).", [cp for cp in range(MAX) if has(cp, "ID_Start")])
emit_set("ID_CONTINUE", "ID_Continue.", [cp for cp in range(MAX) if has(cp, "ID_Continue")])
emit_set("MARK", "General_Category Mark (Mn, Mc, Me).", [cp for cp, c in gc.items() if c in ("Mn", "Mc", "Me")])
w("/// General_Category values (short and long names, aliases).")
w(f"pub(crate) static GENERAL_CATEGORIES: [&str; {len(gc_names)}] = [")
for n in sorted(gc_names):
    w(f'    "{n}",')
w("];")
w("")
w("/// Script values (short and long names, aliases).")
w(f"pub(crate) static SCRIPTS: [&str; {len(script_names)}] = [")
for n in sorted(script_names):
    w(f'    "{n}",')
w("];")
w("")
emit_map("IDNA2008", "IDNA2008 derived property values (RFC 5892; unassigned as disallowed).", "Idna",
         {cp: v for cp, v in idna.items() if v != "Disallowed"}, lambda v: f"Idna::{v}")
emit_map("UTS46", "UTS #46 statuses; a mapping is (offset, length) in UTS46_MAPPINGS.", "Uts46", uts46,
         lambda v: f"Uts46::Mapped({v[1]}, {v[2]})" if v[0] == "Mapped" else f"Uts46::{v[0]}")
w("/// The UTS #46 mappings, one after another.")
mapped = "".join(mappings)
w("pub(crate) static UTS46_MAPPINGS: &str = \"" + "".join(
    c if (0x20 <= ord(c) < 0x7F and c not in '"\\') else f"\\u{{{ord(c):X}}}" for c in mapped) + "\";")
w("")
emit_map("COMBINING_CLASS", "Canonical_Combining_Class (non-zero).", "u8", {cp: v for cp, v in ccc.items() if v}, str)
w("/// Canonical decompositions: code point, first, second (0: a singleton).")
w(f"pub(crate) static DECOMPOSITIONS: [(u32, u32, u32); {len(decompositions)}] = [")
for cp, parts in sorted(decompositions.items()):
    w(f"    (0x{cp:04X}, 0x{parts[0]:04X}, 0x{(parts[1] if len(parts) > 1 else 0):04X}),")
w("];")
w("")
w("/// Primary composites: first, second, composite (sorted by the pair).")
w(f"pub(crate) static COMPOSITIONS: [(u32, u32, u32); {len(compositions)}] = [")
for a, b, c in compositions:
    w(f"    (0x{a:04X}, 0x{b:04X}, 0x{c:04X}),")
w("];")
w("")
emit_set("NFC_NOT", "NFC_Quick_Check No or Maybe.", [cp for cp, v in nfc_qc.items() if v in ("N", "M")])


def emit_strings(name, pool, doc, mapping):
    """A code point -> string map: (code point, offset, length) into a pool."""
    text, entries = [], []
    offset = 0
    for cp in sorted(mapping):
        chars = "".join(chr(x) for x in mapping[cp])
        entries.append((cp, offset, len(chars.encode("utf-8"))))
        text.append(chars)
        offset += len(chars.encode("utf-8"))
    w(f"/// {doc} (code point, offset and length in {pool}).")
    w(f"pub(crate) static {name}: [(u32, u32, u32); {len(entries)}] = [")
    for cp, o, n in entries:
        w(f"    (0x{cp:04X}, {o}, {n}),")
    w("];")
    w("")
    w(f"pub(crate) static {pool}: &str = \"" + "".join(
        c if (0x20 <= ord(c) < 0x7F and c not in '"\\') else f"\\u{{{ord(c):X}}}" for c in "".join(text)) + "\";")
    w("")


emit_strings("COMPAT_DECOMPOSITIONS", "COMPAT_TEXT",
             "Full compatibility decompositions (NFKD) that differ from the canonical ones", compat)
emit_set("DEFAULT_IGNORABLE", "Default_Ignorable_Code_Point.",
         [cp for cp in range(MAX) if has(cp, "Default_Ignorable_Code_Point")])
emit_strings("CONFUSABLES", "PROTOTYPES", "UTS #39 confusables.txt: each source's prototype", confusables)
BIDI = {"L", "R", "AL", "AN", "EN", "ES", "CS", "ET", "ON", "BN", "NSM"}
emit_map("BIDI", "Bidi_Class, for the classes the Bidi rule names (others: L, or none).", "Bidi",
         {cp: v for cp, v in bidi.items() if v in BIDI and v != "L"}, lambda v: f"Bidi::{v.title() if len(v) > 2 else v}")
emit_map("JOINING", "Joining_Type (not U).", "Joining", {cp: v for cp, v in joining.items() if v != "U"},
         lambda v: f"Joining::{v}")
SCRIPT_SUBSET = {"Greek", "Hebrew", "Hiragana", "Katakana", "Han"}
emit_map("SCRIPT", "Script, for the scripts IDNA2008's contextual rules name.", "Script",
         {cp: v for cp, v in scripts.items() if v in SCRIPT_SUBSET}, lambda v: f"Script::{v}")
print("\n".join(out).rstrip() + "\n", end="")
