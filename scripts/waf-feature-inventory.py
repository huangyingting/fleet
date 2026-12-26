#!/usr/bin/env python3
"""Which SecLang names ModSecurity v3 and Coraza know, and what this engine
makes of each: directives, operators, actions, ctl options,
transformations and variables.

    scripts/waf-feature-inventory.py [MODSECURITY_SRC] [CORAZA_SRC]

Defaults: ~/wafi-work/testdata/_ref/ms (ModSecurity v3.0.19) and
~/wafi-work/testdata/_ref/coraza-v3.9.0. Names come from v3's scanner
(src/parser/seclang-scanner.ll) and Coraza's registries; each is probed
with crates/wafi-modsec/examples/feature_probe.rs. Writes a Markdown table
of the gaps to stdout (and every row to ~/wafi-work/reports/waf-features.tsv).
"""
from __future__ import annotations

import os
import re
import subprocess
import sys
from pathlib import Path

HOME = Path.home()
MS = Path(sys.argv[1]) if len(sys.argv) > 1 else HOME / "wafi-work/testdata/_ref/ms"
CZ = Path(sys.argv[2]) if len(sys.argv) > 2 else HOME / "wafi-work/testdata/_ref/coraza-v3.9.0"
REPO = Path(__file__).resolve().parent.parent

# Scanner words that are values of directives, not names.
VALUES = {"Abort", "DetectionOnly", "https", "OnlyArgs", "Off", "On", "Parallel", "Concurrent",
          "ProcessPartial", "Reject", "RelevantOnly", "Serial", "Warn"}


def alternatives(pattern: str) -> list[str]:
    """`(a|b)` and `a|b` expanded; regex tails like `:[0-9]+` dropped."""
    pattern = pattern.strip("()")
    out = []
    for part in pattern.split("|"):
        part = part.strip("()")
        part = re.split(r"[:\[]", part, maxsplit=1)[0] if not part.startswith("t:") and not part.startswith("ctl:") else part
        if part and re.fullmatch(r"[@A-Za-z0-9_:=]+", part):
            out.append(part)
    return out


def modsecurity() -> set[tuple[str, str]]:
    names = set()
    text = (MS / "src/parser/seclang-scanner.ll").read_text()
    for token, pattern in re.findall(r"^([A-Z][A-Z0-9_]*)\s+\(\?i:(.+)\)\s*$", text, re.M):
        for name in alternatives(pattern):
            if token.startswith("OPERATOR"):
                names.add(("operator", name.lstrip("@")))
            elif name.startswith("t:"):
                names.add(("transformation", name[2:]))
            elif name.startswith("ctl:"):
                names.add(("ctl", name[4:].split("=")[0]))
            elif token.startswith("ACTION"):
                if token.startswith("ACTION_SEVERITY_VALUE"):
                    continue
                names.add(("action", name))
            elif token.startswith(("VARIABLE", "RUN_TIME_VAR")):
                names.add(("variable", name))
            elif token.startswith(("CONFIG", "CONGIG")) and name not in VALUES:
                if name.startswith("Sec") or name == "Include":
                    names.add(("directive", name))
    return names


def coraza() -> set[tuple[str, str]]:
    names = set()
    internal = CZ / "internal"
    for kind, files in [
        ("operator", sorted((internal / "operators").glob("*.go"))),
        ("action", [internal / "actions/actions.go"]),
        ("transformation", [internal / "transformations/transformations.go"]),
    ]:
        for f in files:
            if f.name.endswith("_test.go"):
                continue
            for name in re.findall(r'Register\("([A-Za-z0-9_]+)"', f.read_text()):
                names.add((kind, name))
    for name in re.findall(r'return "([A-Z0-9_]+)"', (internal / "variables/variablesmap.gen.go").read_text()):
        if name != "UNKNOWN":
            names.add(("variable", name))
    for name in re.findall(r'^\t"([a-z0-9]+)":', (internal / "seclang/directivesmap.gen.go").read_text(), re.M):
        names.add(("directive", name))
    ctl = (internal / "actions/ctl.go").read_text()
    body = ctl[ctl.index("func parseCtl"):] if "func parseCtl" in ctl else ctl
    for name in re.findall(r'case "([A-Za-z]+)":', body):
        if name not in ("on", "off"):
            names.add(("ctl", name))
    return names


def main() -> int:
    ms, cz = modsecurity(), coraza()
    # One spelling per name: v3's where both have it (Coraza's directives
    # are lower case).
    canon: dict[tuple[str, str], str] = {}
    for kind, name in sorted(ms) + sorted(cz):
        canon.setdefault((kind, name.lower()), name)
    known_by: dict[tuple[str, str], set[str]] = {}
    for engine, names in (("ModSecurity", ms), ("Coraza", cz)):
        for kind, name in names:
            known_by.setdefault((kind, name.lower()), set()).add(engine)
    rows = sorted(known_by)
    probe = subprocess.run(
        ["cargo", "run", "-q", "--release", "-p", "wafi-modsec", "--example", "feature_probe"],
        input="".join(f"{k}\t{canon[(k, n)]}\n" for k, n in rows),
        capture_output=True, text=True, cwd=REPO, check=True,
    ).stdout
    status = {}
    for line in probe.splitlines():
        kind, name, st, detail = (line.split("\t") + [""] * 4)[:4]
        status[(kind, name.lower())] = (st, detail)
    report = HOME / "wafi-work/reports"
    report.mkdir(parents=True, exist_ok=True)
    with open(report / "waf-features.tsv", "w") as out:
        out.write("kind\tname\tknown by\tours\tdetail\n")
        for key in rows:
            st, detail = status.get(key, ("?", ""))
            out.write(f"{key[0]}\t{canon[key]}\t{', '.join(sorted(known_by[key]))}\t{st}\t{detail}\n")
    totals: dict[str, dict[str, int]] = {}
    for key in rows:
        st = status.get(key, ("?", ""))[0]
        totals.setdefault(key[0], {}).setdefault(st, 0)
        totals[key[0]][st] += 1
    print("| kind | " + " | ".join(["supported", "accepted", "refused", "unimplemented", "unknown"]) + " |")
    print("|---|---|---|---|---|---|")
    for kind in sorted(totals):
        t = totals[kind]
        print(f"| {kind} | " + " | ".join(str(t.get(s, 0)) for s in
              ["supported", "accepted", "refused", "unimplemented", "unknown"]) + " |")
    print()
    print("| kind | name | known by | ours | detail |")
    print("|---|---|---|---|---|")
    for key in rows:
        st, detail = status.get(key, ("?", ""))
        if st != "supported":
            print(f"| {key[0]} | {canon[key]} | {', '.join(sorted(known_by[key]))} | {st} | {detail[:90]} |")
    return 0


if __name__ == "__main__":
    sys.exit(main())
