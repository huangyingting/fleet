"""Sum `perf report --sort sym` percentages by crate (stdin)."""
import re
import sys
from collections import defaultdict

totals = defaultdict(float)
for line in sys.stdin:
    m = re.match(r"\s*([\d.]+)%\s+(?:\S+\s+)?\[([.k])\]\s+(.*)", line)
    if not m:
        continue
    pct, sym = float(m.group(1)), m.group(3).strip()
    if m.group(2) == "k":
        crate = "kernel"
    elif sym.startswith("0x"):
        crate = "unknown"
    else:
        name = re.sub(r"^<(.*?) as .*", r"\1", sym)
        name = name.lstrip("<&*").split("<")[0]
        head = name.split("::")[0]
        if head in ("core", "alloc", "std"):
            crate = "std (" + "::".join(name.split("::")[:2]) + ")"
        elif "::" in name:
            crate = head
        elif name.startswith(("aws_lc", "bn_", "sha256", "aes_", "gcm_", "chacha", "ecp_", "p256")):
            crate = "aws-lc (C/asm)"
        elif name.startswith(("mi_", "_mi_")):
            crate = "mimalloc"
        else:
            crate = "other: " + name[:40]
    totals[crate] += pct
for crate, pct in sorted(totals.items(), key=lambda kv: -kv[1])[:25]:
    print(f"{pct:6.2f}%  {crate}")
