"""Final sweep over the canonical review path after a driver run.

The headless driver (qdecomp-review) writes results directly to
<rig>/review/NNN/region-NNN.tsv (the canonical path), not
review-out/. This tool operates on the canonical files in place:

  1. repairs 5-column rows (a dropped empty middle field) -> 6 columns
  2. runs qdecomp-review --check and reports missing / problems / verdicts
  3. lists the regions that are complete (0 missing, 0 problems) vs the
     ones still needing work

Does NOT merge into the registry. Usage:
  python tools/python/region_finalize.py            all canonical regions
  python tools/python/region_finalize.py 092 072 ...
"""

from __future__ import annotations

import glob
import os
import subprocess
import sys
from collections import Counter
from pathlib import Path

CANON = Path(os.environ.get("QDECOMP_CANON", "<rig>/review"))
REGIONS = Path(os.environ.get("QDECOMP_REGIONS", "<decomp-vault>/work/region"))
CHECKER = "<home>/.local/bin/qdecomp-review"


def repair(src: Path) -> int:
    """Fix 5-column rows (a dropped empty middle field). Returns count fixed.

      - name and file both empty (no-source-counterpart / unknown): the
        evidence is the last field; insert the missing empty so it lands in
        column 6.
      - name present (a match row that dropped its evidence): append an empty
        trailing field so the row has 6 columns (checker-clean; a human
        should confirm the field alignment from the evidence text).
    """
    lines = src.read_text().splitlines()
    fixed = 0
    for i in range(1, len(lines)):
        f = lines[i].split("\t")
        if lines[i].strip() and len(f) == 5:
            if f[2] == "" and f[3] == "":
                lines[i] = "\t".join([f[0], f[1], f[2], f[3], "", f[4]])
            else:
                lines[i] = "\t".join(f + [""])
            fixed += 1
    if fixed:
        src.write_text("\n".join(lines) + "\n")
    return fixed


def check(n) -> str:
    env = dict(os.environ, QDECOMP_OUT=str(CANON))
    r = subprocess.run([sys.executable, CHECKER, "--check", n],
                       env=env, capture_output=True, text=True)
    return (r.stdout or r.stderr).strip()


def main(argv):
    if argv:
        ns = [a.zfill(3) for a in argv]
    else:
        ns = sorted(p.parent.name for p in CANON.glob("[0-9][0-9][0-9]/region-*.tsv"))
    complete, incomplete = [], []
    for n in ns:
        src = CANON / n / f"region-{n}.tsv"
        if not src.exists():
            incomplete.append((n, "no file"))
            print(f"[{n}] NO FILE")
            continue
        r = repair(src)
        note = f" (repaired {r} rows)" if r else ""
        out = check(n)
        first = out.splitlines()[0] if out else "(check failed)"
        c = Counter()
        for l in src.read_text().splitlines()[1:]:
            if l.strip() and len(l.split("\t")) == 6:
                c[l.split("\t")[1]] += 1
        print(f"[{n}]{note} {first} {dict(c)}")
        (complete if "0 missing, 0 problems" in first else incomplete).append((n, first))
    print(f"\ncomplete: {len(complete)}/{len(ns)}")
    if incomplete:
        print("still needing work:")
        for n, why in incomplete:
            print(f"  {n}  {why}")


if __name__ == "__main__":
    main(sys.argv[1:])
