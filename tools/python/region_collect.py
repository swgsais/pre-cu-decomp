"""Collect, validate, and move region-review results from review-out to the canonical
review path, and report verdicts. Does NOT merge into the registry.

Usage:
  python tools/python/region_collect.py            all in review-out
  python tools/python/region_collect.py 002 [013 ...]

For each region it:
  1. runs qdecomp-review --check (via QDECOMP_OUT=review-out) and reports problems
  2. if complete and clean, copies review-out/NNN/region-NNN.tsv -> review/NNN/
  3. prints the verdict tally
The canonical path is what qdecomp-merge and the review tooling expect.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
from collections import Counter
from pathlib import Path

OUT = Path("<rig>/repo/review-out")
# Canonical root the driver and qdecomp-merge expect (see LOCAL.md), NOT the repo.
CANON = Path(os.environ.get("QDECOMP_CANON", "<rig>/review"))
REPO = Path("<rig>/repo")


def check(n):
    env = dict(os.environ, QDECOMP_OUT=str(OUT))
    r = subprocess.run([sys.executable, "<home>/.local/bin/qdecomp-review",
                        "--check", n], env=env, cwd=REPO,
                       capture_output=True, text=True)
    return r.stdout.strip()


def repair(src: Path) -> int:
    """Fix 5-column rows (a dropped empty field).

    A row is va,verdict,name,file,line,evidence (6 fields). A 5-column row
    dropped exactly one empty middle field. Two cases:
      - name and file both empty (cols 2,3): a no-source-counterpart / unknown
        row whose evidence is the last field. Insert the missing empty so the
        evidence lands in column 6 (semantically correct).
      - name present: a match row that dropped its evidence (or line). Append
        an empty trailing field so it has 6 columns (checker-clean; flagged
        in the output so a human confirms the field alignment).
    Returns the number of rows fixed."""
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


def main(argv):
    ns = argv or sorted(p.name for p in OUT.iterdir() if p.is_dir())
    for n in ns:
        src = OUT / n / f"region-{n}.tsv"
        if not src.exists():
            print(f"[{n}] no output yet")
            continue
        r = repair(src)
        if r:
            print(f"[{n}] repaired {r} five-column rows (empty evidence)")
        out = check(n)
        first = out.splitlines()[0] if out else "(check failed)"
        print(f"[{n}] {first}")
        for l in out.splitlines()[1:12]:
            print("    ", l)
        # verdict tally
        c = Counter()
        for l in src.read_text().splitlines()[1:]:
            if l.strip():
                c[l.split("\t")[1]] += 1
        print(f"[{n}] verdicts: {dict(c)}")
        if "0 missing, 0 problems" in first:
            dst = CANON / n
            dst.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(src, dst / f"region-{n}.tsv")
            print(f"[{n}] -> moved to {dst / ('region-'+n+'.tsv')}")
        else:
            print(f"[{n}] NOT moved (incomplete or has problems)")


if __name__ == "__main__":
    main(sys.argv[1:])
