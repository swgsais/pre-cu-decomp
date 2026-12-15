"""Report region-review pipeline state without re-scanning in prose.

Usage:
  python tools/python/region_progress.py            summary of all regions
  python tools/python/region_progress.py --pending  list pending region ids (high end first)
  python tools/python/region_progress.py NNN        per-target status for one region

A region counts as done when every target VA in its region-NNN.json has a row
in a result file (vault region-NNN.tsv or review-out/NNN/region-NNN.tsv),
independent of verdict quality -- quality is enforced by qdecomp-review --check.
"""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path

REGIONS = Path(os.environ.get("QDECOMP_REGIONS", "<decomp-vault>/work/region"))
RESULTS = [Path("<rig>/repo/review-out"),
           Path("<rig>/review"),
           REGIONS]


def result_rows(n):
    for base in RESULTS:
        for p in (base / n / f"region-{n}.tsv", base / f"region-{n}.tsv"):
            if p.exists():
                rows = {}
                for i, l in enumerate(p.read_text(errors="replace").splitlines()):
                    if i == 0 or not l.strip():
                        continue
                    f = l.split("\t")
                    if len(f) >= 2 and f[1].strip():
                        rows[f[0]] = f[1]
                return rows, str(p)
    return {}, ""


def targets(n):
    seq = json.loads((REGIONS / f"region-{n}.json").read_text())["sequence"]
    return [e["va"] for e in seq if not e["name"] or e["name"].startswith("pc_")]


def main(argv):
    ids = sorted(p.name[-8:-5] for p in REGIONS.glob("region-[0-9][0-9][0-9].json"))
    if argv and argv[0] == "--pending":
        for n in reversed(ids):
            t = targets(n)
            rows, _ = result_rows(n)
            miss = [v for v in t if v not in rows]
            if miss:
                print(n)
        return
    if argv:
        n = argv[0].zfill(3)
        t = targets(n)
        rows, src = result_rows(n)
        for v in t:
            print("%s\t%s" % (v, rows.get(v, "")))
        print(f"# {n}: {len(t) - len([v for v in t if v in rows])} of {len(t)} left{(' (' + src + ')') if src else ''}",
              file=sys.stderr)
        return
    tot = done = 0
    for n in ids:
        t = targets(n)
        rows, _ = result_rows(n)
        tot += len(t)
        done += sum(1 for v in t if v in rows)
    pend = [n for n in ids if any(v not in result_rows(n)[0] for v in targets(n))]
    print(f"regions {len(ids)} | done {len(ids) - len(pend)} | pending {len(pend)}")
    print(f"target functions: {done}/{tot} have rows ({100.0 * done / tot:.1f}%)")
    print("pending:", " ".join(pend))


if __name__ == "__main__":
    main(sys.argv[1:])
