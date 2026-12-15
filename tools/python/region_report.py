#!/usr/bin/env python3
"""Final report for the region-review pipeline.

Usage: python tools/python/region_report.py
Reads the canonical review/ results + the region ledger and prints:
  - overall coverage (regions done, target functions with rows)
  - per-region verdict tallies
  - the doubtful list: every unknown and correction row
  - regions still needing work
Does not merge or push.
"""
import glob, json, os, subprocess, sys
from collections import Counter
from pathlib import Path

Q = Path("<rig>")
CANON = Path(os.environ.get("QDECOMP_CANON", Q / "review"))
REGIONS = Path(os.environ.get("QDECOMP_REGIONS", "<decomp-vault>/work/region"))
REPO = Q / "repo"


def targets(n):
    seq = json.loads((REGIONS / f"region-{n}.json").read_text())["sequence"]
    return [e["va"] for e in seq if not e["name"] or e["name"].startswith("pc_")]


def rows(n):
    # canonical first (the pipeline writes there), then the vault copy
    for p in (CANON / n / f"region-{n}.tsv", REGIONS / f"region-{n}.tsv"):
        if p.exists():
            out = []
            for l in p.read_text(errors="replace").splitlines()[1:]:
                if l.strip():
                    out.append(l.split("\t"))
            return out
    return []


def main():
    ids = sorted(p[-8:-5] for p in glob.glob(str(REGIONS / "region-[0-9][0-9][0-9].json")))
    per_region, doubtful, incomplete = [], [], []
    tot_rows = tot_targets = 0
    for n in ids:
        want = targets(n)
        have = {r[0] for r in rows(n) if len(r) == 6}
        tot_targets += len(want)
        tot_rows += len(have & set(want))
        c = Counter(r[1] for r in rows(n) if len(r) == 6)
        miss = len([v for v in want if v not in have])
        if miss or not have:
            incomplete.append((n, miss, len(want)))
        per_region.append((n, len(want), dict(c), miss))
        for r in rows(n):
            if len(r) == 6 and r[1] in ("unknown", "correction"):
                doubtful.append((n, r[0], r[1], r[2], r[5][:160]))
    print(f"regions {len(ids)} | done {len(ids)-len(incomplete)} | needing work {len(incomplete)}")
    print(f"target functions with rows: {tot_rows}/{tot_targets} ({100*tot_rows/tot_targets:.1f}%)")
    print("\n=== per-region verdicts ===")
    for n, t, c, miss in per_region:
        flag = f"  MISSING {miss}" if miss else ""
        print(f"  {n}  {t:4} targets  {c}{flag}")
    print("\n=== doubtful rows (unknown + correction) ===")
    for n, va, v, name, ev in doubtful:
        print(f"  [{n}] {va} {v} {name}\n      {ev}")
    if incomplete:
        print("\n=== still needing work ===")
        for n, miss, t in incomplete:
            print(f"  {n}  {miss} missing / {t}")
    else:
        print("\nALL REGIONS COMPLETE")


if __name__ == "__main__":
    main()
