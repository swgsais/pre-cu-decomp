"""P0.5: triage the provisional role-named functions (the `misc` bucket).

Per docs/plan-2026-12-03-post-d7.md (Phase 0): assign a unit to a row when
its owner TU is obvious, otherwise leave it tagged.

The misc bucket is the set of status-`named` rows with a provisional `pc_`
name that are not static-init, STLport or CRT (those were tagged in P0.4):
3,230 rows at 2026-12-04 (the plan doc's 3,178 predates the exact bucket
rules in tag_buckets.py).

Owner resolution, in order:
  1. caller vote  — direct callers (vault call-graph.tsv) whose registry row
                    has a unit; accepted when >=2 distinct callers vote and
                    all votes agree on one unit (evidence `tu-triage:callers=N`)
  2. callee vote  — same, over the row's direct callees
                    (evidence `tu-triage:callees=N`)
  3. otherwise    — evidence tag `untriaged` (P1's exception list)

Rows that already carry a unit are left alone. The script is idempotent:
rows already tagged `untriaged` are not re-voted.

Usage:
  python tools/python/triage_misc.py [--check]
"""

from __future__ import annotations

import csv
import re
import sys
from collections import Counter, defaultdict

from pcu_pe import REPO_ROOT

REG = REPO_ROOT / "symbols" / "functions.csv"
FIELDS = ["va", "name", "status", "area", "unit", "lineage", "evidence", "confidence"]
CALLGRAPH = "<decomp-vault>/raw-exports/call-graph.tsv"

SI_RE = re.compile(r"_static_(init|init_body|atexit|dtor)_")
MIN_VOTERS = 2


def is_misc(r: dict) -> bool:
    if r["status"] != "named" or not r["name"].startswith("pc_"):
        return False
    if SI_RE.search(r["name"]) or r["evidence"].startswith("crt-init-table"):
        return False
    if r["name"].startswith("pc_stl_") or r["name"].startswith("_STL::") or r["name"].startswith("pc_stlport453_"):
        return False
    if r["evidence"].startswith(("crt-review", "stl-review", "lib-signature", "manual-review:crt")):
        return False
    return True


def main(check_only: bool) -> int:
    with open(REG, newline="", encoding="utf-8") as f:
        rows = list(csv.DictReader(f))
    by_va = {r["va"]: r for r in rows}
    unit_of = {va: r["unit"] for va, r in by_va.items() if r["unit"]}

    # caller index: callee VA (no 0x) -> set of caller VAs (no 0x)
    callers: dict[str, set[str]] = defaultdict(set)
    callees: dict[str, list[str]] = {}
    with open(CALLGRAPH, encoding="utf-8") as f:
        rd = csv.DictReader(f, delimiter="\t")
        for row in rd:
            e = row["entry"][2:]
            cs = row["callees"].split()
            callees[e] = cs
            for c in cs:
                if len(c) == 8:
                    callers[c].add(e)

    def vote(vas: set[str]) -> tuple[str | None, int]:
        votes = Counter()
        for va in vas:
            u = unit_of.get("0x" + va)
            if u:
                votes[u] += 1
        if len(votes) == 1 and sum(votes.values()) >= MIN_VOTERS:
            return next(iter(votes)), sum(votes.values())
        return None, 0

    def consistent(r: dict, unit: str) -> bool:
        # a row whose area is a real library must be assigned to that library
        # (guards against small helpers that merely call into another lib)
        if r["area"] in ("", "misc", "unk"):
            return True
        return unit.split("library/", 1)[1].split("/", 1)[0] == r["area"]

    assigned_callers: Counter = Counter()
    assigned_callees: Counter = Counter()
    untriaged = 0
    rejected_area = 0
    already = 0
    stale_removed = 0
    for r in rows:
        if not is_misc(r):
            # a row that left the bucket (e.g. re-tagged runtime in P0.4)
            # drops its stale untriaged tag
            tags = r["evidence"].split(";")
            if "untriaged" in tags:
                r["evidence"] = ";".join(t for t in tags if t != "untriaged")
                stale_removed += 1
            continue
        if r["unit"]:
            continue
        if "untriaged" in r["evidence"].split(";"):
            already += 1
            continue
        u, n = vote(callers.get(r["va"][2:], set()))
        if u and consistent(r, u):
            r["unit"] = u
            r["evidence"] += f";tu-triage:callers={n}"
            assigned_callers[u] += 1
            continue
        u, n = vote(set(callees.get(r["va"][2:], [])))
        if u and consistent(r, u):
            r["unit"] = u
            r["evidence"] += f";tu-triage:callees={n}"
            assigned_callees[u] += 1
            continue
        if u:
            rejected_area += 1
        r["evidence"] += ";untriaged"
        untriaged += 1

    total = sum(assigned_callers.values()) + sum(assigned_callees.values()) + untriaged
    print(f"misc bucket rows: {total} (assigned {sum(assigned_callers.values())} by callers, "
          f"{sum(assigned_callees.values())} by callees, {untriaged} untriaged, "
          f"{rejected_area} vote rejected by area guard; {already} already tagged, "
          f"{stale_removed} stale tags removed)")
    print("\ntop assigned units (callers):")
    for u, n in assigned_callers.most_common(15):
        print(f"  {n:5d}  {u}")
    print("\ntop assigned units (callees):")
    for u, n in assigned_callees.most_common(15):
        print(f"  {n:5d}  {u}")
    if check_only:
        return 0
    with open(REG, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=FIELDS, lineterminator="\n")
        w.writeheader()
        w.writerows(rows)
    print(f"\nwrote {REG}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main("--check" in sys.argv[1:]))
