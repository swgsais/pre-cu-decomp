"""Give provisional role names to groups of code-identical functions.

Usage:
  python tools/python/code_group_names.py [--apply]

data/crosswalk/code_group_roles.csv lists, for a reviewed representative
function, the area and role of its code (template and inline instantiations
that the compiler emitted many times: STLport containers, per-class
MemoryBlockManager operators, MessageDispatch transceivers). Every unnamed
function with the same address-independent code hash gets
`pc_<area>_<role>_<VA>`.

Identical code means identical behaviour, so the role holds for the whole
group; which class or element type an instance belongs to is not known and is
not claimed. Evidence `code-group:<representative>;members=N`, confidence
`tentative` (the representative was reviewed from decompiler output).
"""

from __future__ import annotations

import csv
import sys
from collections import Counter, defaultdict

from pcu_pe import REPO_ROOT

import symbols as registry


def main(argv: list[str]) -> int:
    with open(REPO_ROOT / "data/target/functions.csv", encoding="utf-8") as f:
        table = {int(r["va"], 16): r for r in csv.DictReader(f)}
    by_hash: dict[str, list[int]] = defaultdict(list)
    for va, r in table.items():
        if r["code_hash"]:
            by_hash[r["code_hash"]].append(va)
    reg = registry.load()
    new = {}
    per_role = Counter()
    with open(REPO_ROOT / "data/crosswalk/code_group_roles.csv", encoding="utf-8") as f:
        for r in csv.DictReader(f):
            rep = int(r["representative"], 16)
            if rep not in table or not table[rep]["code_hash"]:
                print(f"skip {r['representative']}: not in the function table")
                continue
            members = by_hash[table[rep]["code_hash"]]
            for va in members:
                key = f"0x{va:08X}"
                if key in reg:
                    continue
                new[va] = (f"pc_{r['area']}_{r['role']}_{va:08X}", r["area"],
                           f"code-group:{r['representative']};members={len(members)}")
                per_role[f"{r['area']}_{r['role']}"] += 1
    print(f"new={len(new)} roles={len(per_role)}")
    for k, n in per_role.most_common(8):
        print(f"  {n:6d} {k}")
    if "--apply" in argv:
        for va, (name, area, ev) in sorted(new.items()):
            key = f"0x{va:08X}"
            reg[key] = {"va": key, "name": name, "status": "named", "area": area, "unit": "",
                        "lineage": "", "evidence": ev, "confidence": "tentative"}
        registry.save(reg)
        print(f"registry -> {len(reg)} rows")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
