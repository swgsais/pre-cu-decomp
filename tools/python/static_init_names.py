"""Give CRT dynamic-initializer functions provisional role names.

Usage:
  python tools/python/static_init_names.py <static-init-functions.tsv> [--apply]

Input: the report of tools/ghidra/CreateStaticInitFunctions.java (vault).
Every stub in the CRT initializer table (`__xc_a`) and the helpers proven
from its instruction pattern get a provisional name (docs/naming.md):

  pc_<area>_static_init_<VA>         table entry: `call init ; jmp atexit` or `jmp init`
  pc_<area>_static_init_body_<VA>    constructs or computes the object
  pc_<area>_static_atexit_<VA>       registers the destructor with atexit
  pc_<area>_static_dtor_<VA>         destroys the object at exit

<area> is the lineage library of the nearest named functions on both sides
when they agree (link order keeps a library's code together), else `unk`.

A helper is named only when the function table shows a single caller, so a
shared routine reached from a stub is never renamed. Rows that already have a
registry name are left alone. Evidence `crt-init-table;index=N[;role]`,
confidence `confirmed` for stubs (the table entry is a fact of the binary)
and `strong` for helpers (instruction pattern).
"""

from __future__ import annotations

import bisect
import csv
import re
import sys
from collections import Counter

from pcu_pe import REPO_ROOT

import symbols as registry


def library_of(lineage: str) -> str:
    p = lineage.split(":")[0].split("/")
    if len(p) > 3 and p[0] in ("engine", "game") and p[2] == "library":
        return p[3]
    if len(p) > 3 and p[0] == "external":
        return p[3]
    if len(p) > 3 and p[2] == "application":
        return p[3]
    return ""


def main(argv: list[str]) -> int:
    args = [a for a in argv[1:] if not a.startswith("--")]
    if not args:
        print(__doc__)
        return 2
    reg = registry.load()
    with open(REPO_ROOT / "data/target/functions.csv", encoding="utf-8") as f:
        table = {int(r["va"], 16): r for r in csv.DictReader(f)}
    marks = sorted((int(k, 16), library_of(r["lineage"])) for k, r in reg.items() if library_of(r["lineage"]))
    mvas = [m[0] for m in marks]

    def area(va: int) -> str:
        i = bisect.bisect_left(mvas, va)
        if 0 < i < len(marks) and marks[i - 1][1] == marks[i][1]:
            return re.sub(r"[^a-z0-9]", "", marks[i][1].lower()) or "unk"
        return "unk"

    new: dict[int, tuple[str, str, str]] = {}
    skipped = Counter()
    with open(args[0], encoding="utf-8") as f:
        for r in csv.DictReader(f, delimiter="\t"):
            stub = int(r["stub"], 16)
            idx = r["index"]
            roles = [(stub, "static_init", "confirmed", "")]
            for col, role in (("init", "static_init_body"), ("atexit", "static_atexit"), ("dtor", "static_dtor")):
                if r[col]:
                    roles.append((int(r[col], 16), role, "strong", role))
            for va, role, conf, tag in roles:
                key = f"0x{va:08X}"
                if va not in table:
                    skipped["not-a-function"] += 1
                    continue
                if key in reg:
                    skipped["already-named"] += 1
                    continue
                if tag and int(table[va]["callers"] or 0) > 1:
                    skipped["shared-helper"] += 1
                    continue
                if va in new:
                    skipped["helper-of-two-stubs"] += 1
                    continue
                ev = f"crt-init-table;index={idx}" + (f";{tag}" if tag else "")
                new[va] = (f"pc_{area(va)}_{role}_{va:08X}", ev, conf)
    by_role = Counter(re.sub(r"^pc_[a-z0-9]+_(.*)_[0-9A-F]{8}$", r"\1", n) for n, _, _ in new.values())
    by_area = Counter(n.split("_")[1] for n, _, _ in new.values())
    print(f"new={len(new)} byRole={dict(by_role)} skipped={dict(skipped)}")
    print(f"areas: {by_area.most_common(12)}")
    if "--apply" in argv:
        for va, (name, ev, conf) in sorted(new.items()):
            key = f"0x{va:08X}"
            reg[key] = {"va": key, "name": name, "status": "named", "area": name.split("_")[1], "unit": "",
                        "lineage": "", "evidence": ev, "confidence": conf}
        registry.save(reg)
        print(f"registry -> {len(reg)} rows")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
