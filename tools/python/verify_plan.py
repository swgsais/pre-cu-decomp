"""P1.3: verify plan/registry coherence.

Checks (docs/plan-2026-12-03-post-d7.md, Phase 1 exit):
  1. summary.json: registryRowsWithoutUnit == taggedNonActionable + exceptions
  2. every unit in units.csv exists in the lineage tree (seed lineage) or is
     a synthesized binary-only unit (seed none/partial)
  3. per-unit named counts: the plan's `named` for units whose file exists
     under src/ equals the registry's count of rows with that unit
     (closes the CuiMediatorFactory.cpp-style undercount)
  4. every units.cmake entry exists under src/
  5. symbols.py check reports 0 errors

Usage:
  python tools/python/verify_plan.py <lineage-src-root>
"""

from __future__ import annotations

import csv
import json
import subprocess
import sys
from collections import Counter
from pathlib import Path

from pcu_pe import REPO_ROOT


def main(argv: list[str]) -> int:
    src_root = Path(argv[1]).resolve()
    out = REPO_ROOT / "data" / "recomp"
    summary = json.loads((out / "summary.json").read_text(encoding="utf-8"))
    units = list(csv.DictReader(open(out / "units.csv", encoding="utf-8")))
    exceptions = list(csv.DictReader(open(out / "exceptions.csv", encoding="utf-8")))
    reg = list(csv.DictReader(open(REPO_ROOT / "symbols" / "functions.csv", encoding="utf-8")))

    errors = []

    # 1. without-unit accounting
    if summary["registryRowsWithoutUnit"] != summary["taggedNonActionable"] + summary["exceptions"]:
        errors.append(f"without-unit {summary['registryRowsWithoutUnit']} != "
                      f"tagged {summary['taggedNonActionable']} + exceptions {summary['exceptions']}")
    if len(exceptions) != summary["exceptions"]:
        errors.append(f"exceptions.csv has {len(exceptions)} rows, summary says {summary['exceptions']}")

    # 2. unit paths
    for r in units:
        u = r["unit"]
        if r["seed"] == "lineage" and not (src_root / u).exists():
            errors.append(f"seed=lineage but missing in lineage: {u}")
        if r["seed"] == "none" and (src_root / u).exists():
            errors.append(f"seed=none but exists in lineage: {u}")

    # 3. per-unit named counts: the plan must count at least everything the
    #    registry counts per unit (closes the CuiMediatorFactory.cpp-style
    #    undercount); cascade-assigned rows make the plan count more.
    plan_named = {r["unit"]: int(r["named"]) for r in units}
    reg_by_unit: Counter = Counter()
    for r in reg:
        if r["unit"]:
            reg_by_unit[r["unit"][len("src/"):] if r["unit"].startswith("src/") else r["unit"]] += 1
    for u, n in reg_by_unit.items():
        if u not in plan_named:
            errors.append(f"registry unit missing from plan: {u} ({n} rows)")
        elif plan_named[u] < n:
            errors.append(f"undercount {u}: plan {plan_named[u]} < registry {n}")

    # 4. units.cmake is exactly the set of .cpp units with reconstructed
    #    functions whose file exists under src/
    cmake = (REPO_ROOT / "recomp" / "units.cmake").read_text(encoding="utf-8")
    cmake_units = {line.split("${DECOMP_SRC}/")[1].rstrip('"')
                   for line in cmake.splitlines() if line.startswith('  "${DECOMP_SRC}/')}
    want = {r["unit"] for r in units if int(r["reconstructed"]) > 0
            and r["unit"].endswith(".cpp") and (REPO_ROOT / "src" / r["unit"]).exists()}
    for r in reg:
        if r["status"] in ("reconstructed", "verified") and r["unit"]:
            u = r["unit"][len("src/"):] if r["unit"].startswith("src/") else r["unit"]
            if u.endswith(".cpp") and (REPO_ROOT / "src" / u).exists():
                want.add(u)
    if cmake_units != want:
        errors.append(f"units.cmake mismatch: only-in-cmake={sorted(cmake_units - want)} "
                      f"only-in-plan={sorted(want - cmake_units)}")

    # 5. registry check
    p = subprocess.run([sys.executable, str(REPO_ROOT / "tools" / "python" / "symbols.py"), "check"],
                       capture_output=True, text=True, cwd=REPO_ROOT / "tools" / "python")
    last = p.stdout.strip().splitlines()[-1] if p.stdout.strip() else ""
    if "0 errors" not in last:
        errors.append(f"symbols.py check: {last}")

    print(f"units: {len(units)}, exceptions: {len(exceptions)}, "
          f"without-unit: {summary['registryRowsWithoutUnit']} "
          f"(tagged {summary['taggedNonActionable']} + exceptions {summary['exceptions']})")
    if errors:
        for e in errors:
            print("ERROR", e)
        return 1
    print("plan/registry coherent")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
