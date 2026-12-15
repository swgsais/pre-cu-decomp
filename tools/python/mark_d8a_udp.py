"""Mark the D8a UdpLibrary-chunk functions as reconstructed.

Promotes registry rows whose `lineage` column starts with one of the given
unit .cpp paths (the seeded lineage file for the chunk). For each matching
row: status -> reconstructed, area -> the unit's library area (segment after
`library/`, same rule as recomp_plan.area_of), unit -> src/<lineage path>,
evidence += reconstructed:<date>;syntax:g++-m32.

Only run after the unit has passed the g++ -m32 -fsyntax-only check.

Usage:
  python tools/python/mark_d8a_udp.py <lineage-cpp-path> [<lineage-cpp-path> ...]
"""

from __future__ import annotations

import sys

sys.path.insert(0, "tools/python")
import symbols as registry
from recomp_plan import area_of

TAG = "reconstructed:2026-12-05;syntax:g++-m32"


def main(argv: list[str]) -> int:
    if len(argv) < 2:
        print(__doc__)
        return 2
    paths = [a.split(":", 1)[0] for a in argv[1:]]
    rows = registry.load()
    promoted = 0
    for va, r in rows.items():
        lin = r.get("lineage", "")
        base = lin.split(":", 1)[0]
        if base not in paths:
            continue
        if r["status"] == "reconstructed":
            continue
        unit = "src/" + base
        r["status"] = "reconstructed"
        r["area"] = area_of(base)
        r["unit"] = unit
        ev = r.get("evidence", "")
        if TAG not in ev:
            r["evidence"] = (ev + ";" + TAG) if ev else TAG
        promoted += 1
    registry.save(rows)
    print(f"promoted {promoted} rows")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))