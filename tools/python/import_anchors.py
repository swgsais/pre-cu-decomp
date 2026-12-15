"""Import analyst behavior anchors (data/bridge/client_behavior_anchors.csv).

Usage: python tools/python/import_anchors.py

Anchors are hand-verified behavioral observations at specific VAs. They are
an independent naming source: when an automated method already named the VA
identically, the row is promoted to strong with both evidence tags. When the
names differ, the anchor wins only over tentative rows, and the disagreement is
printed for review. Unnamed VAs receive the anchor name.
"""

from __future__ import annotations

import csv

from pcu_pe import REPO_ROOT

import symbols as registry


def main() -> int:
    reg = registry.load()
    added = agreed = conflicts = 0
    for a in csv.DictReader(open(REPO_ROOT / "data/bridge/client_behavior_anchors.csv", encoding="utf-8")):
        va, tag = a["va"], f"analyst-anchor:{a['source']}"
        cur = reg.get(va)
        if cur and cur["status"] != "unmapped":
            if tag in cur["evidence"]:
                continue
            if cur["name"] == a["name"]:
                cur["evidence"] = f"{cur['evidence']};{tag}"
                cur["confidence"] = "confirmed" if cur["confidence"] == "confirmed" else "strong"
                agreed += 1
                continue
            if cur["confidence"] != "tentative":
                print(f"CONFLICT {va}: registry {cur['name']} ({cur['confidence']}) vs anchor {a['name']}")
                conflicts += 1
                continue
        reg[va] = {"va": va, "name": a["name"], "status": "named", "area": "", "unit": "", "lineage": "",
                   "evidence": tag, "confidence": a["confidence"]}
        added += 1
    registry.save(reg)
    print(f"anchors: agreed={agreed} added={added} conflicts={conflicts}")
    return 1 if conflicts else 0


if __name__ == "__main__":
    raise SystemExit(main())
