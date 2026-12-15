"""Merge Ghidra-derived name proposals (vault TSVs) into symbols/functions.csv.

Usage:
  python tools/python/merge_ghidra_names.py [--ctor-dtor <ctor-dtor.tsv>] [--install <install-idiom.tsv>]

ctor-dtor.tsv     from tools/ghidra/FindCtorsDtors.java
install-idiom.tsv from tools/ghidra/InstallIdiomScan.java

A proposal never overwrites an existing row from another method. If an
existing row at the same VA has a *different* name, that is counted as a
conflict (an independent cross-check of the earlier method) and reported.
Re-running replaces this tool's own earlier rows.
"""

from __future__ import annotations

import argparse
import csv
import json
import re
from collections import Counter, defaultdict

from pcu_pe import REPO_ROOT

import symbols as registry

OWN = ("ctor-dtor:", "install-idiom:")
KEYWORD_RE = re.compile(r"\b(class|struct|union|enum)\s+")
PUNCT_SPACE_RE = re.compile(r"\s*([<>,*&])\s*")


def norm_type(name: str) -> str:
    """Drop elaborated-type keywords and spaces next to punctuation:
    `Watcher<class Object>` -> `Watcher<Object>`; keeps `unsigned int`."""
    return PUNCT_SPACE_RE.sub(lambda m: m.group(1), KEYWORD_RE.sub("", name)).strip()


def template_leaf(cls: str) -> str:
    """Last scope component without template arguments."""
    depth, cut = 0, 0
    for i, ch in enumerate(cls):
        if ch == "<":
            depth += 1
        elif ch == ">":
            depth -= 1
        elif depth == 0 and cls.startswith("::", i):
            cut = i + 2
    return cls[cut:].split("<", 1)[0]


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--ctor-dtor")
    ap.add_argument("--install")
    a = ap.parse_args()
    reg = registry.load()
    for k in [k for k, r in reg.items() if r["evidence"].startswith(OWN)]:
        del reg[k]

    proposals: list[tuple[str, str, str, str]] = []  # va, name, evidence, confidence
    if a.ctor_dtor:
        rows = list(csv.DictReader(open(a.ctor_dtor, encoding="utf-8"), delimiter="\t"))
        # one class may have several ctors (overloads) but a VA must map to one (class, kind)
        per_va = defaultdict(set)
        for r in rows:
            per_va[r["va"]].add((r["class"], r["kind"]))
        for r in rows:
            if len(per_va[r["va"]]) != 1:
                continue
            cls = norm_type(r["class"])
            leaf = template_leaf(cls)
            name = f"{cls}::~{leaf}" if r["kind"] == "destructor" else f"{cls}::{leaf}"
            proposals.append((r["va"], name, "ctor-dtor:" + r["evidence"], r["confidence"]))
    if a.install:
        for r in csv.DictReader(open(a.install, encoding="utf-8"), delimiter="\t"):
            conf = "strong" if r["kind"] == "remove" or int(r["count"]) >= 20 else "tentative"
            proposals.append((r["va"], r["name"], f"install-idiom:{r['evidence']};votes={r['count']}", conf))

    stats: Counter = Counter()
    conflicts = []
    for va, name, ev, conf in proposals:
        cur = reg.get(va)
        if cur and cur["status"] != "unmapped":
            if cur["name"] == name:
                stats["agree-existing"] += 1
            else:
                stats["conflict-existing"] += 1
                conflicts.append({"va": va, "existing": cur["name"], "existingEvidence": cur["evidence"],
                                  "proposed": name, "proposedEvidence": ev})
            continue
        reg[va] = {"va": va, "name": name, "status": "named", "area": "", "unit": "", "lineage": "",
                   "evidence": ev, "confidence": conf}
        stats["added:" + ev.split(":")[0]] += 1
    registry.save(reg)
    out = {"schemaVersion": 1, "stats": dict(stats), "conflicts": conflicts[:100], "conflictCount": len(conflicts)}
    (REPO_ROOT / "data/crosswalk/ghidra_name_merge.json").write_text(json.dumps(out, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(dict(stats), indent=2))
    for c in conflicts[:12]:
        print("CONFLICT", c["va"], c["existing"], "<-", c["proposed"])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
