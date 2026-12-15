"""Use qualified-name strings ("Class::method") as validation and naming evidence.

Usage:
  python tools/python/string_anchors.py <string-anchors.tsv> [--apply]
    (TSV from tools/ghidra/StringAnchors.java, kept in the vault)

1. Validation: for registry-named functions that reference qualified strings,
   count agreement (registry name is among the function's strings) vs conflict.
   Writes aggregate results to data/crosswalk/string_anchor_validation.json.
2. Naming (--apply): only the install/remove idiom. A unique function that
   references "X::install" (InstallTimer) and/or "X::remove" (ExitChain
   registration) is X::install. Other qualified strings, such as message type
   names, are never treated as self-names.
"""

from __future__ import annotations

import csv
import json
import sys
from collections import defaultdict
from pathlib import Path

from pcu_pe import REPO_ROOT

import symbols as registry


def normalize(s: str) -> str:
    return s[:-2] if s.endswith("()") else s


def main(argv: list[str]) -> int:
    tsv = Path(argv[1])
    apply = "--apply" in argv
    by_fn: dict[str, set[str]] = defaultdict(set)
    by_str: dict[str, set[str]] = defaultdict(set)
    with tsv.open(encoding="utf-8") as f:
        for r in csv.DictReader(f, delimiter="\t"):
            s = normalize(r["string"])
            by_fn[r["function_entry"]].add(s)
            by_str[s].add(r["function_entry"])

    classes = {r["class"] for r in csv.DictReader(open(REPO_ROOT / "data/rtti/classes.csv", encoding="utf-8"))}
    known = classes | {r["class"] for r in csv.DictReader(open(REPO_ROOT / "data/crosswalk/class_source.csv",
                                                                encoding="utf-8"))}
    reg = registry.load()

    agree, conflict, conflicts = 0, 0, []
    by_evidence: dict[str, list[int]] = defaultdict(lambda: [0, 0])
    for fn, strs in by_fn.items():
        row = reg.get(fn)
        if not row or row["status"] == "unmapped" or row["evidence"].startswith("string-anchor"):
            continue
        # A function's own name appears among its strings when it is the
        # string's owner. Strings naming *other* functions (callee reports)
        # make this a lower bound on agreement, so only count functions whose
        # strings all share the registry name's class.
        cls = row["name"].rsplit("::", 1)[0]
        if not all(s.rsplit("::", 1)[0] == cls for s in strs):
            continue
        tag = row["evidence"].split(";")[0]
        if row["name"] in strs:
            agree += 1
            by_evidence[tag][0] += 1
        else:
            conflict += 1
            by_evidence[tag][1] += 1
            conflicts.append({"va": fn, "registry": row["name"], "strings": sorted(strs)})

    # Naming uses only the engine's install/remove idiom:
    #   void X::install() { InstallTimer t("X::install"); ...; ExitChain::add(X::remove, "X::remove"); }
    # Both strings live inside X::install, so either one names that function.
    # Other qualified strings (message type names, callee reports) are not
    # self-names and are used for validation only.
    proposals = {}
    for fn, strs in by_fn.items():
        owners = {s.rsplit("::", 1)[0] for s in strs if s.endswith(("::install", "::remove"))}
        if len(owners) != 1:
            continue
        cls = next(iter(owners))
        name = f"{cls}::install"
        users = by_str.get(f"{cls}::install", set()) | by_str.get(f"{cls}::remove", set())
        if users != {fn}:
            continue  # several functions mention it: not a unique install routine
        cur = reg.get(fn)
        if cur and cur["status"] != "unmapped" and not cur["evidence"].startswith("string-anchor"):
            continue
        has_timer = f"{cls}::install" in strs
        proposals[fn] = (name, "strong" if has_timer or cls in known else "tentative")

    report = {
        "schemaVersion": 1,
        "qualifiedStrings": len(by_str),
        "functionsReferencing": len(by_fn),
        "validation": {"agree": agree, "conflict": conflict,
                       "byEvidence": {k: {"agree": v[0], "conflict": v[1]} for k, v in by_evidence.items()}},
        "conflicts": conflicts[:50],
        "newNameProposals": len(proposals),
        "newNameProposalsStrong": sum(c == "strong" for _, c in proposals.values()),
    }
    (REPO_ROOT / "data/crosswalk/string_anchor_validation.json").write_text(
        json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({k: v for k, v in report.items() if k != "conflicts"}, indent=2))
    for c in conflicts[:15]:
        print("CONFLICT", c)

    if apply:
        added = 0
        for fn, (s, conf) in proposals.items():
            reg[fn] = {"va": fn, "name": s, "status": "named", "area": "", "unit": "", "lineage": "",
                       "evidence": "string-anchor;install-idiom", "confidence": conf}
            added += 1
        registry.save(reg)
        print(f"registry +{added} -> {len(reg)} rows")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
