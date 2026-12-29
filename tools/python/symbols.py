"""Canonical function registry (symbols/functions.csv) helpers and commands.

Usage:
  python tools/python/symbols.py seed     # merge export-table + entry symbols
  python tools/python/symbols.py check    # validate registry
  python tools/python/symbols.py status [inventory.tsv]
                                          # print/write data/status.json

Registry columns
  va          0xXXXXXXXX entry address in the locked target
  name        qualified C++ name (Class::method) or provisional pc_<area>_<role>_<VA>
  status      see docs/function-status.md
  area        lineage library, e.g. clientGame, sharedNetworkMessages
  unit        reconstructed translation unit under src/ (once reconstructed)
  lineage     lineage source path:line used as seed (if any)
  evidence    short evidence tag(s): export, rtti-slot, string, xref, runtime, ...
  confidence  confirmed | strong | tentative

Seeding never overwrites a row whose status is above 'named' or whose
evidence was written by an analyst.
"""

from __future__ import annotations

import csv
import json
import re
import sys
from collections import Counter
from pathlib import Path

from pcu_pe import REPO_ROOT

REG = REPO_ROOT / "symbols" / "functions.csv"
FIELDS = ["va", "name", "status", "area", "unit", "lineage", "evidence", "confidence"]
STATUSES = ["unmapped", "named", "library", "source-matched", "divergent", "reconstructed", "verified"]
CONFIDENCE = {"confirmed", "strong", "tentative"}
VA_RE = re.compile(r"^0x[0-9A-F]{8}$")
# MSVC exception-handling funclets that Ghidra models as functions. They belong
# to their parent function and are never reconstructed separately.
EH_FUNCLET_PREFIXES = ("Unwind@", "Catch@", "Catch_All@")
PROVISIONAL_RE = re.compile(r"^pc_[a-z0-9]+_[a-z0-9_]+_[0-9A-F]{8}$")


# allocation operators, and conversion operators whose target type is a word
# (`operator char*`, `operator unsigned int`); symbolic operators stay unspaced
OPERATOR_WORDS_RE = re.compile(r"operator (new|delete)(\[\])?$|operator [A-Za-z_][\w :*&]*$")


def has_bad_space(name: str) -> bool:
    """Whitespace is allowed inside template arguments, in the allocation
    operators `operator new` / `operator delete` (with or without `[]`) and in
    conversion operators to a named type (`operator char*`)."""
    return bool(re.search(r"\s", OPERATOR_WORDS_RE.sub("operator", outside_templates(name))))


def outside_templates(name: str) -> str:
    """Characters of `name` that are not inside <...> template arguments."""
    out, depth = [], 0
    for ch in name:
        if ch == "<":
            depth += 1
        elif ch == ">":
            depth = max(0, depth - 1)
        elif depth == 0:
            out.append(ch)
    return "".join(out)


def generic_code() -> set[int]:
    """Entries whose code is shared by 50+ functions of 48+ bytes each.

    Such a body is a template or inline instantiation emitted many times (STL
    containers, string helpers). A lineage `.cpp` function never matches it, so
    the heuristic naming passes must not give it a non-template name.
    """
    path = REPO_ROOT / "data" / "target" / "functions.csv"
    with path.open(encoding="utf-8") as f:
        rows = [r for r in csv.DictReader(f) if r["code_hash"] and int(r["size"]) >= 48]
    count = Counter(r["code_hash"] for r in rows)
    return {int(r["va"], 16) for r in rows if count[r["code_hash"]] >= 50}


def load() -> dict[str, dict]:
    if not REG.exists():
        return {}
    with REG.open(encoding="utf-8", newline="") as f:
        return {r["va"]: r for r in csv.DictReader(f)}


REJECTED = REPO_ROOT / "data" / "crosswalk" / "rejected_names.csv"
# Evidence that may set a name even when review rejected that name at that
# address before: a reviewer or an exact byte match outranks the old verdict.
OVERRIDES_REJECTION = ("body-review", "manual", "lib-signature", "export")


def rejected_pairs() -> set[tuple[str, str]]:
    """(va, name) pairs that body review found wrong; automatic passes must not set them again."""
    if not REJECTED.exists():
        return set()
    with REJECTED.open(encoding="utf-8", newline="") as f:
        return {(r["va"], r["name"]) for r in csv.DictReader(f)}


def reject(pairs) -> int:
    """Record (va, name, reason) triples in the rejected-names list; returns how many were new."""
    have = rejected_pairs()
    new = [(va, n, why) for va, n, why in pairs if (va, n) not in have]
    if not new:
        return 0
    exists = REJECTED.exists()
    with REJECTED.open("a", encoding="utf-8", newline="") as f:
        w = csv.writer(f, lineterminator="\n")
        if not exists:
            w.writerow(["va", "name", "reason"])
        for row in new:
            w.writerow(row)
    return len(new)


def save(rows: dict[str, dict]) -> None:
    # An automatic pass may rediscover a name that review already rejected at
    # that address; drop such rows instead of writing them back.
    bad = rejected_pairs()
    if bad:
        for va in [v for v, r in rows.items()
                   if (v, r.get("name", "")) in bad and not r.get("evidence", "").startswith(OVERRIDES_REJECTION)]:
            del rows[va]
    REG.parent.mkdir(parents=True, exist_ok=True)
    with REG.open("w", encoding="utf-8", newline="") as f:
        w = csv.DictWriter(f, fieldnames=FIELDS, lineterminator="\n")
        w.writeheader()
        for va in sorted(rows):
            w.writerow({k: rows[va].get(k, "") for k in FIELDS})


def seed() -> int:
    rows = load()
    added = 0
    pe = json.loads((REPO_ROOT / "data" / "target" / "pe.json").read_text(encoding="utf-8"))
    candidates = [
        {"va": pe["entryPoint"], "name": "pc_crt_entry_" + pe["entryPoint"][2:], "evidence": "pe-entry"}
    ]
    with (REPO_ROOT / "data" / "target" / "exports.csv").open(encoding="utf-8") as f:
        for e in csv.DictReader(f):
            if e["section"] == ".text" and e["qualified_name"]:
                candidates.append({"va": e["va"], "name": e["qualified_name"], "evidence": "export"})
    for c in candidates:
        cur = rows.get(c["va"])
        if cur and cur["status"] != "unmapped":
            continue
        rows[c["va"]] = {
            "va": c["va"], "name": c["name"], "status": "named", "area": "",
            "unit": "", "lineage": "", "evidence": c["evidence"], "confidence": "confirmed",
        }
        added += 1
    save(rows)
    print(f"seeded {added}; registry now {len(rows)} rows")
    return 0


def check() -> int:
    rows = load()
    errors = []
    names = Counter(r["name"] for r in rows.values() if r["name"])
    for va, r in rows.items():
        if not VA_RE.match(va):
            errors.append(f"{va}: bad VA format")
        if r["status"] not in STATUSES:
            errors.append(f"{va}: bad status {r['status']!r}")
        if r["confidence"] and r["confidence"] not in CONFIDENCE:
            errors.append(f"{va}: bad confidence {r['confidence']!r}")
        if r["status"] != "unmapped" and not r["evidence"]:
            errors.append(f"{va}: status {r['status']} needs evidence")
        if r["status"] in ("reconstructed", "verified") and not r["unit"]:
            errors.append(f"{va}: status {r['status']} needs unit")
        if r["unit"] and not (REPO_ROOT / r["unit"]).exists():
            errors.append(f"{va}: unit {r['unit']} missing")
        if has_bad_space(r["name"]):
            errors.append(f"{va}: whitespace outside template arguments")
        if r["name"].startswith("pc_") and not PROVISIONAL_RE.match(r["name"]):
            errors.append(f"{va}: provisional name {r['name']!r} violates convention")
        if r["name"].startswith("pc_") and not r["name"].endswith(va[2:]):
            errors.append(f"{va}: provisional name VA suffix mismatch")
    for n, k in names.items():
        if k > 1 and not n.startswith("pc_"):
            # overloads are legal C++; flag only so an analyst confirms them.
            print(f"note: {k} rows share name {n}")
    for e in errors:
        print("ERROR", e)
    print(f"{len(rows)} rows, {len(errors)} errors")
    return 1 if errors else 0


def status(inventory: str | None) -> int:
    rows = load()
    by = Counter(r["status"] for r in rows.values())
    out = {"schemaVersion": 1, "registryRows": len(rows), "byStatus": {s: by.get(s, 0) for s in STATUSES}}
    if inventory:
        with open(inventory, encoding="utf-8") as f:
            inv = list(csv.DictReader(f, delimiter="\t"))
        funclets = [r for r in inv if r["name"].startswith(EH_FUNCLET_PREFIXES)]
        real = [
            r for r in inv
            if r["thunk"] == "false" and int(r["size"]) > 8 and not r["name"].startswith(EH_FUNCLET_PREFIXES)
        ]
        out["ghidraFunctions"] = len(inv)
        out["ghidraEhFunclets"] = len(funclets)
        out["ghidraThunks"] = sum(r["thunk"] == "true" for r in inv)
        out["ghidraNonTrivialFunctions"] = len(real)
        out["ghidraUserOrImportedNames"] = sum(r["source"] in ("USER_DEFINED", "IMPORTED") for r in inv)
        done = by.get("reconstructed", 0) + by.get("verified", 0)
        # Original qualified names versus provisional role names (pc_...), counted
        # only over non-trivial functions so the two shares add up to the total.
        real_vas = {r["entry"] for r in real}
        orig = sum(1 for k, r in rows.items() if r["status"] != "unmapped" and k in real_vas
                   and not r["name"].startswith("pc_"))
        prov = sum(1 for k, r in rows.items() if r["status"] != "unmapped" and k in real_vas
                   and r["name"].startswith("pc_"))
        out["nonTrivialWithOriginalName"] = orig
        out["nonTrivialWithProvisionalName"] = prov
        # numerator and denominator over the same set (non-trivial functions only)
        out["namedPctOfNonTrivial"] = round(100 * (orig + prov) / max(1, len(real)), 3)
        out["originalNamePctOfNonTrivial"] = round(100 * orig / max(1, len(real)), 3)
        out["provisionalNamePctOfNonTrivial"] = round(100 * prov / max(1, len(real)), 3)
        out["anyNamePctOfNonTrivial"] = round(100 * (orig + prov) / max(1, len(real)), 3)
        out["byConfidence"] = dict(Counter(r["confidence"] for r in rows.values() if r["confidence"]))
        out["byEvidence"] = dict(Counter(r["evidence"].split(";")[0].split(":")[0] for r in rows.values()))
        out["reconstructedPctOfNonTrivial"] = round(100 * done / max(1, len(real)), 3)
        out["verifiedPctOfNonTrivial"] = round(100 * by.get("verified", 0) / max(1, len(real)), 3)
    rtti = REPO_ROOT / "data" / "crosswalk" / "summary.json"
    if rtti.exists():
        out["classCrosswalk"] = json.loads(rtti.read_text(encoding="utf-8"))["status"]
    (REPO_ROOT / "data" / "status.json").write_text(json.dumps(out, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(out, indent=2))
    return 0


if __name__ == "__main__":
    cmd = sys.argv[1] if len(sys.argv) > 1 else "check"
    if cmd == "seed":
        raise SystemExit(seed())
    if cmd == "check":
        raise SystemExit(check())
    if cmd == "status":
        raise SystemExit(status(sys.argv[2] if len(sys.argv) > 2 else None))
    raise SystemExit(f"unknown command {cmd}")
