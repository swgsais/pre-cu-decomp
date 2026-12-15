"""Plan recompilation work per original translation unit.

Usage:
  python tools/python/recomp_plan.py <lineage-src-root>

Writes:
  data/recomp/units.csv          prioritized work queue, one row per unit
  data/recomp/summary.json       totals per milestone
  data/recomp/exceptions.csv     named rows with no plan unit (exception list)
  recomp/include/recomp_target.h identity of the locked target for the harness
  recomp/units.cmake             units under src/ with reconstructed functions

A unit is the lineage .cpp that holds a target function (P1.1: every .cpp
that does, not only polymorphic classes). Unit membership comes from the
assign_units cascade (existing registry unit, lineage path, function
definition, class declaration, call-graph vote). Classes that exist only in
the binary get a synthesized unit path beside their closest lineage relative
and seed `none`: they are reconstructed from target analysis.

Exit condition (plan P1.3): registryRowsWithoutUnit equals the tagged
non-actionable set (static-init / runtime, P0.4) plus the exception list —
no actionable named function is left without a unit.
"""

from __future__ import annotations

import csv
import json
import sys
from collections import Counter, defaultdict
from pathlib import Path

from pcu_pe import REPO_ROOT, load_lock

import assign_units
import symbols as registry

# Milestone per library for the completed D3-D7 reconstruction (historical).
MILESTONES = [
    ("D3", ("sharedFoundation", "sharedFile", "sharedMath", "sharedMemoryManager", "sharedDebug",
            "sharedCompression", "sharedRandom", "sharedSynchronization", "sharedThread", "sharedUtility",
            "sharedIoWin", "sharedXml", "fileInterface", "localization", "unicode", "archive", "crypto")),
    ("D4", ("sharedNetwork", "sharedNetworkMessages", "sharedMessageDispatch", "swgSharedNetworkMessages",
            "udplibrary", "clientNetwork")),
    ("D6", ("clientUserInterface", "swgClientUserInterface", "ui", "clientDirectInput")),
    ("D7", ("clientGraphics", "clientSkeletalAnimation", "clientAnimation", "clientTerrain", "sharedTerrain",
            "clientParticle", "clientAudio", "clientTextureRenderer", "clientObject", "sharedCollision",
            "clientBugReporting", "sharedImage", "Direct3d9", "dpvs")),
]


# Manual assignments for binary-only classes with no lineage relative close
# enough for synthesis (plan P1.2: "manual assignment to the closest lineage
# relative"). Unit is a synthesized path in the closest lineage library; D8
# reconstructs it from target analysis. Longest prefix wins.
MANUAL_UNITS = {
    "BadgesResponseMessage": "game/shared/library/swgSharedNetworkMessages/src/shared/badges/BadgesResponseMessage.cpp",
}


def area_of(unit: str) -> str:
    """The library a unit path lives in (segment after `library/`).

    Split on "/library/" (with the leading slash) so that library names which
    themselves contain the substring "library" — e.g. udplibrary — resolve to
    their own area instead of splitting into >2 parts and falling through to
    "".  (With the bare "library/" split, the udplibrary core mis-resolved to
    an empty area and was mis-classified as milestone D5 instead of D4.)
    """
    parts = unit.split("/library/")
    if len(parts) == 2:
        return parts[1].split("/", 1)[0]
    return ""


def historical_milestone(unit: str) -> str:
    leaf = area_of(unit).rsplit("/", 1)[-1]
    for m, libs in MILESTONES:
        if leaf in libs:
            return m
    return "D5"


def next_milestone(unit: str) -> str:
    """Milestone for a unit that is not yet reconstructed (plan Phase 3:
    D8a shared libs and 3rd-party, D8b client libraries, D8c application)."""
    if "/application/" in unit:
        return "D8c"
    if unit.startswith(("engine/shared/", "game/shared/", "external/")):
        return "D8a"
    return "D8b"


def main(argv: list[str]) -> int:
    src_root = Path(argv[1]).resolve()
    lock = load_lock()

    reg = registry.load()
    a = assign_units.Assigner(src_root, reg)

    # class_source crosswalk: RTTI classes -> unit (for the classes column and
    # for synthesized binary-only units)
    xw = {r["class"]: r for r in csv.DictReader(open(REPO_ROOT / "data/crosswalk/class_source.csv", encoding="utf-8"))}
    class_unit: dict[str, str] = {}
    for cls, r in xw.items():
        if r["status"] in ("source-known", "nested-of-known") and r["definition"]:
            u = a._unit_for_definition(r["definition"], cls)
            if u:
                class_unit[cls] = u
    known = sorted(((c, u) for c, u in class_unit.items() if "::" not in c), key=lambda x: -len(x[0]))
    binary_only: dict[str, str] = {}
    for cls, r in xw.items():
        if r["status"] != "binary-only":
            continue
        top = cls.split("::")[0]
        best = max(known, key=lambda kv: len(_common_prefix(kv[0], top)), default=None)
        if best and len(_common_prefix(best[0], top)) >= 6:
            d = best[1].rsplit("/", 1)[0]
            # nested classes get their own file (lineage convention:
            # SwgCuiService_HowToSearch.cpp beside SwgCuiService.cpp)
            class_unit[cls] = f"{d}/{cls.replace('::', '_')}.cpp"
            binary_only[cls] = class_unit[cls]
    a.binary_only = binary_only

    units: dict[str, dict] = {}

    def unit_row(u: str) -> dict:
        return units.setdefault(u, {"unit": u, "area": area_of(u), "milestone": historical_milestone(u),
                                    "seed": "lineage" if (src_root / u).exists() else "none",
                                    "classes": set(), "named": 0, "strong": 0, "tentative": 0,
                                    "reconstructed": 0, "verified": 0})

    for cls, u in class_unit.items():
        unit_row(u)["classes"].add(cls)

    methods: Counter = Counter()
    exceptions: list[tuple[str, str, str, str]] = []
    tagged = 0
    unassigned = 0
    resolved = a.resolve(reg)
    manual = sorted(MANUAL_UNITS, key=len, reverse=True)
    for va in sorted(reg):
        r = reg[va]
        u, method = resolved[va]
        if not u and method not in ("tagged", "untriaged"):
            for prefix in manual:
                if r["name"] == prefix or r["name"].startswith(prefix + "::"):
                    resolved[va] = (MANUAL_UNITS[prefix], "manual")
                    break
    for va in sorted(reg):
        r = reg[va]
        u, method = resolved[va]
        if not u:
            if method in ("tagged", "untriaged"):
                tagged += 1
            else:
                reason = method or ("class-not-in-lineage" if "::" in r["name"] else "no-lineage-evidence")
                exceptions.append((va, r["name"], r["area"], reason))
            unassigned += 1
            continue
        methods[method] += 1
        if u.startswith("src/"):
            u = u[len("src/"):]
        row = unit_row(u)
        row["named"] += 1
        row[r["confidence"] if r["confidence"] in ("strong", "tentative") else "strong"] += 1
        if r["status"] in ("reconstructed", "verified"):
            row["reconstructed"] += 1
        if r["status"] == "verified":
            row["verified"] += 1
    # a lineage unit that also holds synthesized (binary-only) classes
    for cls, u in class_unit.items():
        if xw[cls]["status"] == "binary-only":
            row = units.get(u)
            if row and row["seed"] == "lineage":
                row["seed"] = "partial"
    # units still to be reconstructed get their D8 sub-milestone
    for r in units.values():
        if r["reconstructed"] == 0:
            r["milestone"] = next_milestone(r["unit"])

    order = {"D3": 0, "D4": 1, "D5": 2, "D6": 3, "D7": 4, "D8a": 5, "D8b": 6, "D8c": 7}
    rows = sorted(units.values(), key=lambda r: (order.get(r["milestone"], 99), r["seed"] == "lineage", -r["named"], r["unit"]))
    out = REPO_ROOT / "data" / "recomp"
    out.mkdir(parents=True, exist_ok=True)
    with open(out / "units.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=["unit", "area", "milestone", "seed", "classes", "named", "strong",
                                          "tentative", "reconstructed", "verified"], lineterminator="\n")
        w.writeheader()
        for r in rows:
            w.writerow({**r, "classes": ";".join(sorted(r["classes"]))})
    with open(out / "exceptions.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f, lineterminator="\n")
        w.writerow(["va", "name", "area", "reason"])
        w.writerows(exceptions)

    by_m = defaultdict(Counter)
    for r in rows:
        m = by_m[r["milestone"]]
        m["units"] += 1
        m["units_no_seed"] += r["seed"] == "none"
        m["named_functions"] += r["named"]
        m["reconstructed_functions"] += r["reconstructed"]
    summary = {"schemaVersion": 2, "target": lock["version"], "units": len(rows),
               "registryRowsWithoutUnit": unassigned, "taggedNonActionable": tagged,
               "exceptions": len(exceptions), "assignmentMethods": dict(methods),
               "byMilestone": {k: dict(v) for k, v in sorted(by_m.items())}}
    (out / "summary.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")

    # Units to build: every unit with reconstructed functions. The registry's unit
    # column is the source of truth; class_source.csv only carries polymorphic (RTTI)
    # classes, so non-polymorphic and template units (Os, Watcher<T>, ...) would be
    # missed otherwise. Union with the class-derived rows and keep files that exist.
    built_set = {r["unit"] for r in rows if r["reconstructed"]}
    for r in reg.values():
        if r["status"] in ("reconstructed", "verified") and r["unit"]:
            u = r["unit"]
            if u.startswith("src/"):  # registry unit is repo-root-relative; plan paths are src/-relative
                u = u[len("src/"):]
            built_set.add(u)
    # Only .cpp units go into the build; header units (header-inline and
    # template-instantiation code) mark coverage but are not compiled.
    built = sorted(u for u in built_set if u.endswith(".cpp") and (REPO_ROOT / "src" / u).exists())
    inc = REPO_ROOT / "recomp/include"
    inc.mkdir(parents=True, exist_ok=True)
    (inc / "recomp_target.h").write_text(
        "// Generated by tools/python/recomp_plan.py from config/target.lock.json. Do not edit.\n"
        "#pragma once\n"
        f'#define RECOMP_TARGET_VERSION "{lock["version"]}"\n'
        f'#define RECOMP_TARGET_SHA256 "{lock["sha256"]}"\n'
        f"#define RECOMP_TARGET_IMAGE_BASE {lock['imageBase']}UL\n"
        f"#define RECOMP_UNIT_COUNT {len(built)}\n", encoding="utf-8")
    (REPO_ROOT / "recomp/units.cmake").write_text(
        "# Generated by tools/python/recomp_plan.py. Units with reconstructed functions.\n"
        "set(RECOMP_UNITS\n" + "".join(f'  "${{DECOMP_SRC}}/{u}"\n' for u in built) + ")\n", encoding="utf-8")
    print(json.dumps(summary, indent=2))
    return 0


def _common_prefix(a: str, b: str) -> str:
    n = 0
    while n < min(len(a), len(b)) and a[n] == b[n]:
        n += 1
    return a[:n]


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
