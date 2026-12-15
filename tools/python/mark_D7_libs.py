"""Mark the D7 library functions as reconstructed.

Covers the eleven D7 areas (all pass the 32-bit -fsyntax-only check):
  - engine/client/library/clientAnimation
  - engine/client/library/clientAudio
  - engine/client/library/clientGraphics
  - engine/client/library/clientObject
  - engine/client/library/clientParticle
  - engine/client/library/clientSkeletalAnimation
  - engine/client/library/clientTerrain
  - engine/client/library/clientTextureRenderer
  - engine/shared/library/sharedCollision
  - engine/shared/library/sharedImage
  - engine/shared/library/sharedTerrain

Two matching signals, both restricted to reconstructed D7 .cpp files under
src/ (a function is only marked when its target unit exists on disk):

  1. Crosswalk class -> unit (the recomp_plan algorithm): captures polymorphic
     and nested/namespace classes.
  2. File-stem prefix (Class::method where Class == the .cpp stem): captures
     non-polymorphic top-level classes that are absent from the RTTI crosswalk
     (ConfigClientAnimation, Audio, ...).

Known limitation: a class split across several .cpp files has its methods
attributed to the class's home file only; the satellite files get no
reconstructed function and therefore do not enter units.cmake. Files whose
methods are all inlined / absent from the registry are likewise unmarked.
This mirrors the crosswalk limitation, not a regression.

Usage:
  python tools/python/mark_D7_libs.py <lineage-src-root>
"""

from __future__ import annotations

import csv
import sys
from collections import defaultdict
from pathlib import Path

sys.path.insert(0, "tools/python")
import symbols as registry
from recomp_plan import REPO_ROOT


D7 = [
    "engine/client/library/clientAnimation/",
    "engine/client/library/clientAudio/",
    "engine/client/library/clientGraphics/",
    "engine/client/library/clientObject/",
    "engine/client/library/clientParticle/",
    "engine/client/library/clientSkeletalAnimation/",
    "engine/client/library/clientTerrain/",
    "engine/client/library/clientTextureRenderer/",
    "engine/shared/library/sharedCollision/",
    "engine/shared/library/sharedImage/",
    "engine/shared/library/sharedTerrain/",
]

TAG = "reconstructed:2026-12-02;syntax:g++-m32"


def class_of(name: str) -> str:
    depth, cut = 0, -1
    for i, ch in enumerate(name):
        if ch == "<":
            depth += 1
        elif ch == ">":
            depth -= 1
        elif depth == 0 and name.startswith("::", i):
            cut = i
    return name[:cut] if cut > 0 else ""


def topclass(name: str) -> str:
    i = name.find("::")
    return name[:i] if i > 0 else ""


def main(argv: list[str]) -> int:
    src_root = Path(argv[1]).resolve()

    # ---- class -> unit exactly as recomp_plan.main computes it ----
    cpp_by_stem: dict[str, list[str]] = defaultdict(list)
    for p in src_root.rglob("*.cpp"):
        rel = p.relative_to(src_root).as_posix()
        if not rel.startswith(("compile/", "external/3rd/library/stlport", "external/3rd/library/boost")):
            cpp_by_stem[p.stem].append(rel)
    cpp_lower = {p.relative_to(src_root).as_posix().lower() for p in src_root.rglob("*.cpp")}

    def unit_for(definition: str, cls: str) -> str:
        if definition.endswith(".cpp"):
            return definition
        d, stem = definition.rsplit("/", 1)[0], cls.split("::")[0].split("<")[0]
        cand = f"{d}/{stem}.cpp"
        if (src_root / cand).exists() or cand.lower() in cpp_lower:
            return cand
        lib = "/".join(definition.split("/")[:4])
        hits = [c for c in cpp_by_stem.get(stem, []) if c.startswith(lib)] or cpp_by_stem.get(stem, [])
        return hits[0] if len(hits) == 1 else ""

    def common_prefix(a: str, b: str) -> str:
        n = 0
        while n < min(len(a), len(b)) and a[n] == b[n]:
            n += 1
        return a[:n]

    xw = {r["class"]: r for r in csv.DictReader(open(REPO_ROOT / "data/crosswalk/class_source.csv", encoding="utf-8"))}
    class_unit: dict[str, str] = {}
    for cls, r in xw.items():
        top = cls.split("::")[0].split("<")[0]
        if r["status"] in ("source-known", "nested-of-known") and r["definition"]:
            u = unit_for(r["definition"], top)
            if u:
                class_unit[cls] = u
    known = sorted(((c, v) for c, v in class_unit.items() if "::" not in c), key=lambda x: -len(x[0]))
    for cls, r in xw.items():
        if r["status"] != "binary-only":
            continue
        top = cls.split("::")[0]
        best = max(known, key=lambda kv: len(common_prefix(kv[0], top)), default=None)
        if best and len(common_prefix(best[0], top)) >= 6:
            d = best[1].rsplit("/", 1)[0]
            class_unit[cls] = f"{d}/{top}.cpp"
    class_of_unit = {c: u for c, u in class_unit.items()}

    # ---- reconstructed D7 .cpp files (the units that exist on disk) ----
    recon_files: set[str] = set()
    for pref in D7:
        for p in (REPO_ROOT / "src").rglob("*.cpp"):
            s = p.relative_to(REPO_ROOT).as_posix()
            if s.startswith("src/" + pref):
                recon_files.add(s)
    # Stems are matched case-insensitively: registry class names and lineage
    # file stems can disagree on case, and the build runs on case-insensitive
    # filesystems where they are the same file.
    stem_to_files: dict[str, set[str]] = defaultdict(set)
    for s in recon_files:
        stem_to_files[Path(s).stem.lower()].add(s)
    collisions = {st: fs for st, fs in stem_to_files.items() if len(fs) > 1}
    if collisions:
        raise SystemExit(f"stem collision within D7 (ambiguous prefix match): {collisions}")

    reg = registry.load()
    marked = 0
    per_unit: dict[str, int] = defaultdict(int)
    by_signal = {"crosswalk": 0, "prefix": 0}
    for va, f in reg.items():
        if f.get("status") in ("reconstructed", "verified"):
            continue
        name = f.get("name", "")
        target = None
        cls = class_of(name)
        u = class_of_unit.get(cls) or class_of_unit.get(cls.split("<")[0])
        if u and ("src/" + u) in recon_files:
            target = "src/" + u
            by_signal["crosswalk"] += 1
        if not target:
            fs = stem_to_files.get(topclass(name).lower())
            if fs and len(fs) == 1:
                target = next(iter(fs))
                by_signal["prefix"] += 1
        if not target:
            continue
        f["status"] = "reconstructed"
        f["unit"] = target
        ev = f.get("evidence", "")
        if TAG not in ev:
            f["evidence"] = (ev + ";" if ev else "") + TAG
        per_unit[target] += 1
        marked += 1

    registry.save(reg)
    print(f"marked {marked} functions across {len(per_unit)} units "
          f"(crosswalk {by_signal['crosswalk']}, prefix {by_signal['prefix']})")
    for pref in D7:
        files = {s for s in recon_files if s.startswith("src/" + pref)}
        marked_u = {u for u in per_unit if u.startswith("src/" + pref)}
        print(f"  {pref}: {len(marked_u)}/{len(files)} units marked, "
              f"{sum(n for u, n in per_unit.items() if u.startswith('src/' + pref))} fns")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
