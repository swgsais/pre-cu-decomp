"""Join recovered RTTI classes to class definitions in the SWGSource lineage tree.

Usage:
  python tools/python/source_crosswalk.py <lineage-src-root>
    e.g. <lineage-src>

Reads data/rtti/classes.csv and config/base.lock.json; writes
data/crosswalk/class_source.csv and data/crosswalk/summary.json.
The lineage tree is read-only navigation evidence. A match means "a class with
this qualified name is defined there in the later tree", not "same code".
"""

from __future__ import annotations

import csv
import json
import re
import sys
from collections import Counter, defaultdict
from pathlib import Path

from pcu_pe import REPO_ROOT

CLASS_RE = re.compile(
    r"^[ \t]*(?:template\s*<[^>]*>\s*)?(class|struct)\s+(?:[A-Z_]+_API\s+)?([A-Za-z_]\w*)\s*(?:final\s*)?(?=[:{])",
    re.M,
)
NS_RE = re.compile(r"^[ \t]*namespace\s+([A-Za-z_]\w*)\s*\{", re.M)
EXTS = {".h", ".hpp", ".def", ".inl", ".cpp"}


RUNTIME_PREFIXES = ("std::", "stlp_std::", "_STL::", "stdext::", "type_info", "exception", "bad_", "__")
RUNTIME_NAMES = {"logic_error", "runtime_error", "out_of_range", "length_error", "invalid_argument",
                 "domain_error", "overflow_error", "underflow_error", "range_error", "ios_base"}


def template_base(qn: str) -> str:
    """`Foo::Bar<int, X<Y> >` -> `Foo::Bar` (strip outermost template args)."""
    out, depth = [], 0
    for ch in qn:
        if ch == "<":
            depth += 1
        elif ch == ">":
            depth -= 1
        elif depth == 0:
            out.append(ch)
    return "".join(out).strip()


def is_runtime_library(key: str) -> bool:
    return key.startswith(RUNTIME_PREFIXES) or key.split("::")[-1] in RUNTIME_NAMES


def tiebreak(key: str, hits: list[str]) -> str:
    """Pick one definition among several: file stem == class leaf (or outer
    class for nested types), library code over applications/3rd-party, header
    over .cpp. Returns "" unless exactly one candidate ranks best."""
    parts = key.split("::")
    leaf, outer = parts[-1], (parts[-2] if len(parts) > 1 else None)

    def rank(h: str) -> tuple[int, int, int]:
        stem = h.rsplit("/", 1)[-1].rsplit(".", 1)[0]
        name = 0 if stem == leaf else 1 if outer and stem == outer else 2
        app = "/application/" in h or "/server/" in h or (
            h.startswith("external/3rd/") and not h.startswith(("external/3rd/library/ui/",
                                                               "external/3rd/library/udplibrary/",
                                                               "external/3rd/library/soePlatform/")))
        return (name, int(app), int(h.endswith(".cpp")))

    ranked = sorted(hits, key=rank)
    if not ranked or rank(ranked[0])[0] == 2:
        return ""
    if len(ranked) > 1 and rank(ranked[0]) == rank(ranked[1]):
        return ""
    return ranked[0]


def area_of(rel: str) -> str:
    parts = rel.split("/")
    # engine/client/library/clientGame/src/shared/... -> engine/client/clientGame
    if len(parts) >= 4 and parts[2] in ("library", "application"):
        return "/".join(parts[:2] + [parts[3]])
    return "/".join(parts[:3])


def main(argv: list[str]) -> int:
    src_root = Path(argv[1]).resolve()
    base = json.loads((REPO_ROOT / "config" / "base.lock.json").read_text(encoding="utf-8"))

    defs: dict[str, list[str]] = defaultdict(list)
    files = 0
    for p in src_root.rglob("*"):
        if p.suffix.lower() not in EXTS or not p.is_file():
            continue
        rel = p.relative_to(src_root).as_posix()
        if rel.startswith(("compile/", "external/3rd/library/stlport", "external/3rd/library/boost")):
            continue
        files += 1
        try:
            text = p.read_text(encoding="latin-1")
        except OSError:
            continue
        namespaces = NS_RE.findall(text)
        for _, name in CLASS_RE.findall(text):
            defs[name].append(rel)
            if "::" in name:
                defs[name.split("::")[-1]].append(rel)
            for ns in namespaces:  # cheap: also index ns-qualified spelling
                defs[f"{ns}::{name}"].append(rel)

    rows = []
    status_count: Counter = Counter()
    area_count: Counter = Counter()
    with (REPO_ROOT / "data" / "rtti" / "classes.csv").open(encoding="utf-8") as f:
        for c in csv.DictReader(f):
            qn = c["class"]
            key = template_base(qn)
            last = key.split("::")[-1]
            hits = sorted(set(defs.get(key) or defs.get(last) or []))
            headers = [h for h in hits if not h.endswith(".cpp")]
            if is_runtime_library(key):
                status = "runtime-library"
            elif not hits and "::" in key and (defs.get(key.rsplit("::", 1)[0]) or []):
                # Nested type whose outer class exists in the lineage tree:
                # usually declared inside a .cpp under a different spelling.
                status = "nested-of-known"
                hits = sorted(set(defs[key.rsplit("::", 1)[0]]))
            elif not hits:
                status = "binary-only"
            elif len(headers) == 1 or (not headers and len(hits) == 1):
                status = "source-known"
            else:
                status = "ambiguous"
            primary = headers[0] if len(headers) == 1 else (hits[0] if len(hits) == 1 else "")
            resolution = "unique" if primary else ""
            if status == "ambiguous":
                best = tiebreak(key, hits)
                if best:
                    status, primary, resolution = "source-known", best, "tiebreak"
            area = area_of(primary) if primary else ""
            status_count[status] += 1
            if area:
                area_count[area] += 1
            rows.append(
                {
                    "class": qn,
                    "type_descriptor": c["type_descriptor"],
                    "polymorphic": c["polymorphic"],
                    "status": status,
                    "area": area,
                    "definition": primary,
                    "resolution": resolution if status in ("source-known", "nested-of-known") else "",
                    "candidates": ";".join(hits[:6]) if status == "ambiguous" else "",
                }
            )

    out = REPO_ROOT / "data" / "crosswalk"
    out.mkdir(parents=True, exist_ok=True)
    with (out / "class_source.csv").open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        w.writeheader()
        w.writerows(rows)
    summary = {
        "schemaVersion": 1,
        "lineageBase": {"repository": base["repository"], "commit": base["commit"]},
        "lineageFilesIndexed": files,
        "rttiClasses": len(rows),
        "status": dict(status_count.most_common()),
        "topAreas": dict(area_count.most_common(40)),
    }
    (out / "summary.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(summary["status"]))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
