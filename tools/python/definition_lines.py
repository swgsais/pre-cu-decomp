"""Point registry rows at the definition, not the declaration.

Usage:
  python tools/python/definition_lines.py <source-calls.tsv> [--apply]

Rows named from vtables (`rtti-slot`) record where the virtual is declared:
a line inside the class body, or the header. Constructor/destructor and
install-idiom rows record no lineage at all. The layout passes use lineage
lines as anchors, so a declaration line is a wrong anchor and a missing one
is a lost anchor.

For every such row whose name has exactly one out-of-line definition in the
lineage `.cpp` files (no overloads, one file), the lineage becomes that
`file:line`. Rows reviewed by hand (`body-review`) and rows that already
point at that definition are left alone. Template instances and compiler
generated `deleting_destructor` rows are skipped.

A row whose lineage names another file is moved to the `.cpp` that surrounds
it in the binary (nearest anchored neighbours on both sides) when that file
defines the same name exactly once.
"""

from __future__ import annotations

import sys
from collections import Counter

import symbols as registry
from callgraph_names import canon, load_source

SOURCES = ("rtti-slot", "ctor-dtor", "install-idiom", "string-anchor", "callgraph-lineage", "string-lineage",
           "deleting-dtor-shape", "manual-review", "manual-disassembly")


def main(argv: list[str]) -> int:
    args = [a for a in argv[1:] if not a.startswith("--")]
    if not args:
        print(__doc__)
        return 2
    defs, _ = load_source(args[0])
    reg = registry.load()
    changed = Counter()
    for key, r in reg.items():
        ev = r["evidence"].split(";")[0].split(":")[0]
        if ev not in SOURCES or r["name"].startswith("pc_") or "<" in r["name"]:
            continue
        cn = canon(r["name"])
        if not cn:
            continue
        rows = [d for d in defs.get(cn, ()) if d["file"].endswith(".cpp")]
        if len(rows) != 1 or len(defs.get(cn, ())) != 1:
            continue
        want = f"{rows[0]['file']}:{rows[0]['line']}"
        if r["lineage"] == want:
            continue
        cur_file = r["lineage"].split(":")[0]
        kind = ("added" if not r["lineage"] else "declaration-line" if cur_file == rows[0]["file"]
                else "header-to-cpp" if cur_file.endswith((".h", ".inl", ".hpp")) else "other-file")
        if kind == "other-file":
            changed["skipped-other-file"] += 1
            continue
        changed[kind] += 1
        r["lineage"] = want
    # Rows whose name is right but whose lineage points at another file that
    # also defines that leaf (nested classes such as LocalShaderPrimitive exist in
    # many files): when the nearest anchored neighbours on both sides belong to
    # one .cpp that defines the same qualified tail, move the row there.
    import bisect
    marks = sorted((int(k, 16), r["lineage"].split(":")[0]) for k, r in reg.items()
                   if r["lineage"].split(":")[0].endswith(".cpp"))
    mvas = [m[0] for m in marks]
    by_file_name: dict[tuple[str, str], list[str]] = {}
    for n, rows in defs.items():
        for d in rows:
            if d["file"].endswith(".cpp"):
                by_file_name.setdefault((d["file"], n.split("::", 1)[-1] if n.count("::") > 1 else n), []).append(d["line"])
    for key, r in reg.items():
        if r["name"].startswith("pc_") or r["evidence"].startswith("body-review"):
            continue
        cur = r["lineage"].split(":")[0]
        va = int(key, 16)
        i = bisect.bisect_left(mvas, va)
        prev = next((marks[j][1] for j in range(i - 1, max(-1, i - 4), -1) if marks[j][0] != va), None)
        nxt = next((marks[j][1] for j in range(i, min(len(marks), i + 4)) if marks[j][0] != va), None)
        if not prev or prev != nxt or prev == cur:
            continue
        cn = canon(r["name"])
        tail = cn.split("::", 1)[-1] if cn.count("::") > 1 else cn
        lines = by_file_name.get((prev, tail)) or by_file_name.get((prev, cn))
        if lines and len(lines) == 1:
            r["lineage"] = f"{prev}:{lines[0]}"
            changed["moved-to-surrounding-file"] += 1
    print(dict(changed))
    if "--apply" in argv:
        registry.save(reg)
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
