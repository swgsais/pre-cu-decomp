"""Choose the right overload's line for rows named by name only.

Usage:
  python tools/python/overload_lines.py <source-calls.tsv> [--apply]

The call-graph and string passes identify a lineage function by name and
stored the line of the first definition with that name. For an overloaded
name that is the wrong line whenever the binary function is another
overload (body review found this in many files), and a wrong line is a wrong
anchor for the layout passes.

For every row whose name has several definitions in its lineage file, the
line is chosen by source order: the definition whose line lies strictly
between the lines of the nearest anchored functions of the same file below
and above the row's address. When exactly one overload fits, the row gets
that line; when none or several fit, the line is removed and only the file
kept. Rows from body review are left alone.
"""

from __future__ import annotations

import bisect
import sys
from collections import Counter, defaultdict

import symbols as registry
from callgraph_names import canon, load_source

SOURCES = ("callgraph-lineage", "string-lineage", "library-region", "tu-witness-aligned", "rtti-slot",
           "ctor-dtor", "manual-review")


def main(argv: list[str]) -> int:
    args = [a for a in argv[1:] if not a.startswith("--")]
    if not args:
        print(__doc__)
        return 2
    defs, _ = load_source(args[0])
    by_file: dict[tuple[str, str], list[int]] = defaultdict(list)
    for n, rows in defs.items():
        for d in rows:
            by_file[(d["file"], n)].append(int(d["line"]))
    reg = registry.load()
    anchors: dict[str, list[tuple[int, int]]] = defaultdict(list)
    for k, r in reg.items():
        f, _, ln = r["lineage"].partition(":")
        if f.endswith(".cpp") and ln.isdigit():
            anchors[f].append((int(k, 16), int(ln)))
    for f in anchors:
        anchors[f].sort()
    stats = Counter()
    for k, r in reg.items():
        if r["evidence"].split(";")[0].split(":")[0] not in SOURCES:
            continue
        f, _, ln = r["lineage"].partition(":")
        if not f.endswith(".cpp") or not ln.isdigit():
            continue
        lines = sorted(set(by_file.get((f, canon(r["name"])), [])))
        if len(lines) < 2:
            continue
        va = int(k, 16)
        al = [a for a in anchors[f] if a[0] != va]
        i = bisect.bisect_left(al, (va, 0))
        lo = al[i - 1][1] if i > 0 else -1
        hi = al[i][1] if i < len(al) else 10**9
        fit = [x for x in lines if lo < x < hi]
        if len(fit) == 1:
            if fit[0] != int(ln):
                r["lineage"] = f"{f}:{fit[0]}"
                stats["line-corrected"] += 1
            else:
                stats["line-confirmed"] += 1
        else:
            r["lineage"] = f
            stats["line-removed-ambiguous"] += 1
    print(dict(stats))
    if "--apply" in argv:
        registry.save(reg)
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
