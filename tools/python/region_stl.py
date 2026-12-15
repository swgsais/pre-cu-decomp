"""Collect STLport and CRT names from region-review rows into an stl/crt merge file.

Usage:
  python tools/python/region_stl.py <out.tsv> <region-NN.tsv> ...

Region reviewers name STLport template instances
(`_STL::vector<DynamicVariableLocationData>::erase`) and the occasional CRT
function (`strtod`). These have no engine-lineage definition, so the rows carry
the verdict `no-source-counterpart` and `review_names.py` skips them. This
writes them in the layout that `crt_names.py --kind=stl` merges (va, name,
confidence, source_file, evidence), so they get evidence
`stl-review:<file>`. Rows are taken when the name starts with `_STL::` or
`boost::`, is a known CRT symbol, or is a template instance (`<` in the name)
with a cited source file, such as `MessageDispatch::Transceiver<...>` members
and `PointerDeleter::operator()<T*>` that reviewers rated no-source-counterpart
because the definition is a template, not a per-type function.
"""

from __future__ import annotations

import csv
import sys

CRT = {"strtod", "strtol", "strtoul", "atoi", "atof", "sprintf", "memcpy", "memmove", "memset", "strlen",
       "strcmp", "strcpy", "malloc", "free", "realloc", "calloc"}


def main(argv: list[str]) -> int:
    out, paths = argv[0], argv[1:]
    n = 0
    with open(out, "w", encoding="utf-8", newline="") as g:
        w = csv.writer(g, delimiter="\t", lineterminator="\n")
        w.writerow(["va", "name", "confidence", "source_file", "evidence"])
        for p in paths:
            with open(p, encoding="utf-8") as f:
                for r in csv.DictReader(f, delimiter="\t"):
                    name = (r.get("name") or "").strip()
                    if r.get("verdict") != "no-source-counterpart" or not name:
                        continue
                    lib = name.startswith(("_STL::", "boost::")) or name in CRT
                    tmpl = "<" in name and (r.get("file") or "").strip()
                    if not (lib or tmpl):
                        continue
                    src = (r.get("file") or "").rsplit("/", 1)[-1]
                    w.writerow([r["va"], name, "strong", src, "region-review: " + (r.get("evidence") or "")])
                    n += 1
    print(f"{n} STLport/CRT names -> {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
