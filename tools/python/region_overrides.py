"""Apply region-review names that the normal merge leaves out.

Usage:
  python tools/python/region_overrides.py <region-NN.tsv> ... [--apply]

The normal merge only fills unnamed and `pc_` registry rows from the
no-source-counterpart (library) rows. A reviewer can also name a function that
the registry already has under a different engine name. That happens when the
region JSON showed the entry as unnamed but a later automatic pass named it,
usually with a call-graph guess that the body disproves (an inline header
getter given the address of an STL helper). For each library or
template-instance row, and for each match-strong row over a tentative
automatic name, whose name differs from a registry name that is not `pc_`, this replaces the registry name and records the old one in
`rejected_names.csv`. It skips a row when the new name is already used
elsewhere, and it never touches names whose evidence is lib-signature or export.
"""

from __future__ import annotations

import csv
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import symbols  # noqa: E402
from normalize_template_names import normalize, unrebind_proxy  # noqa: E402

PROTECTED = ("lib-signature", "export")


def main(argv: list[str]) -> int:
    apply = "--apply" in argv
    paths = [a for a in argv if a != "--apply"]
    reg = symbols.load()
    byva = {r["va"].upper(): r for r in reg.values()}
    used = {r["name"] for r in reg.values()}
    done = 0
    for p in paths:
        tag = Path(p).stem
        with open(p, encoding="utf-8") as f:
            for row in csv.DictReader(f, delimiter="\t"):
                name = (row.get("name") or "").strip()
                verdict = row.get("verdict")
                if not name or verdict not in ("no-source-counterpart", "match-strong"):
                    continue
                lib = name.startswith(("_STL::", "boost::")) or ("<" in name and (row.get("file") or "").strip())
                if verdict == "no-source-counterpart" and not lib:
                    continue
                new = unrebind_proxy(normalize(name))
                r = byva.get(row["va"].upper())
                if not r or not r["name"] or r["name"].startswith("pc_") or r["name"] == new:
                    continue
                # a match-strong body review only overrides a tentative automatic guess
                if verdict == "match-strong" and r.get("confidence") != "tentative":
                    continue
                if any(t in r["evidence"] for t in PROTECTED) or new in used:
                    print(f"skip {row['va']} {r['name'][:50]}")
                    continue
                print(f"{tag} {row['va']} {r['name'][:60]} -> {new[:70]}")
                if apply:
                    symbols.reject([(r["va"], r["name"], "region-review:wrong-function")])
                    line = (row.get("line") or "").strip()
                    lin = f"{row.get('file','').strip()}:{line}" if line else row.get("file", "").strip()
                    r.update(name=new, lineage=lin, confidence="strong",
                             evidence=f"stl-review;{tag} correction;was:{r['name']}")
                    used.add(new)
                done += 1
    print(f"overrides: {done}")
    if apply:
        symbols.save(reg)
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
