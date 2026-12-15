"""Give 2005-only functions a provisional name that says where they live.

Usage:
  python tools/python/binary_only_names.py <region-dir> [--apply]

Region reviewers mark code that exists only in the 2005 binary with evidence
starting `binary-only:`, and leave the name empty when it cannot be proven.
Such a function still has a known home: the reviewer cites the translation unit
(`file`) it sits in, or the unit is the one its nearest source-anchored
neighbours agree on (link order keeps a unit together), and describes its role. This names each one
`pc_<library>_<unit>_2005_<VA>` (docs/naming.md provisional form), where
`<library>` is the lineage library of the file and `<unit>` its base name, and
keeps the reviewer's description as evidence (`binary-only-unit:<file>;...`),
confidence `tentative`. Rows that already have a name in the registry (proven
by RTTI, a string, or another pass) are left alone, and so are rows without a
file.
"""

from __future__ import annotations

import csv
import glob
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import symbols  # noqa: E402


def slug(s: str) -> str:
    s = re.sub(r"(?<=[a-z0-9])([A-Z])", r"_\1", s)
    return re.sub(r"[^a-z0-9]+", "_", s.lower()).strip("_")


def main(argv: list[str]) -> int:
    apply = "--apply" in argv
    rdir = [a for a in argv if not a.startswith("--")][0]
    reg = symbols.load()
    import bisect
    anchors = sorted((int(k, 16), r["lineage"].rsplit(":", 1)[0]) for k, r in reg.items()
                     if r["lineage"].rsplit(":", 1)[0].endswith(".cpp") and not r["name"].startswith("pc_"))
    akeys = [a for a, _ in anchors]

    def unit_of(va: int) -> str:
        """The .cpp of the nearest anchors on both sides, if they agree (link order keeps a TU together)."""
        i = bisect.bisect_left(akeys, va)
        before = anchors[i - 1][1] if i > 0 and va - anchors[i - 1][0] < 0x20000 else ""
        after = anchors[i][1] if i < len(anchors) and anchors[i][0] - va < 0x20000 else ""
        if before and after and before != after:
            return ""
        return before or after
    n = skipped = 0
    for p in sorted(glob.glob(f"{rdir}/region-[0-9][0-9][0-9].tsv")):
        with open(p, encoding="utf-8") as f:
            for r in csv.DictReader(f, delimiter="\t"):
                ev = (r.get("evidence") or "").strip()
                if not ev.startswith("binary-only") or (r.get("name") or "").strip():
                    continue
                key = f"0x{int(r['va'], 16):08X}"
                cur = reg.get(key)
                if cur and not cur["name"].startswith("pc_"):
                    skipped += 1
                    continue
                fpath = (r.get("file") or "").strip() or unit_of(int(r["va"], 16))
                if not fpath:
                    skipped += 1
                    continue
                parts = fpath.split("/")
                lib = parts[3] if len(parts) > 3 else "misc"
                lib = slug(lib.replace("shared", "").replace("client", "")) or "misc"
                unit = slug(Path(fpath).stem)
                name = f"pc_{lib}_{unit}_2005_{key[2:]}"
                if apply:
                    reg[key] = {"va": key, "name": name, "status": "named", "area": lib, "unit": "",
                                "lineage": "", "evidence": f"binary-only-unit:{fpath};{ev[:300]}",
                                "confidence": "tentative"}
                n += 1
    print(f"binary-only provisional names: {n} (skipped {skipped})")
    if apply:
        symbols.save(reg)
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
