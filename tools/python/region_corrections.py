"""Turn `correction` rows of a region review into review_names audit rows.

Usage:
  python tools/python/region_corrections.py <region-NN.tsv> <out.audit.tsv>

Region reviewers (docs/methods/region-review.md) report a wrong established
name as a row with verdict `correction` and the right name, file and line.
`review_names.py --audit` expects va, file, current_name, current_line,
problem, correct_name, correct_line, evidence; the current name and line come
from the registry. The main merge ignores correction rows.
"""

from __future__ import annotations

import csv
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import symbols  # noqa: E402


def main(argv: list[str]) -> int:
    src, out = argv[0], argv[1]
    reg = symbols.load()
    n = 0
    with open(src, encoding="utf-8") as f, open(out, "w", encoding="utf-8", newline="") as g:
        w = csv.writer(g, delimiter="\t", lineterminator="\n")
        w.writerow(["va", "file", "current_name", "current_line", "problem", "correct_name", "correct_line",
                    "evidence"])
        for r in csv.DictReader(f, delimiter="\t"):
            if r["verdict"] != "correction":
                continue
            key = f"0x{int(r['va'], 16):08X}"
            cur = reg.get(key)
            if not cur:
                continue
            lf, _, ln = cur["lineage"].partition(":")
            w.writerow([key, r["file"] or lf, cur["name"], ln,
                        "wrong-function" if r.get("name") else "no-source-counterpart",
                        r.get("name", ""), r.get("line", ""), r.get("evidence", "")])
            n += 1
        g.write(f"#checked\t{n}\n")
    print(f"{n} correction rows -> {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
