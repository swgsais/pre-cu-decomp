"""Write per-source-file work packets for body review.

Usage:
  python tools/python/review_packets.py <source-calls.tsv> <decompiled-dir> <lineage-src-root> <out-dir> [<results-dir>]

One JSON packet per lineage `.cpp` that has at least three named functions
with a source line. A packet holds:
  file, source          lineage path (relative and absolute)
  sequence              the target's functions in address order over the
                        file's range plus MARGIN functions on each side; named
                        entries carry name, line (when from this file) and
                        other_file; unnamed entries carry size, the path of
                        the decompiled C and, when present, the provisional
                        role name they hold
  unmatched_definitions definitions of the file (name, line) not held by a
                        named entry
  unnamed               number of entries to identify
Static-initializer functions and thunks are left out. Files already present
in <results-dir>/*.tsv are skipped. Packets go to the vault; a reviewer
writes <batch>.tsv and <batch>.audit.tsv, merged by review_names.py.
"""

from __future__ import annotations

import bisect
import csv
import glob
import json
import sys
from collections import defaultdict
from pathlib import Path

from pcu_pe import REPO_ROOT

import symbols as registry
from callgraph_names import canon, load_source

MARGIN = 6
MAX_SPAN = 0x40000
MAX_UNNAMED = 45


def main(argv: list[str]) -> int:
    if len(argv) < 5:
        print(__doc__)
        return 2
    decomp, src_root, out = argv[2].rstrip("/"), argv[3].rstrip("/"), Path(argv[4])
    out.mkdir(parents=True, exist_ok=True)
    for old in out.glob("*.json"):
        old.unlink()
    done = set()
    if len(argv) > 5:
        for p in glob.glob(argv[5].rstrip("/") + "/*.tsv"):
            if p.endswith(".audit.tsv"):
                continue
            with open(p, encoding="utf-8") as f:
                done |= {r["file"] for r in csv.DictReader(f, delimiter="\t")}
    reg = registry.load()
    with open(REPO_ROOT / "data/target/functions.csv", encoding="utf-8") as f:
        table = {int(r["va"], 16): r for r in csv.DictReader(f)}
    generated = {int(k, 16) for k, r in reg.items() if r["evidence"].startswith("crt-init-table")}
    vas = sorted(v for v, r in table.items() if r["kind"] != "thunk" and v not in generated)
    defs, _ = load_source(argv[1])
    file_defs: dict[str, list[tuple[int, str]]] = defaultdict(list)
    for n, rows in defs.items():
        for r in rows:
            if r["file"].endswith(".cpp"):
                file_defs[r["file"]].append((int(r["line"]), n))
    anchors: dict[str, list[int]] = defaultdict(list)
    for k, r in reg.items():
        f, _, ln = r["lineage"].partition(":")
        if f.endswith(".cpp") and ln.isdigit() and not r["name"].startswith("pc_"):
            anchors[f].append(int(k, 16))
    packets = []
    for f, al in anchors.items():
        if len(al) < 3 or f in done:
            continue
        lo, hi = min(al), max(al)
        if hi - lo > MAX_SPAN:
            continue
        i0 = max(0, bisect.bisect_left(vas, lo) - MARGIN)
        i1 = bisect.bisect_right(vas, hi) + MARGIN
        seq, used, unnamed = [], set(), 0
        for v in vas[i0:i1]:
            r = reg.get(f"0x{v:08X}")
            if r and not r["name"].startswith("pc_"):
                lf, _, ln = r["lineage"].partition(":")
                seq.append({"va": f"0x{v:08X}", "name": r["name"], "line": ln if lf == f else "",
                            "other_file": "" if lf in (f, "") else lf.split("/")[-1]})
                if lf == f:
                    used.add((canon(r["name"]), ln))
            else:
                e = {"va": f"0x{v:08X}", "name": "", "size": int(table[v]["size"]),
                     "c": f"{decomp}/{v >> 16:04X}/{v:08X}.c"}
                if r:
                    e["provisional_role"] = r["name"]
                seq.append(e)
                unnamed += 1
        cand = [{"line": ln, "name": n} for ln, n in sorted(file_defs[f]) if (n, str(ln)) not in used]
        if unnamed and cand and unnamed <= MAX_UNNAMED:
            packets.append({"file": f, "source": f"{src_root}/{f}", "unnamed": unnamed, "sequence": seq,
                            "unmatched_definitions": cand})
    packets.sort(key=lambda p: (p["unnamed"], p["file"]))
    for i, p in enumerate(packets):
        (out / f"{i:04d}.json").write_text(json.dumps(p, indent=0), encoding="utf-8")
    print(f"packets={len(packets)} functions={sum(p['unnamed'] for p in packets)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
