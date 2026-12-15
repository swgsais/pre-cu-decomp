"""Pre-stage a compact research digest for one or more region-review targets.

Usage:
  python tools/python/region_stage.py 002 [013 ...]

For each region this writes under <staged-root>/NNN/ (default: /tmp/qdecomp-staged):
  digest.tsv   one row per target: va, size, prev_name, lineage_hint,
               body (exception-frame lines stripped, capped),
               callers (VA=registry-name), callees (VA=registry-name)
  anchors.tsv  established (non-pc_) registry names in [lo-0x800, hi+0x800],
               so STL instantiations can be attributed without re-scanning
  tasks.txt    short spec: output path, column format, verdicts, rules
  progress.tsv ledger rows (one per target, blank verdict = not done yet)

The digest is the only input a reviewer needs besides the source trees.
Nothing is merged or committed.
"""

from __future__ import annotations

import csv
import json
import os
import re
import sys
from collections import defaultdict
from pathlib import Path

VA_RE = re.compile(r"^0x([0-9A-Fa-f]{8})$")
NOISE = re.compile(
    r"ExceptionList|_STACK|puStack|local_\d+ = (NULL|0x0|puVar\d+|uStack)|"
    r"^\s*//|^\s*\}|^\s*\{|__try|__except|EXCEPTION_REGISTRATION"
)


def reg_map(path):
    out = {}
    with open(path) as f:
        r = csv.reader(f)
        next(r)
        for p in r:
            try:
                v = int(p[0], 16)
            except (ValueError, IndexError):
                continue
            out["%08X" % v] = p[1]
    return out


def string_map(path):
    out = defaultdict(list)
    try:
        f = open(path, errors="replace")
    except OSError:
        return out
    with f:
        next(f, None)
        for line in f:
            p = line.rstrip("\n").split("\t")
            if len(p) < 4:
                continue
            out[p[0][2:].upper()].append(p[3])
    return out


def call_graph(path):
    callers = defaultdict(list)
    callees = {}
    with open(path) as f:
        next(f)
        for line in f:
            p = line.rstrip("\n").split("\t")
            if len(p) < 2:
                continue
            e = p[0][2:].upper()
            cs = p[1].split()
            callees[e] = cs
            for c in cs:
                callers[c].append(e)
    return callers, callees


def compact_body(cfile, cap=14):
    lines = []
    for raw in open(cfile, errors="replace").read().splitlines():
        if NOISE.search(raw):
            continue
        s = raw.strip()
        if s and s not in ("{", "}"):
            lines.append(s)
        if len(lines) >= cap:
            break
    return lines


def main(argv):
    staged_root = Path(os.environ.get("QDECOMP_STAGED", "/tmp/qdecomp-staged"))
    regions_dir = Path(os.environ.get("QDECOMP_REGIONS", "<decomp-vault>/work/region"))
    reg_path = Path(os.environ.get("QDECOMP_REGISTRY", "<rig>/repo/symbols/functions.csv"))
    cg_path = Path("<decomp-vault>/raw-exports/call-graph.tsv")
    ids = [a.zfill(3) for a in argv]
    if not ids:
        sys.exit(__doc__)

    reg = reg_map(reg_path)
    callers, callees = call_graph(cg_path)
    strings = string_map("<decomp-vault>/raw-exports/function-strings.tsv")

    for n in ids:
        meta = json.loads((regions_dir / f"region-{n}.json").read_text())
        seq = meta["sequence"]
        targets = [e for e in seq if not e["name"] or e["name"].startswith("pc_")]
        lo = int(seq[0]["va"], 16) - 0x800
        hi = int(seq[-1]["va"], 16) + 0x800
        out = staged_root / n
        out.mkdir(parents=True, exist_ok=True)

        # neighbouring established entries (targets + their 3 neighbours) give
        # the likely source file: one translation unit per file, link order.
        neigh = {}
        for e in seq:
            if e.get("lineage") and not (not e["name"] or e["name"].startswith("pc_")):
                neigh[e["va"]] = e["lineage"]

        with open(out / "digest.tsv", "w") as f:
            f.write("va\tsize\tprev_name\tlineage\tneighbour_lineages\tstrings\tbody\tcallers\tcallees\n")
            for e in targets:
                k = e["va"][2:].upper()
                cl = " ".join("%s=%s" % (c, reg.get(c, "?")[:40]) for c in callers[k][:14])
                ca = " ".join("%s=%s" % (c, reg.get(c, "?")[:34]) for c in callees.get(k, [])[:14])
                body = " | ".join(compact_body(e.get("c", "")) if e.get("c") else ["(no body file)"])
                # strings this function references (often the function's own
                # assert/warning text, which usually contains its name)
                strs = " ".join(s[:40] for s in strings[k][:8])
                # lineage of established neighbours within 0x300 on either side
                va = int(e["va"], 16)
                nl = " ".join(sorted({v for a, v in neigh.items()
                                      if 0 < abs(int(a, 16) - va) <= 0x300})[:6])
                f.write("\t".join([e["va"], str(e["size"]), e["name"], e.get("lineage", ""),
                                   nl, strs, body, cl, ca]) + "\n")

        with open(out / "anchors.tsv", "w") as f:
            f.write("va\tname\n")
            for va, name in sorted((int(k, 16), v) for k, v in reg.items() if v and not v.startswith("pc_")):
                if lo <= va < hi:
                    f.write("%#x\t%s\n" % (va, name))

        (out / "tasks.txt").write_text(
            f"Region {n}: {len(targets)} targets (see digest.tsv).\n"
            f"Output file (append rows in batches of 5-10, real tabs): "
            f"{Path('<rig>/repo/review-out') / n / f'region-{n}.tsv'}\n"
            "Header (first line): va\tverdict\tname\tfile\tline\tevidence\n"
            "Verdicts: match-strong | match-weak | no-source-counterpart | unknown | correction\n"
            "Rules: match-* needs name + source file:line where the method leaf appears on that line.\n"
            "no-source-counterpart/unknown: file and line may be empty.\n"
            "Name format: no parameter lists; operators without spaces (except 'operator new'); "
            "keep template instance arguments. Lineage trees (read-only):\n"
            "  <lineage-src>   <lineage-upstream-src>\n"
            "Never read <repo>. No command substitution in bash.\n"
        )

        with open(out / "progress.tsv", "w") as f:
            f.write("va\tverdict\n")
            for e in targets:
                f.write("%s\t\n" % e["va"])
        print(f"[{n}] staged: {len(targets)} targets, "
              f"{sum(1 for k, v in reg.items() if v and not v.startswith('pc_') and lo <= int(k, 16) < hi)} anchors -> {out}")


if __name__ == "__main__":
    main(sys.argv[1:])
