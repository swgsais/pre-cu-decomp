"""Name `jmp`-only functions from the lineage functions that do nothing but forward.

Usage:
  python tools/python/thunk_names.py <SwgClient.exe> <source-calls.tsv> [--apply]

The compiler turns a function whose whole body is one tail call into a single
`jmp target` (for example `NetworkScene::quit` -> `jmp Scene::quit`,
`ClientTextManager::saveUserSettings` -> `jmp save`). Ghidra marks such a
function as a thunk. The review packets leave thunks out, so 708 of them were
unnamed.

For an unnamed local thunk T (`E9 rel32`; import thunks `FF 25` are named
from the import table) whose target already has an original name N:

- the candidates are lineage definitions whose body is exactly one call, to N
  (any spelling: qualified, bare or member);
- a candidate's file must be the lineage file of T's nearest originally named
  neighbour before or after it (link order keeps a file's functions together);
- the candidate must not already be in the registry at that file:line, and
  must be the only remaining one.

Evidence `thunk-forwarder:<target VA>`, confidence `strong` when the
forwarder's file is the file on both sides, otherwise `tentative`.
"""

from __future__ import annotations

import bisect
import csv
import json
import struct
import sys
from collections import defaultdict
from pathlib import Path

import pefile

sys.path.insert(0, str(Path(__file__).resolve().parent))
import symbols  # noqa: E402
from pcu_pe import REPO_ROOT  # noqa: E402

csv.field_size_limit(1 << 30)


def bare(name: str) -> str:
    depth = 0
    out = ""
    for ch in name:
        depth += ch == "<"
        depth -= ch == ">"
        if depth == 0 and ch != ">":
            out += ch
    return out.split("::")[-1]


def main(argv: list[str]) -> int:
    apply = "--apply" in argv
    exe, source_calls = [a for a in argv if not a.startswith("--")][:2]
    pe = pefile.PE(exe, fast_load=True)
    base = pe.OPTIONAL_HEADER.ImageBase
    with open(REPO_ROOT / "data/target/functions.csv", encoding="utf-8") as f:
        table = {int(r["va"], 16): r for r in csv.DictReader(f)}
    reg = symbols.load()
    bad = symbols.rejected_pairs()

    # forwarders: definitions with exactly one call, keyed by the called bare name
    fwd = defaultdict(list)
    with open(source_calls, encoding="utf-8") as f:
        for r in csv.DictReader(f, delimiter="\t"):
            calls = (r.get("calls") or "").split()
            if len(calls) != 1 or not r["file"].endswith(".cpp"):
                continue
            kind, _, callee = calls[0].partition(":")
            if kind in ("n", "i"):
                continue
            fwd[bare(callee)].append(r)
    used = {(r["name"], r["lineage"]) for r in reg.values()}

    named = sorted((int(k, 16), r) for k, r in reg.items()
                   if not r["name"].startswith("pc_") and r["lineage"].partition(":")[0].endswith(".cpp"))
    keys = [k for k, _ in named]

    out = {}
    stats = defaultdict(int)
    for va, t in sorted(table.items()):
        if t["kind"] != "thunk" or f"0x{va:08X}" in reg:
            continue
        stats["unnamed thunks"] += 1
        raw = pe.get_data(va - base, 5)
        if raw[0] != 0xE9:
            stats["not a local jmp"] += 1
            continue
        target = va + 5 + struct.unpack_from("<i", raw, 1)[0]
        tr = reg.get(f"0x{target:08X}")
        if not tr or tr["name"].startswith("pc_"):
            stats["target unnamed"] += 1
            continue
        i = bisect.bisect_left(keys, va)
        before = named[i - 1][1]["lineage"].partition(":")[0] if i > 0 else ""
        after = named[i][1]["lineage"].partition(":")[0] if i < len(named) else ""
        cands = [r for r in fwd.get(bare(tr["name"]), [])
                 if r["file"] in (before, after) and (r["name"], f"{r['file']}:{r['line']}") not in used]
        names = {(r["name"], r["file"], r["line"]) for r in cands}
        if len(names) != 1:
            stats["no unique forwarder" if not names else "ambiguous forwarder"] += 1
            continue
        name, file, line = names.pop()
        if (f"0x{va:08X}", name) in bad:
            stats["rejected before"] += 1
            continue
        conf = "strong" if before == after == file else "tentative"
        out[va] = (name, f"{file}:{line}", f"thunk-forwarder:0x{target:08X}", conf)
    # one definition may only name one thunk
    by_def = defaultdict(list)
    for va, v in out.items():
        by_def[(v[0], v[1])].append(va)
    for k, vas in by_def.items():
        if len(vas) > 1:
            for va in vas:
                del out[va]
            stats["definition claimed twice"] += len(vas)
    stats["named"] = len(out)
    print(dict(stats))
    for va, (n, lin, ev, conf) in sorted(out.items())[:12]:
        print(f"  0x{va:08X} {n} {lin} {conf}")
    if apply:
        for va, (n, lin, ev, conf) in out.items():
            key = f"0x{va:08X}"
            reg[key] = {"va": key, "name": n, "status": "named", "area": "", "unit": "", "lineage": lin,
                        "evidence": ev, "confidence": conf}
        symbols.save(reg)
        print(f"registry -> {len(reg)} rows")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
