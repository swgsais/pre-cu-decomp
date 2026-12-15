"""Name functions from string literals shared with exactly one lineage body.

Usage:
  python tools/python/string_names.py <source-calls.tsv> <function-strings.tsv> [--apply] [--validate]

Inputs (vault):
  source-calls.tsv      tools/python/source_calls.py (column `strings`)
  function-strings.tsv  tools/ghidra/ExportFunctionStrings.java

A string is *discriminating* when exactly one lineage definition uses it and
exactly one target function references it. Each such string votes
"this function is that definition". A function is named when

  - at least MIN_STRINGS discriminating strings vote for the same definition
    (one is enough when the string is at least LONG_STRING characters), and
  - no vote disagrees, and
  - the definition name is free and claimed by this address only.

--validate reports, for functions that already have a registry name, how
often the string vote agrees with it. Evidence tag: `string-lineage;strings=N`.
"""

from __future__ import annotations

import csv
import json
import sys
from collections import Counter, defaultdict

from pcu_pe import REPO_ROOT

import symbols as registry

MIN_STRINGS = int(__import__("os").environ.get("STR_MIN", "2"))
LONG_STRING = int(__import__("os").environ.get("STR_LONG", "12"))


def strip_targs(name: str) -> str:
    out, depth = [], 0
    for ch in name:
        if ch == "<":
            depth += 1
        elif ch == ">":
            depth -= 1
        elif depth == 0:
            out.append(ch)
    return "".join(out)


def main(argv: list[str]) -> int:
    args = [a for a in argv[1:] if not a.startswith("--")]
    if len(args) < 2:
        print(__doc__)
        return 2
    csv.field_size_limit(10**9)
    src: dict[str, set[str]] = defaultdict(set)  # string -> definition names
    where: dict[str, str] = {}
    ndefs = Counter()
    with open(args[0], encoding="utf-8", newline="") as f:
        for r in csv.DictReader(f, delimiter="\t"):
            ndefs[r["name"]] += 1
            where.setdefault(r["name"], f"{r['file']}:{r['line']}")
            if r["strings"]:
                for s in json.loads(r["strings"]):
                    src[s].add(r["name"])
    binf: dict[str, set[int]] = defaultdict(set)  # string -> function entries
    with open(args[1], encoding="utf-8") as f:
        next(f)
        for line in f:
            e, _va, _kind, text = line.rstrip("\n").split("\t", 3)
            binf[json.loads(text)].add(int(e, 16))

    votes: dict[int, Counter] = defaultdict(Counter)
    longest: dict[tuple[int, str], int] = defaultdict(int)
    for s, fns in binf.items():
        names = src.get(s)
        if not names or len(names) != 1 or len(fns) != 1:
            continue
        n, va = next(iter(names)), next(iter(fns))
        if ndefs[n] != 1:
            continue  # overloaded: the name alone does not identify the body
        votes[va][n] += 1
        longest[(va, n)] = max(longest[(va, n)], len(s))

    reg = registry.load()
    named = {int(k, 16): r["name"] for k, r in reg.items() if r["status"] != "unmapped"}
    held = Counter(strip_targs(n) for n in named.values())

    picks: dict[int, tuple[str, int]] = {}
    for va, ctr in votes.items():
        if len(ctr) != 1:
            continue
        n, cnt = next(iter(ctr.items()))
        if cnt < MIN_STRINGS and longest[(va, n)] < LONG_STRING:
            continue
        picks[va] = (n, cnt)
    claim = Counter(n for n, _ in picks.values())
    picks = {va: t for va, t in picks.items() if claim[t[0]] == 1}

    if "--validate" in argv:
        both = [va for va in picks if va in named]
        ok = [va for va in both if strip_targs(named[va]) == picks[va][0]]
        print(json.dumps({"candidates": len(picks), "alreadyNamed": len(both), "agree": len(ok),
                          "precision": round(len(ok) / len(both), 4) if both else None}, indent=1))
        for va in both:
            if va not in ok:
                print(f"  mismatch 0x{va:08X} registry={named[va]} strings={picks[va]}")
        return 0

    new = {va: t for va, t in picks.items() if va not in named and not held[t[0]]}
    print(f"candidates={len(picks)} new={len(new)}")
    if "--apply" in argv:
        for va, (n, cnt) in sorted(new.items()):
            if registry.has_bad_space(n):
                continue
            key = f"0x{va:08X}"
            reg[key] = {"va": key, "name": n, "status": "named", "area": "", "unit": "",
                        "lineage": where[n], "evidence": f"string-lineage;strings={cnt}",
                        "confidence": "strong" if cnt >= 3 else "tentative"}
        registry.save(reg)
        print(f"registry -> {len(reg)} rows")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
