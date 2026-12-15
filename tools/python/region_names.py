"""Name functions by matching inside one library's address region.

Usage:
  python tools/python/region_names.py <source-calls.tsv> <call-graph.tsv> <function-strings.tsv> [--apply] [--validate]

Link order keeps a library's object files together. A function whose nearest
lineage-attributed neighbours on both sides belong to the same library is
taken to belong to that library, which cuts the candidate lineage definitions
from tens of thousands to that library's own.

Within the library, a target function X and a lineage definition N are scored
by evidence: each registry-named callee of X that N's body also calls scores
1, each string literal they share scores 2. X is named N when the score is at
least MIN_SCORE, N is the single best definition for X, X is the single best
function for N, and the shared callees cover at least MIN_SHARE of X's named
callees.

--validate hides each already named function of a library in turn (its own
name only) and reports how often the same procedure recovers it.

Evidence `library-region;score=N`; confidence `strong` from score 5, else
`tentative`.
"""

from __future__ import annotations

import bisect
import csv
import json
import sys
from collections import Counter, defaultdict

from pcu_pe import REPO_ROOT

import symbols as registry
from callgraph_names import canon, leaf_of, load_calls, load_source, resolve, source_tokens, strip_targs

MIN_SCORE = int(__import__("os").environ.get("REGION_MIN_SCORE", "3"))
MIN_SHARE = 0.5


def library_of(path: str) -> str:
    p = path.split("/")
    return "/".join(p[:4]) if len(p) > 4 else ""


def main(argv: list[str]) -> int:
    args = [a for a in argv[1:] if not a.startswith("--")]
    if len(args) < 3:
        print(__doc__)
        return 2
    defs, by_leaf = load_source(args[0])
    calls = load_calls(args[1])
    fstr: dict[int, set[str]] = defaultdict(set)
    with open(args[2], encoding="utf-8") as f:
        next(f)
        for line in f:
            e, _va, _kind, text = line.rstrip("\n").split("\t", 3)
            fstr[int(e, 16)].add(json.loads(text))
    with open(REPO_ROOT / "data/target/functions.csv", encoding="utf-8") as f:
        table = {int(r["va"], 16): r for r in csv.DictReader(f)}
    generic = registry.generic_code()
    reg = registry.load()
    named = {int(k, 16): r for k, r in reg.items() if r["status"] != "unmapped"}
    cname = {va: canon(r["name"]) for va, r in named.items() if not r["name"].startswith("pc_")}
    held = Counter(strip_targs(r["name"]) for r in named.values())

    marks = sorted((va, library_of(r["lineage"].split(":")[0])) for va, r in named.items()
                   if library_of(r["lineage"].split(":")[0]))
    mvas = [m[0] for m in marks]

    def region(va: int) -> str:
        i = bisect.bisect_left(mvas, va)
        if i < len(marks) and marks[i][0] == va:
            return marks[i][1]
        if 0 < i < len(marks) and marks[i - 1][1] == marks[i][1]:
            return marks[i][1]
        return ""

    lib_defs: dict[str, list[str]] = defaultdict(list)
    feat: dict[str, tuple[frozenset, frozenset, str]] = {}
    for n, rows in defs.items():
        if len(rows) != 1 or not rows[0]["file"].endswith(".cpp"):
            continue
        r = rows[0]
        lib = library_of(r["file"])
        if not lib:
            continue
        cs = set()
        for k, t in source_tokens(r):
            x = resolve(k, t, n, defs, by_leaf)
            if x and x != n:
                cs.add(x)
        ss = frozenset(json.loads(r["strings"])) if r["strings"] else frozenset()
        if not cs and not ss:
            continue
        feat[n] = (frozenset(cs), ss, f"{r['file']}:{r['line']}")
        lib_defs[lib].append(n)
    inv_c: dict[tuple[str, str], list[str]] = defaultdict(list)
    inv_s: dict[tuple[str, str], list[str]] = defaultdict(list)
    for lib, ns in lib_defs.items():
        for n in ns:
            for c in feat[n][0]:
                inv_c[(lib, c)].append(n)
            for s in feat[n][1]:
                inv_s[(lib, s)].append(n)

    def best(va: int, exclude_held: bool):
        lib = region(va)
        if not lib:
            return None
        ks = {cname[c] for c in calls.get(va, ()) if c in cname and cname[c]}
        ss = fstr.get(va, ())
        score = Counter()
        cshare = Counter()
        for k in ks:
            for n in inv_c.get((lib, k), ()):
                score[n] += 1
                cshare[n] += 1
        for s in ss:
            for n in inv_s.get((lib, s), ()):
                score[n] += 2
        if exclude_held:
            for n in list(score):
                if held[n]:
                    del score[n]
        top = score.most_common(2)
        if not top or top[0][1] < MIN_SCORE:
            return None
        if len(top) > 1 and top[1][1] == top[0][1]:
            return None
        n, sc = top[0]
        if ks and cshare[n] / len(ks) < MIN_SHARE and sc - cshare[n] == 0:
            return None
        return n, sc

    if "--validate" in argv:
        tested = exact = 0
        for va, r in named.items():
            cn = cname.get(va)
            if not cn or cn not in feat or va not in table:
                continue
            held[cn] -= 1
            b = best(va, True)
            held[cn] += 1
            if b:
                tested += 1
                exact += b[0] == cn
        print(json.dumps({"namedFunctionsRepredicted": tested, "exact": exact,
                          "precision": round(exact / tested, 4) if tested else None}))
        return 0

    picks = {}
    for va, r in table.items():
        if r["kind"] != "function" or va in named or va in generic:
            continue
        b = best(va, True)
        if b:
            picks[va] = b
    by_name = defaultdict(list)
    for va, (n, sc) in picks.items():
        by_name[n].append((sc, va))
    new = {}
    for n, lst in by_name.items():
        lst.sort(reverse=True)
        if len(lst) > 1 and lst[0][0] == lst[1][0]:
            continue
        new[lst[0][1]] = (n, lst[0][0])
    print(f"new={len(new)} strong={sum(1 for _, s in new.values() if s >= 5)}")
    if "--apply" in argv:
        for va, (n, sc) in sorted(new.items()):
            if registry.has_bad_space(n):
                continue
            key = f"0x{va:08X}"
            reg[key] = {"va": key, "name": n, "status": "named", "area": "", "unit": "",
                        "lineage": feat[n][2], "evidence": f"library-region;score={sc}",
                        "confidence": "strong" if sc >= 5 else "tentative"}
        registry.save(reg)
        print(f"registry -> {len(reg)} rows")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
