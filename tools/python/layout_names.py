"""Name functions from translation-unit layout: source order equals link order.

Usage:
  python tools/python/layout_names.py <source-calls.tsv> [--apply] [--validate]
  python tools/python/layout_names.py <source-calls.tsv> <call-graph.tsv> <function-strings.tsv> --align [--apply] [--validate]
  python tools/python/layout_names.py <source-calls.tsv> <call-graph.tsv> <function-strings.tsv> --align --witness <tu-witness.tsv> [--apply] [--validate]

The VC6 linker keeps the functions of one object file together, in the order
the compiler emitted them, which is the order of their definitions in the
`.cpp`. Among already named functions of one lineage file, address order and
line order agree for 98.9% of adjacent pairs.

For each lineage `.cpp` with at least two named functions (anchors):
  1. keep the longest subsequence of anchors whose line numbers rise with
     address;
  2. between two consecutive anchors, list the target functions that lie
     between them (B) and the lineage definitions of that file between their
     lines (S);
  3. when len(B) == len(S), every function in B is the definition at the same
     position in S. Functions in the gap that already have a name must sit at
     the position of that name, or the gap is skipped.

--validate measures the method on known data: every anchor with a neighbour
on each side is hidden in turn and predicted from its neighbours.

Evidence tag: `tu-layout;gap=N` (N functions in the gap); confidence `strong`
for gaps of up to STRONG_GAP functions, else `tentative`.
"""

from __future__ import annotations

import bisect
import csv
import json
import re
import sys
from collections import Counter, defaultdict

from pcu_pe import REPO_ROOT

import symbols as registry
from callgraph_names import canon, load_source, strip_targs

STRONG_GAP = 1
GENERIC = registry.generic_code()
MAX_GAP = 40
EDGE = 12       # functions considered beyond the first/last anchor of a file
WITNESS_SPREAD = 0x20000  # witnesses further than this from the median are ignored
WITNESS_MIN_SCORE = int(__import__("os").environ.get("WITNESS_MIN_SCORE", "2"))
MIN_SCORE = int(__import__("os").environ.get("LAYOUT_MIN_SCORE", "2"))


def lis(items: list[tuple[int, int, str]]) -> list[tuple[int, int, str]]:
    """Longest subsequence (already sorted by address) with strictly rising line."""
    if not items:
        return []
    tails: list[int] = []
    tail_idx: list[int] = []
    prev = [-1] * len(items)
    for i, (_, line, _) in enumerate(items):
        j = bisect.bisect_left(tails, line)
        if j == len(tails):
            tails.append(line)
            tail_idx.append(i)
        else:
            tails[j] = line
            tail_idx[j] = i
        prev[i] = tail_idx[j - 1] if j else -1
    out, k = [], tail_idx[-1]
    while k != -1:
        out.append(items[k])
        k = prev[k]
    return out[::-1]


def align_mode(argv, args, defs, file_defs, ndef, fvas, reg, named, held, anchors) -> int:
    """Tolerant alignment for gaps whose counts differ and for file edges.

    Inside a gap (or up to EDGE functions beyond the first/last anchor) the
    target functions and the lineage definitions are aligned in order
    (Needleman-Wunsch, free skips on both sides). A pair may only match with
    positive evidence: named callees of the target function that the lineage
    body also calls (1 point each) and string literals they share (2 points
    each). Pairs on the best alignment with at least MIN_SCORE points are
    accepted. Evidence `tu-layout-aligned;score=N`, always `tentative` unless
    score >= 4.
    """
    from callgraph_names import load_calls, resolve, source_tokens, leaf_of

    calls = load_calls(args[1])
    fstr: dict[int, set[str]] = defaultdict(set)
    with open(args[2], encoding="utf-8") as f:
        next(f)
        for line in f:
            e, _va, _kind, text = line.rstrip("\n").split("\t", 3)
            fstr[int(e, 16)].add(json.loads(text))
    by_leaf: dict[str, set[str]] = defaultdict(set)
    for n in defs:
        by_leaf[leaf_of(n)].add(n)
    cname = {va: canon(n) for va, n in named.items()}
    row_of = {}
    for n, rows in defs.items():
        for r in rows:
            if r["file"].endswith(".cpp"):
                row_of[(r["file"], n)] = r
    src_feat_cache: dict[tuple[str, str], tuple[frozenset, frozenset]] = {}

    def src_feat(file: str, n: str):
        key = (file, n)
        if key not in src_feat_cache:
            r = row_of[key]
            cs = set()
            for k, t in source_tokens(r):
                x = resolve(k, t, n, defs, by_leaf)
                if x and x != n:
                    cs.add(x)
            ss = frozenset(json.loads(r["strings"])) if r["strings"] else frozenset()
            src_feat_cache[key] = (frozenset(cs), ss)
        return src_feat_cache[key]

    def bin_feat(va: int):
        return ({cname[c] for c in calls.get(va, ()) if c in cname and cname[c]}, fstr.get(va, set()))

    def score(va: int, file: str, n: str) -> int:
        bc, bs = bin_feat(va)
        sc, ss = src_feat(file, n)
        return len(bc & sc) + 2 * len(bs & ss)

    def align(bl: list[int], sl: list[str], file: str):
        nb, ns = len(bl), len(sl)
        if not nb or not ns or nb * ns > 40_000:
            return []
        sc = [[score(bl[i], file, sl[j]) for j in range(ns)] for i in range(nb)]
        dp = [[0] * (ns + 1) for _ in range(nb + 1)]
        for i in range(nb - 1, -1, -1):
            for j in range(ns - 1, -1, -1):
                best = max(dp[i + 1][j], dp[i][j + 1])
                if sc[i][j] > 0:
                    best = max(best, dp[i + 1][j + 1] + sc[i][j])
                dp[i][j] = best
        out, i, j = [], 0, 0
        while i < nb and j < ns:
            if sc[i][j] > 0 and dp[i][j] == dp[i + 1][j + 1] + sc[i][j]:
                # ambiguous optimum (an equally good alternative skips this pair): do not trust it
                unique = dp[i][j] > max(dp[i + 1][j], dp[i][j + 1])
                out.append((bl[i], sl[j], sc[i][j], unique))
                i += 1
                j += 1
            elif dp[i + 1][j] >= dp[i][j + 1]:
                i += 1
            else:
                j += 1
        return out

    def regions(file: str, al: list):
        fd = file_defs[file]
        # leading edge, gaps, trailing edge
        first, last = al[0], al[-1]
        lo = bisect.bisect_left(fvas, first[0])
        i1 = bisect.bisect_left(fd, (first[1], ""))
        yield fvas[max(0, lo - EDGE):lo], [n for _, n in fd[max(0, i1 - EDGE):i1]]
        for a, b in zip(al, al[1:]):
            l0, h0 = bisect.bisect_right(fvas, a[0]), bisect.bisect_left(fvas, b[0])
            s0 = bisect.bisect_right(fd, (a[1], "\uffff"))
            s1 = bisect.bisect_left(fd, (b[1], ""))
            yield fvas[l0:h0], [n for _, n in fd[s0:s1]]
        hi = bisect.bisect_right(fvas, last[0])
        i0 = bisect.bisect_right(fd, (last[1], "\uffff"))
        yield fvas[hi:hi + EDGE], [n for _, n in fd[i0:i0 + EDGE]]

    if "--witness" in argv:
        # Whole-file alignment seeded by string witnesses (tools/python/tu_witness.py):
        # the witnessed functions bound the translation unit's address range, and
        # all of the file's definitions are aligned over it, evidence-scored.
        wfile = argv[argv.index("--witness") + 1]
        wit: dict[str, list[int]] = defaultdict(list)
        with open(wfile, encoding="utf-8") as f:
            for r in csv.DictReader(f, delimiter="\t"):
                wit[r["file"]].append(int(r["va"], 16))

        def tu_range(file: str, extra: list[int]):
            vs = sorted(wit.get(file, []) + extra)
            if not vs:
                return None
            med = vs[len(vs) // 2]
            vs = [v for v in vs if abs(v - med) <= WITNESS_SPREAD]
            lo = max(0, bisect.bisect_left(fvas, vs[0]) - EDGE)
            hi = min(len(fvas), bisect.bisect_right(fvas, vs[-1]) + EDGE)
            return fvas[lo:hi]

        def whole(file: str, extra: list[int], hide: set[int]):
            bl = tu_range(file, extra)
            if not bl or file not in file_defs:
                return []
            saved = {v: cname.pop(v) for v in list(hide) if v in cname}
            try:
                return align(bl, [n for _, n in file_defs[file]], file)
            finally:
                cname.update(saved)

        if "--validate" in argv:
            tested = exact = 0
            for file, al in anchors.items():
                if len(al) < 3 or file not in wit:
                    continue
                truth = {a[0]: a[2] for a in al}
                for va, n, sc, unique in whole(file, [], set(truth)):
                    if va in truth and unique and sc >= WITNESS_MIN_SCORE:
                        tested += 1
                        exact += n == truth[va]
            print(json.dumps({"anchorsPredictedWithoutAnchors": tested, "exact": exact,
                              "precision": round(exact / tested, 4) if tested else None}))
            return 0

        new = {}
        for file in wit:
            extra = [a[0] for a in anchors.get(file, [])]
            for va, n, sc, unique in whole(file, extra, set()):
                if sc < WITNESS_MIN_SCORE or not unique or va in named or held[n] or ndef[n] != 1:
                    continue
                new[va] = (n, sc, file)
        claim = Counter(n for n, _, _ in new.values())
        new = {va: t for va, t in new.items() if claim[t[0]] == 1}
        print(f"witness-aligned new={len(new)} files={len({t[2] for t in new.values()})}")
        if "--apply" in argv:
            line_of = {(f, n): ln for f, lst in file_defs.items() for ln, n in lst}
            added = 0
            for va, (n, sc, file) in sorted(new.items()):
                if registry.has_bad_space(n):
                    continue
                key = f"0x{va:08X}"
                reg[key] = {"va": key, "name": n, "status": "named", "area": "", "unit": "",
                            "lineage": f"{file}:{line_of[(file, n)]}",
                            "evidence": f"tu-witness-aligned;score={sc}",
                            "confidence": "strong" if sc >= 4 else "tentative"}
                added += 1
            registry.save(reg)
            print(f"registry +{added} -> {len(reg)} rows")
        return 0

    if "--validate" in argv:
        tested = exact = 0
        for file, al in anchors.items():
            al = lis(sorted(al))
            for a, b, c in zip(al, al[1:], al[2:]):
                l0, h0 = bisect.bisect_right(fvas, a[0]), bisect.bisect_left(fvas, c[0])
                fd = file_defs[file]
                s0 = bisect.bisect_right(fd, (a[1], "\uffff"))
                s1 = bisect.bisect_left(fd, (c[1], ""))
                bl, sl = fvas[l0:h0], [n for _, n in fd[s0:s1]]
                if len(bl) == len(sl):
                    continue  # the count-equal case is validated separately
                saved = cname.pop(b[0], None)
                for va, n, sc, unique in align(bl, sl, file):
                    if va == b[0] and sc >= MIN_SCORE and unique:
                        tested += 1
                        exact += n == b[2]
                if saved is not None:
                    cname[b[0]] = saved
        print(json.dumps({"hiddenAnchorsTested": tested, "exact": exact,
                          "precision": round(exact / tested, 4) if tested else None}, indent=1))
        return 0

    new: dict[int, tuple[str, int, str]] = {}
    for file, al in anchors.items():
        al = lis(sorted(al))
        if not al:
            continue
        for bl, sl in regions(file, al):
            for va, n, sc, unique in align(bl, sl, file):
                if sc < MIN_SCORE or not unique or va in named or held[n] or ndef[n] != 1:
                    continue
                new[va] = (n, sc, file)
    claim = Counter(n for n, _, _ in new.values())
    new = {va: t for va, t in new.items() if claim[t[0]] == 1}
    print(f"aligned new={len(new)} score>=4: {sum(1 for _, s, _ in new.values() if s >= 4)}")
    if "--apply" in argv:
        line_of = {(f, n): ln for f, lst in file_defs.items() for ln, n in lst}
        added = 0
        for va, (n, sc, file) in sorted(new.items()):
            if registry.has_bad_space(n):
                continue
            if va in GENERIC:
                continue  # instantiated template/inline body, see symbols.generic_code
            key = f"0x{va:08X}"
            reg[key] = {"va": key, "name": n, "status": "named", "area": "", "unit": "",
                        "lineage": f"{file}:{line_of[(file, n)]}", "evidence": f"tu-layout-aligned;score={sc}",
                        "confidence": "strong" if sc >= 4 else "tentative"}
            added += 1
        registry.save(reg)
        print(f"registry +{added} -> {len(reg)} rows")
    return 0


def main(argv: list[str]) -> int:
    args = [a for a in argv[1:] if not a.startswith("--")]
    if len(args) < 1:
        print(__doc__)
        return 2
    defs, _ = load_source(args[0])
    file_defs: dict[str, list[tuple[int, str]]] = defaultdict(list)
    ndef = Counter()
    for n, rows in defs.items():
        for r in rows:
            if r["file"].endswith(".cpp"):
                file_defs[r["file"]].append((int(r["line"]), n))
                ndef[n] += 1
    for f in file_defs:
        file_defs[f].sort()

    with open(REPO_ROOT / "data/target/functions.csv", encoding="utf-8") as f:
        fvas = sorted(int(r["va"], 16) for r in csv.DictReader(f) if r["kind"] != "thunk")

    reg = registry.load()
    # Compiler-generated static-initializer functions have no lineage definition;
    # they are not part of the source-order sequence.
    generated = {int(k, 16) for k, r in reg.items() if r["evidence"].startswith("crt-init-table")}
    # Deleting destructors and their adjustor thunks are compiler-generated too.
    # Counting one as a source function shifts every following name in the gap
    # by one (found by body review), so they leave the sequence, together with
    # every function that has the same code as a known one.
    with open(REPO_ROOT / "data/target/functions.csv", encoding="utf-8") as f:
        hash_of = {int(r["va"], 16): r["code_hash"] for r in csv.DictReader(f) if r["code_hash"]}
    dd_hashes = set()
    for k, r in reg.items():
        n = r["name"]
        if n.endswith("::deleting_destructor") or re.match(
                r"pc_[a-z0-9]+_(scalar_deleting_dtor|scalar_deleting_dtor_mbm|deleting_dtor_adjustor|"
                r"deleting_dtor_adjusted)_[0-9A-F]{8}$", n):
            h = hash_of.get(int(k, 16))
            if h:
                dd_hashes.add(h)
    generated |= {v for v, h in hash_of.items() if h in dd_hashes}
    fvas = [v for v in fvas if v not in generated]
    named = {int(k, 16): r["name"] for k, r in reg.items()
             if r["status"] != "unmapped" and int(k, 16) not in generated}
    held = Counter(strip_targs(n) for n in named.values())

    anchors: dict[str, list[tuple[int, int, str]]] = defaultdict(list)
    for va, name in named.items():
        cn = canon(name)
        rows = defs.get(cn)
        if rows and len(rows) == 1 and rows[0]["file"].endswith(".cpp") and "<" not in name:
            anchors[rows[0]["file"]].append((va, int(rows[0]["line"]), cn))

    def gap(file: str, a: tuple, b: tuple):
        """Positional pairs [(va, name)] for the gap between anchors a and b, or None."""
        lo, hi = bisect.bisect_right(fvas, a[0]), bisect.bisect_left(fvas, b[0])
        bl = fvas[lo:hi]
        fd = file_defs[file]
        i0 = bisect.bisect_right(fd, (a[1], "￿"))
        i1 = bisect.bisect_left(fd, (b[1], ""))
        sl = [n for _, n in fd[i0:i1]]
        if not bl or len(bl) != len(sl) or len(bl) > MAX_GAP:
            return None
        return list(zip(bl, sl))

    if "--align" in argv:
        return align_mode(argv, args, defs, file_defs, ndef, fvas, reg, named, held, anchors)

    if "--validate" in argv:
        tested = exact = skipped = 0
        by_gap = Counter()
        by_gap_ok = Counter()
        for file, al in anchors.items():
            al = lis(sorted(al))
            for a, b, c in zip(al, al[1:], al[2:]):
                pairs = gap(file, a, c)
                if pairs is None:
                    skipped += 1
                    continue
                pred = dict(pairs).get(b[0])
                if pred is None:
                    continue
                tested += 1
                g = min(len(pairs), 10)
                by_gap[g] += 1
                if pred == b[2]:
                    exact += 1
                    by_gap_ok[g] += 1
        print(json.dumps({"hiddenAnchorsTested": tested, "exact": exact,
                          "precision": round(exact / tested, 4) if tested else None,
                          "gapsWithCountMismatch": skipped,
                          "byGapSize": {str(k): [by_gap_ok[k], by_gap[k]] for k in sorted(by_gap)}}, indent=1))
        return 0

    new: dict[int, tuple[str, int, str]] = {}
    conflicts = 0
    for file, al in anchors.items():
        al = lis(sorted(al))
        for a, b in zip(al, al[1:]):
            pairs = gap(file, a, b)
            if pairs is None:
                continue
            if any(va in named and canon(named[va]) != n for va, n in pairs):
                conflicts += 1
                continue
            for va, n in pairs:
                if va in named or held[n] or ndef[n] != 1:
                    continue
                new[va] = (n, len(pairs), file)
    claim = Counter(n for n, _, _ in new.values())
    new = {va: t for va, t in new.items() if claim[t[0]] == 1}
    strong = sum(1 for _, g, _ in new.values() if g <= STRONG_GAP)
    print(f"new={len(new)} strong={strong} gapsSkippedForConflict={conflicts}")
    if "--apply" in argv:
        line_of = {(f, n): ln for f, lst in file_defs.items() for ln, n in lst}
        added = 0
        for va, (n, g, file) in sorted(new.items()):
            if registry.has_bad_space(n):
                continue
            if va in GENERIC:
                continue  # instantiated template/inline body, see symbols.generic_code
            key = f"0x{va:08X}"
            reg[key] = {"va": key, "name": n, "status": "named", "area": "", "unit": "",
                        "lineage": f"{file}:{line_of[(file, n)]}", "evidence": f"tu-layout;gap={g}",
                        "confidence": "strong" if g <= STRONG_GAP else "tentative"}
            added += 1
        registry.save(reg)
        print(f"registry +{added} -> {len(reg)} rows")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
