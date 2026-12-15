"""Name functions by aligning lineage call lists with the target's call graph.

Usage:
  python tools/python/callgraph_names.py <source-calls.tsv> <call-graph.tsv> [--callers] [--apply] [--validate]

  --callers   reverse direction: name an unnamed caller from the set of named
              functions it calls (evidence `callgraph-lineage;callees=N`)

Inputs (both live in the vault):
  source-calls.tsv  tools/python/source_calls.py   (lineage definitions + call sites)
  call-graph.tsv    tools/ghidra/ExportCallGraph.java (ordered direct callees)

Method. For every registry-named function F with exactly one lineage
definition, the lineage body gives an ordered list of call sites and the
binary gives an ordered list of direct callees. Callees that already have a
registry name are anchors: the two lists are aligned on them (longest common
subsequence over leaf names). Between two consecutive anchors, a gap holding
exactly one unnamed binary callee and exactly one unmatched source call site
is a *vote*: that callee is that source call.

Votes are resolved per callee. A name is accepted only when
  - at least MIN_CALLERS distinct callers voted, and
  - at least MIN_SHARE of all votes for that callee agree on the name, and
  - the name resolves to exactly one lineage definition, and
  - no other address already holds that name.
Accepted names become anchors for the next round; rounds repeat until no new
name appears.

--validate hides a random fifth of the registry names that have a lineage
definition, runs the same procedure without them and reports how many hidden
names were recovered correctly. That precision is the evidence recorded in findings.

Evidence tag: `callgraph-lineage`; confidence `strong` with >= 3 callers and
unanimous votes, else `tentative`.
"""

from __future__ import annotations

import csv
import json
import random
import sys
from collections import Counter, defaultdict

from pcu_pe import REPO_ROOT

import symbols as registry

MIN_CALLERS = int(__import__("os").environ.get("CG_MIN_CALLERS", "2"))
MIN_SHARE = 0.8
IMAGE_BASE = 0x00400000
MIN_CALLEES = int(__import__("os").environ.get("CG_MIN_CALLEES", "3"))  # reverse direction: shared named callees
MIN_SOURCE_COVER = float(__import__("os").environ.get("CG_MIN_SOURCE_COVER", "0.3"))
MAX_FANIN_VOTERS = 400  # cap work on hot callees
MIN_JACCARD = float(__import__("os").environ.get("CG_MIN_JACCARD", "0.5"))  # overlap / union of caller sets


def leaf_of(name: str) -> str:
    depth = 0
    for i in range(len(name) - 1, 0, -1):
        ch = name[i]
        if ch == ">":
            depth += 1
        elif ch == "<":
            depth -= 1
        elif depth == 0 and name[i - 1 : i + 1] == "::":
            return name[i + 1 :]
    return name


def class_of(name: str) -> str:
    lf = leaf_of(name)
    return name[: -len(lf) - 2] if len(name) > len(lf) + 2 else ""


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


def canon(name: str) -> str:
    """Registry name -> lineage definition spelling."""
    n = strip_targs(name)
    cls, lf = class_of(n), leaf_of(n)
    if lf == "deleting_destructor":
        return ""  # compiler-generated, no source body
    return n


def load_source(path: str):
    csv.field_size_limit(10**9)
    # Lineage definitions known not to exist in the 2005 build (found by body
    # review): never offer them as candidates.
    absent = []
    ab = REPO_ROOT / "data/crosswalk/absent_definitions.csv"
    if ab.exists():
        with ab.open(encoding="utf-8") as f:
            absent = [(r["leaf"], r["scope"]) for r in csv.DictReader(f)]
    defs: dict[str, list[dict]] = defaultdict(list)
    with open(path, encoding="utf-8", newline="") as f:
        for r in csv.DictReader(f, delimiter="\t"):
            if any(r["name"].endswith("::" + leaf) and r["file"].startswith(scope) for leaf, scope in absent):
                continue
            defs[r["name"]].append(r)
    by_leaf: dict[str, set[str]] = defaultdict(set)
    for n in defs:
        by_leaf[leaf_of(n)].add(n)
    return defs, by_leaf


def load_calls(path: str) -> dict[int, list[int]]:
    out = {}
    with open(path, encoding="utf-8") as f:
        next(f)
        for line in f:
            e, _, c = line.rstrip("\n").partition("\t")
            # callees below the image base are Ghidra's external (import) stubs, not code
            out[int(e, 16)] = [v for v in (int(x, 16) for x in c.split()) if v >= IMAGE_BASE] if c else []
    return out


def source_tokens(row: dict) -> list[tuple[str, str]]:
    """Ordered (kind, name) call sites; `new X(...)` is operator new then X::X."""
    out = []
    for t in row["calls"].split():
        k, _, n = t.partition(":")
        if k == "n":
            out.append(("b", "operator new"))
            out.append(("c", n))
        else:
            out.append((k, n))
    return out


def tok_leaf(kind: str, name: str) -> str:
    if kind == "c":
        return name.rsplit("::", 1)[-1]  # constructor: leaf equals class leaf
    return name.rsplit("::", 1)[-1]


def lcs_pairs(a: list[str | None], b: list[str]) -> list[tuple[int, int]]:
    """LCS over equal leaves; a[i] None never matches. Returns matched index pairs."""
    n, m = len(a), len(b)
    if n == 0 or m == 0 or n * m > 250_000:
        return []
    dp = [[0] * (m + 1) for _ in range(n + 1)]
    for i in range(n - 1, -1, -1):
        ai = a[i]
        row, nxt = dp[i], dp[i + 1]
        for j in range(m - 1, -1, -1):
            if ai is not None and ai == b[j]:
                row[j] = nxt[j + 1] + 1
            else:
                row[j] = nxt[j] if nxt[j] >= row[j + 1] else row[j + 1]
    pairs, i, j = [], 0, 0
    while i < n and j < m:
        if a[i] is not None and a[i] == b[j] and dp[i][j] == dp[i + 1][j + 1] + 1:
            pairs.append((i, j))
            i += 1
            j += 1
        elif dp[i + 1][j] >= dp[i][j + 1]:
            i += 1
        else:
            j += 1
    return pairs


def resolve(kind: str, name: str, caller: str, defs, by_leaf) -> str | None:
    """Map a source call site to one lineage definition name, or None."""
    if kind == "q":
        if name in defs:
            return name
        cands = [d for d in by_leaf.get(name.rsplit("::", 1)[-1], ()) if d.endswith("::" + name) or d == name]
        return cands[0] if len(cands) == 1 else None
    if kind in ("c", "i"):
        lf = name.rsplit("::", 1)[-1]
        cands = [d for d in by_leaf.get(lf, ()) if leaf_of(d) == lf and class_of(d).rsplit("::", 1)[-1] == lf]
        if kind == "c" and "::" in name:
            cands = [d for d in cands if d.endswith(name + "::" + lf)] or cands
        return cands[0] if len(cands) == 1 else None
    if kind == "b":
        cls = class_of(caller)
        while cls:
            if f"{cls}::{name}" in defs:
                return f"{cls}::{name}"
            cls = class_of(cls)
        cands = by_leaf.get(name, ())
        return next(iter(cands)) if len(cands) == 1 else None
    if kind == "m":
        cands = by_leaf.get(name, ())
        return next(iter(cands)) if len(cands) == 1 else None
    return None


def run(names: dict[int, str], defs, by_leaf, calls, log=print):
    """names: va -> registry name (anchors + callers). Returns {va: (name, callers, share)}.

    Caller-set matching. For an unnamed callee X, A(X) is the set of named
    callers (with one lineage definition) that call X directly in the binary.
    For a lineage function N, B(N) is the set of those same callers whose
    lineage body calls N. X is named N when A and B overlap in at least
    MIN_CALLERS callers, the overlap covers MIN_SHARE of A, N is the single
    best candidate for X, and X is the single best callee for N.
    """
    accepted: dict[int, tuple[str, int, float]] = {}
    cur = dict(names)
    rounds = []
    resolved_cache: dict[str, Counter] = {}
    while True:
        held = Counter(strip_targs(n) for n in cur.values())
        # per caller: resolved lineage callees (with multiplicity)
        src_calls: dict[int, Counter] = {}
        for va, name in cur.items():
            cn = canon(name)
            rows = defs.get(cn)
            if not rows or len(rows) != 1 or not calls.get(va):
                continue
            if cn not in resolved_cache:
                ctr = Counter()
                for k, n in source_tokens(rows[0]):
                    r = resolve(k, n, cn, defs, by_leaf)
                    if r:
                        ctr[r] += 1
                resolved_cache[cn] = ctr
            src_calls[va] = resolved_cache[cn]
        callers_of: dict[int, Counter] = defaultdict(Counter)  # unnamed callee -> caller -> count
        for va in src_calls:
            for x in calls[va]:
                if x not in cur:
                    callers_of[x][va] += 1
        src_callers: dict[str, set[int]] = defaultdict(set)
        for va, ctr in src_calls.items():
            for n in ctr:
                if not held[n]:
                    src_callers[n].add(va)
        best_for_x: dict[int, tuple] = {}
        for x, a in callers_of.items():
            if len(a) < MIN_CALLERS or len(a) > MAX_FANIN_VOTERS:
                continue
            cand = Counter()
            for va in a:
                for n in src_calls[va]:
                    if not held[n]:
                        cand[n] += 1
            ranked = cand.most_common(2)
            if not ranked:
                continue
            n, inter = ranked[0]
            if inter < MIN_CALLERS or inter / len(a) < MIN_SHARE:
                continue
            if len(ranked) > 1 and ranked[1][1] == inter:
                continue  # tie: ambiguous
            union = len(a) + len(src_callers[n]) - inter
            mult = sum(1 for va in a if src_calls[va].get(n) == a[va])
            if mult * 2 < inter:
                continue  # call counts disagree in most shared callers
            best_for_x[x] = (n, inter, inter / len(a), inter / union)
        by_name: dict[str, list[int]] = defaultdict(list)
        for x, t in best_for_x.items():
            by_name[t[0]].append(x)
        new = {}
        for n, xs in by_name.items():
            xs.sort(key=lambda x: (-best_for_x[x][1], -best_for_x[x][3]))
            if len(xs) > 1 and best_for_x[xs[0]][1] == best_for_x[xs[1]][1]:
                continue  # two callees fit the name equally
            x = xs[0]
            t = best_for_x[x]
            if t[3] < MIN_JACCARD:
                continue
            new[x] = (n, t[1], t[2])
        if not new:
            break
        for va, t in new.items():
            accepted[va] = t
            cur[va] = t[0]
        rounds.append(len(new))
        log(f"round {len(rounds)}: +{len(new)}")
        if len(rounds) >= 40:
            break
    return accepted, rounds


def run_callers(names: dict[int, str], defs, by_leaf, calls, log=print):
    """Reverse direction: name an unnamed *caller* from its named callees.

    K(X) is the set of distinct registry names X calls directly. S(N) is the
    set of lineage functions N's body calls. X is named N when at least
    MIN_CALLEES names of K(X) are in S(N), they cover MIN_SHARE of K(X), N is
    the only best candidate for X, X the only best function for N, and no
    address already holds N. Returns {va: (name, shared callees, share)}.
    """
    accepted: dict[int, tuple[str, int, float]] = {}
    cur = dict(names)
    src_set: dict[str, frozenset] = {}
    inv: dict[str, list[str]] = defaultdict(list)
    for n, rows in defs.items():
        if len(rows) != 1:
            continue
        st = set()
        for k, t in source_tokens(rows[0]):
            r = resolve(k, t, n, defs, by_leaf)
            if r and r != n:
                st.add(r)
        src_set[n] = frozenset(st)
        for r in st:
            inv[r].append(n)
    rounds = []
    while True:
        held = Counter(strip_targs(n) for n in cur.values())
        cname = {va: canon(n) for va, n in cur.items()}
        best_for_x = {}
        for x, b in calls.items():
            if x in cur or not b:
                continue
            ks = {cname[c] for c in b if c in cname and cname[c] in inv}
            if len(ks) < MIN_CALLEES:
                continue
            cand = Counter()
            for k in ks:
                lst = inv[k]
                if len(lst) > MAX_FANIN_VOTERS:
                    continue  # too common to discriminate
                for n in lst:
                    if not held[n]:
                        cand[n] += 1
            ranked = cand.most_common(2)
            if not ranked:
                continue
            n, inter = ranked[0]
            if inter < MIN_CALLEES or inter / len(ks) < MIN_SHARE:
                continue
            if len(ranked) > 1 and ranked[1][1] == inter:
                continue
            if inter / len(src_set[n]) < MIN_SOURCE_COVER:
                continue  # the lineage body calls far more than the binary function does
            best_for_x[x] = (n, inter, inter / len(ks))
        by_name = defaultdict(list)
        for x, t in best_for_x.items():
            by_name[t[0]].append(x)
        new = {}
        for n, xs in by_name.items():
            xs.sort(key=lambda x: (-best_for_x[x][1], -best_for_x[x][2]))
            if len(xs) > 1 and best_for_x[xs[0]][1:] == best_for_x[xs[1]][1:]:
                continue
            new[xs[0]] = best_for_x[xs[0]]
        if not new:
            break
        for va, t in new.items():
            accepted[va] = t
            cur[va] = t[0]
        rounds.append(len(new))
        log(f"callers round {len(rounds)}: +{len(new)}")
        if len(rounds) >= 40:
            break
    return accepted, rounds


def main(argv: list[str]) -> int:
    args = [a for a in argv[1:] if not a.startswith("--")]
    if len(args) < 2:
        print(__doc__)
        return 2
    defs, by_leaf = load_source(args[0])
    calls = load_calls(args[1])
    reg = registry.load()
    names = {int(k, 16): r["name"] for k, r in reg.items()
             if r["status"] != "unmapped" and not r["name"].startswith("pc_")}
    provisional = {int(k, 16) for k, r in reg.items() if r["name"].startswith("pc_")}
    calls = {va: [c for c in cs if c not in provisional] for va, cs in calls.items() if va not in provisional}

    if "--validate" in argv:
        rng = random.Random(119798)
        hide = {va for va in names if rng.random() < 0.2 and canon(names[va]) in defs}
        visible = {va: n for va, n in names.items() if va not in hide}

        fn = run_callers if "--callers" in argv else run
        acc, rounds = fn(visible, defs, by_leaf, calls, log=lambda s: None)
        hit = [va for va in acc if va in hide]
        good = [va for va in hit if strip_targs(names[va]) == acc[va][0]]
        leaf_ok = [va for va in hit if leaf_of(strip_targs(names[va])) == leaf_of(acc[va][0])]
        strong = [va for va in hit if acc[va][1] >= 3 and acc[va][2] == 1.0]
        strong_good = [va for va in strong if strip_targs(names[va]) == acc[va][0]]
        out = {
            "hidden": len(hide), "predictedTotal": len(acc), "predictedHidden": len(hit),
            "exact": len(good), "leafOnlyAgree": len(leaf_ok),
            "precision": round(len(good) / len(hit), 4) if hit else None,
            "strongPredicted": len(strong), "strongExact": len(strong_good),
            "rounds": rounds,
        }
        print(json.dumps(out, indent=1))
        bad = [(f"0x{va:08X}", names[va], acc[va]) for va in hit if va not in good][:25]
        for b in bad:
            print("  mismatch", b)
        return 0

    reverse = "--callers" in argv
    acc, rounds = (run_callers if reverse else run)(names, defs, by_leaf, calls)
    strong = sum(1 for n, c, s in acc.values() if c >= 3 and s == 1.0)
    print(f"accepted={len(acc)} strong={strong} tentative={len(acc) - strong} rounds={rounds}")
    summary = {"schemaVersion": 1, "accepted": len(acc), "strong": strong, "rounds": rounds,
               "minCallers": MIN_CALLERS, "minShare": MIN_SHARE}
    (REPO_ROOT / "data/crosswalk/callgraph_names.json").write_text(json.dumps(summary, indent=1) + "\n", encoding="utf-8")
    if "--apply" in argv:
        added = 0
        generic = registry.generic_code()
        for va, (name, callers, share) in sorted(acc.items()):
            key = f"0x{va:08X}"
            if key in reg and reg[key]["status"] != "unmapped":
                continue
            if va in generic:
                continue  # instantiated template/inline body, see symbols.generic_code
            if registry.has_bad_space(name):
                continue  # conversion operators: no registry spelling yet
            row = defs[name][0]
            # Overloads share a name; the line is chosen later by source order
            # (tools/python/overload_lines.py), so store only the file here.
            if len(defs[name]) > 1 and len({d["file"] for d in defs[name]}) == 1:
                row = {"file": row["file"], "line": ""}
            reg[key] = {"va": key, "name": name, "status": "named", "area": "", "unit": "",
                        "lineage": f"{row['file']}:{row['line']}" if row["line"] else row["file"],
                        "evidence": (f"callgraph-lineage;callees={callers}" if reverse
                                     else f"callgraph-lineage;callers={callers}"),
                        "confidence": "strong" if callers >= 3 and share == 1.0 else "tentative"}
            added += 1
        registry.save(reg)
        print(f"registry +{added} -> {len(reg)} rows")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
