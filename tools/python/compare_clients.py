"""Compare this repo's client with a sibling decomp repo (e.g. Pre-CU vs CU).

Usage:
  python tools/python/compare_clients.py <sibling-repo> <label> [--hash-a <tsv> --hash-b <tsv>] [--transfer]

  <sibling-repo>  path to the other decomp repo (same layout: data/rtti, symbols)
  <label>         output folder name under data/comparison/, e.g. precu-119-798
  --hash-a/-b     optional function-hash TSVs (tools/ghidra/ExportFunctionHashes.java)
                  for THIS repo (a) and the sibling (b); adds code-identity matches
  --transfer      import names through high-confidence pairs into THIS registry

"a" is always this repo and "b" the sibling. Outputs (committed, addresses and
names only):
  classes.csv         class presence and vtable slot counts on both sides
  function_pairs.csv  a_va, b_va, method, names on each side, agreement
  summary.json        totals, agreement rate per method, top changed areas
"""

from __future__ import annotations

import argparse
import csv
import json
import re
from collections import Counter, defaultdict
from pathlib import Path

from pcu_pe import REPO_ROOT

import symbols as registry


PROVISIONAL_VA = re.compile(r"^(pc_.+)_[0-9A-F]{8}$")


def same_name(a: str, b: str) -> bool:
    """Equal names; provisional pc_* names compare without their build-specific VA suffix."""
    if a == b:
        return True
    ma, mb = PROVISIONAL_VA.match(a), PROVISIONAL_VA.match(b)
    return bool(ma and mb and ma.group(1) == mb.group(1))


def load_side(root: Path) -> dict:
    side = {"root": root}
    side["lock"] = json.loads((root / "config/target.lock.json").read_text(encoding="utf-8"))
    side["classes"] = {r["class"]: r for r in csv.DictReader(open(root / "data/rtti/classes.csv", encoding="utf-8"))}
    slots = defaultdict(list)
    for r in csv.DictReader(open(root / "data/rtti/vtable_slots.csv", encoding="utf-8")):
        slots[r["vtable"]].append(int(r["target"], 16))
    side["slots"] = slots
    side["xw"] = {r["class"]: r for r in csv.DictReader(open(root / "data/crosswalk/class_source.csv", encoding="utf-8"))}
    with open(root / "symbols/functions.csv", encoding="utf-8") as f:
        side["names"] = {int(r["va"], 16): r for r in csv.DictReader(f)}
    return side


def owned(side: dict, cls: str, parent: str | None) -> list[bool]:
    tg = side["slots"].get(side["classes"][cls]["primary_vtable"], [])
    pt = side["slots"].get(side["classes"][parent]["primary_vtable"], []) if parent else []
    return [i >= len(pt) or tg[i] != pt[i] for i in range(len(tg))]


def first_poly_base(root: Path, side: dict) -> dict[str, str]:
    """class -> first polymorphic direct base, from RTTI base order 1."""
    out = {}
    for r in csv.DictReader(open(root / "data/rtti/bases.csv", encoding="utf-8")):
        if r["order"] == "1" and r["base"] in side["classes"] and side["classes"][r["base"]]["primary_vtable"]:
            out[r["class"]] = r["base"]
    return out


def load_calls(path: str) -> dict[int, list[int]]:
    with open(path, encoding="utf-8") as f:
        return {int(r["entry"], 16): [int(c, 16) for c in r["callees"].split()]
                for r in csv.DictReader(f, delimiter="\t")}


def load_sizes(path: str) -> dict[int, int]:
    with open(path, encoding="utf-8") as f:
        return {int(r["entry"], 16): int(r["instructions"]) for r in csv.DictReader(f, delimiter="\t")}


def similar_size(x: int | None, y: int | None) -> bool:
    """Instruction counts close enough for the same function across builds."""
    if x is None or y is None:
        return False
    return abs(x - y) <= 4 or 0.67 <= x / max(1, y) <= 1.5


def load_hashes(path: str, column: str = "hash") -> dict[str, list[int]]:
    by_hash = defaultdict(list)
    with open(path, encoding="utf-8") as f:
        for r in csv.DictReader(f, delimiter="\t"):
            if int(r["instructions"]) >= 8 and r.get(column):  # tiny bodies collide too easily
                by_hash[r[column]].append(int(r["entry"], 16))
    return by_hash


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("sibling")
    ap.add_argument("label")
    ap.add_argument("--hash-a")
    ap.add_argument("--hash-b")
    ap.add_argument("--transfer", action="store_true")
    ap.add_argument("--calls-a", help="ExportCallGraph.java TSV for this repo's target")
    ap.add_argument("--calls-b", help="ExportCallGraph.java TSV for the sibling target")
    args = ap.parse_args()
    a, b = load_side(REPO_ROOT), load_side(Path(args.sibling).resolve())
    out = REPO_ROOT / "data/comparison" / args.label
    out.mkdir(parents=True, exist_ok=True)

    # ---- classes ---------------------------------------------------------
    names = sorted(set(a["classes"]) | set(b["classes"]))
    rows, presence = [], Counter()
    area_change = Counter()
    for n in names:
        ca, cb = a["classes"].get(n), b["classes"].get(n)
        sa = int(ca["primary_slots"] or 0) if ca else None
        sb = int(cb["primary_slots"] or 0) if cb else None
        kind = "both" if ca and cb else "a-only" if ca else "b-only"
        if kind == "both" and ca["polymorphic"] == "True":
            kind = "both-same-slots" if sa == sb else "both-slots-changed"
        presence[kind] += 1
        area = (a["xw"].get(n) or b["xw"].get(n) or {}).get("area", "")
        if kind in ("a-only", "b-only", "both-slots-changed") and area:
            area_change[area] += 1
        rows.append({"class": n, "presence": kind, "a_slots": "" if sa is None else sa,
                     "b_slots": "" if sb is None else sb,
                     "a_status": a["xw"].get(n, {}).get("status", ""), "area": area})
    with open(out / "classes.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0]), lineterminator="\n")
        w.writeheader()
        w.writerows(rows)

    # ---- function pairs via vtables ---------------------------------------
    base_a, base_b = first_poly_base(REPO_ROOT, a), first_poly_base(Path(args.sibling), b)
    pairs: dict[tuple[int, int], set[str]] = defaultdict(set)
    a_claims, b_claims = defaultdict(set), defaultdict(set)
    for n in names:
        ca, cb = a["classes"].get(n), b["classes"].get(n)
        if not (ca and cb and ca["primary_vtable"] and cb["primary_vtable"]):
            continue
        ta, tb = a["slots"][ca["primary_vtable"]], b["slots"][cb["primary_vtable"]]
        if len(ta) != len(tb):
            continue  # layout changed: positional pairing unsafe
        oa, ob = owned(a, n, base_a.get(n)), owned(b, n, base_b.get(n))
        for i in range(len(ta)):
            if oa[i] and ob[i]:  # both classes own the slot: same virtual, same class
                pairs[(ta[i], tb[i])].add("vtable-slot")
                a_claims[ta[i]].add(tb[i])
                b_claims[tb[i]].add(ta[i])
    # folded targets (one VA paired to several) are unreliable
    pairs = {k: v for k, v in pairs.items() if len(a_claims[k[0]]) == 1 and len(b_claims[k[1]]) == 1}

    # ---- function pairs via code identity -----------------------------------
    if args.hash_a and args.hash_b:
        ha, hb = load_hashes(args.hash_a), load_hashes(args.hash_b)
        for h, vas in ha.items():
            vbs = hb.get(h)
            if vbs and len(vas) == 1 and len(vbs) == 1:
                pairs.setdefault((vas[0], vbs[0]), set()).add("code-hash")
        # layout-tolerant shape hash, only for functions not yet paired: catches
        # bodies whose sole change is shifted member offsets (base classes grew)
        paired_a, paired_b = {k[0] for k in pairs}, {k[1] for k in pairs}
        sa, sb = load_hashes(args.hash_a, "shape_hash"), load_hashes(args.hash_b, "shape_hash")
        for h, vas in sa.items():
            vbs = sb.get(h)
            if vbs and len(vas) == 1 and len(vbs) == 1 and vas[0] not in paired_a and vbs[0] not in paired_b:
                pairs.setdefault((vas[0], vbs[0]), set()).add("shape-hash")
        # conflicting pairs (same a, different b) are dropped
        by_a, by_b = defaultdict(set), defaultdict(set)
        for va, vb in pairs:
            by_a[va].add(vb)
            by_b[vb].add(va)
        pairs = {k: v for k, v in pairs.items() if len(by_a[k[0]]) == 1 and len(by_b[k[1]]) == 1}

    # ---- call-graph propagation from anchor pairs ---------------------------
    rounds = []
    if args.calls_a and args.calls_b and args.hash_a and args.hash_b:
        calls_a, calls_b = load_calls(args.calls_a), load_calls(args.calls_b)
        ins_a, ins_b = load_sizes(args.hash_a), load_sizes(args.hash_b)
        a2b = {va: vb for va, vb in pairs}
        b2a = {vb: va for va, vb in pairs}
        frontier = list(pairs)
        while frontier:
            cand_a, cand_b = defaultdict(set), defaultdict(set)
            for va, vb in frontier:
                la, lb = calls_a.get(va, []), calls_b.get(vb, [])
                if not la or len(la) != len(lb):
                    continue  # positional alignment only when call lists line up exactly
                for x, y in zip(la, lb):
                    if a2b.get(x) == y or x in a2b or y in b2a:
                        continue
                    if not similar_size(ins_a.get(x), ins_b.get(y)):
                        continue
                    cand_a[x].add(y)
                    cand_b[y].add(x)
            new = [(x, next(iter(ys))) for x, ys in cand_a.items()
                   if len(ys) == 1 and len(cand_b[next(iter(ys))]) == 1]
            for x, y in new:
                pairs[(x, y)] = {"callgraph"}
                a2b[x], b2a[y] = y, x
            rounds.append(len(new))
            frontier = new

    prow, agree = [], Counter()
    for (va, vb), methods in sorted(pairs.items()):
        na, nb = a["names"].get(va, {}).get("name", ""), b["names"].get(vb, {}).get("name", "")
        m = "+".join(sorted(methods))
        state = "both-named-agree" if na and nb and same_name(na, nb) else \
                "both-named-differ" if na and nb else "a-named" if na else "b-named" if nb else "unnamed"
        agree[(m, state)] += 1
        prow.append({"a_va": f"0x{va:08X}", "b_va": f"0x{vb:08X}", "method": m,
                     "a_name": na, "b_name": nb, "state": state})
    with open(out / "function_pairs.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=["a_va", "b_va", "method", "a_name", "b_name", "state"],
                           lineterminator="\n")
        w.writeheader()
        w.writerows(prow)

    transferred = 0
    if args.transfer:
        reg = registry.load()
        for p in prow:
            if p["state"] != "b-named":
                continue
            src = b["names"][int(p["b_va"], 16)]
            if src["confidence"] not in ("confirmed", "strong"):
                continue
            cur = reg.get(p["a_va"])
            if cur and cur["status"] != "unmapped":
                continue
            reg[p["a_va"]] = {"va": p["a_va"], "name": src["name"], "status": "named", "area": src["area"],
                              "unit": "", "lineage": src["lineage"],
                              "evidence": f"cross-client:{p['method']}:{b['lock']['version']}@{p['b_va']}",
                              "confidence": "strong" if "+" in p["method"] or p["method"] == "code-hash" else "tentative"}
            transferred += 1
        registry.save(reg)

    by_method = defaultdict(dict)
    for (m, s), n in agree.items():
        by_method[m][s] = n
    summary = {
        "schemaVersion": 1,
        "a": {"version": a["lock"]["version"], "sha256": a["lock"]["sha256"]},
        "b": {"version": b["lock"]["version"], "sha256": b["lock"]["sha256"]},
        "classes": dict(presence),
        "changedAreas": dict(area_change.most_common(25)),
        "functionPairs": len(prow),
        "pairsByMethodAndNaming": by_method,
        "transferredIntoA": transferred,
        "callgraphRounds": rounds,
    }
    (out / "summary.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(summary, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
