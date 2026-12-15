"""Merge names proposed by per-function body review into the registry.

Usage:
  python tools/python/review_names.py <results.tsv>... [--apply]
  python tools/python/review_names.py --audit <audit.tsv>... [--apply]

Input rows (vault, one file per review batch):
  va, file, name, line, verdict, evidence
`verdict` is match-strong, match-weak, no-source-counterpart or unknown. A
reviewer compared the decompiled body of an unnamed function with the
definitions of one lineage source file.

A proposed match is accepted only when all of these hold:
  - the address is in the function table and has no registry name, or only a
    provisional `pc_` role name (which the reviewed name replaces);
  - no other address holds that definition (name and line; overloads share a
    name), and no other row proposes it;
  - the definition's line number lies strictly between the lines of the
    nearest named functions of the same file below and above the address
    (source order equals link order);
a strong match that fails only the source-order check is kept as
`tentative` with evidence `body-review;match-strong;out-of-source-order`;
otherwise it is rejected and reported. Evidence `body-review;<verdict>`,
confidence `strong` for match-strong and `tentative` for match-weak.
"""

from __future__ import annotations

import bisect
import csv
import sys
from collections import Counter, defaultdict

from pcu_pe import REPO_ROOT

import symbols as registry
from callgraph_names import strip_targs


_DEFS = None


def lineage_file(name: str, line: str, packet_file: str) -> str:
    """A correction may name a definition in another file (a neighbour's
    function in the packet's range). Use the file that defines `name` at
    `line` when it is not the packet's file and exactly one file does."""
    global _DEFS
    import os
    src = os.environ.get("REVIEW_SOURCE_CALLS", "<decomp-vault>/raw-exports/source-calls.tsv")
    if _DEFS is None:
        _DEFS = {}
        if os.path.exists(src):
            from callgraph_names import load_source
            d, _ = load_source(src)
            for n, rows in d.items():
                for x in rows:
                    _DEFS.setdefault((n, x["line"]), set()).add(x["file"])
    files = _DEFS.get((strip_targs(name), line), set())
    if not files or packet_file in files:
        return packet_file
    return next(iter(files)) if len(files) == 1 else packet_file


def apply_audit(paths: list[str], apply: bool) -> int:
    """Corrections to existing rows found during body review.

    Rows: va, file, current_name, current_line, problem, correct_name,
    correct_line, evidence. A line starting with `#checked<TAB>N` records how
    many existing names the reviewer opened. A row is acted on only when the
    registry still holds `current_name` at that address. With a correct
    name/line the row is rewritten (old name kept as `was:`); otherwise it is
    removed.
    """
    reg = registry.load()
    checked = fixed = removed = stale = 0
    problems = Counter()
    rejected = []
    for path in paths:
        with open(path, encoding="utf-8") as fh:
            lines = [ln.rstrip("\n") for ln in fh if ln.strip()]
        for ln in lines:
            if ln.startswith("#checked"):
                part = ln.split("\t")
                checked += int(part[1]) if len(part) > 1 and part[1].strip().isdigit() else 0
        body = [ln for ln in lines if not ln.startswith("#")]
        for r in csv.DictReader(body, delimiter="\t"):
            key = f"0x{int(r['va'], 16):08X}"
            cur = reg.get(key)
            if not cur or cur["name"] != r["current_name"]:
                stale += 1
                continue
            problems[r["problem"]] += 1
            name, line = (r.get("correct_name") or "").strip(), (r.get("correct_line") or "").strip()
            if r["problem"] != "missing-line" and name != cur["name"]:
                if not cur["name"].endswith("::deleting_destructor"):  # a stray line, not a wrong name
                    rejected.append((key, cur["name"], f"body-review:{r['problem']}"))
            if name and line.isdigit() and not registry.has_bad_space(name):
                old = cur["name"]
                cur["name"] = name
                cur["lineage"] = f"{lineage_file(name, line, r['file'])}:{line}"
                cur["evidence"] = f"body-review;correction:{r['problem']}" + (f";was:{old}" if old != name else "")
                cur["confidence"] = "strong"
                fixed += 1
            else:
                del reg[key]
                removed += 1
    print(f"audit: existing names checked={checked} problems={dict(problems)} rewritten={fixed} removed={removed} "
          f"stale={stale}")
    if apply:
        print(f"rejected names recorded: {registry.reject(rejected)}")
        registry.save(reg)
    return 0


def main(argv: list[str]) -> int:
    files = [a for a in argv[1:] if not a.startswith("--")]
    if not files:
        print(__doc__)
        return 2
    if "--audit" in argv:
        return apply_audit(files, "--apply" in argv)
    with open(REPO_ROOT / "data/target/functions.csv", encoding="utf-8") as f:
        table = {int(r["va"], 16) for r in csv.DictReader(f)}
    reg = registry.load()
    # Overloads share a name, so a definition is identified by name and line.
    held = Counter((strip_targs(r["name"]), r["lineage"]) for r in reg.values())
    # Template instances share a definition line but differ in their arguments
    # (`Constructor<CuiBackdrop>::get`, `Constructor<SwgCuiLocations>::get`): a
    # proposal that spells its arguments is checked against full names only.
    held_full = Counter((r["name"], r["lineage"]) for r in reg.values())
    anchors: dict[str, list[tuple[int, int]]] = defaultdict(list)
    for k, r in reg.items():
        f, _, ln = r["lineage"].partition(":")
        if f.endswith(".cpp") and ln.isdigit():
            anchors[f].append((int(k, 16), int(ln)))
    for f in anchors:
        anchors[f].sort()
    rows = []
    for path in files:
        with open(path, encoding="utf-8") as fh:
            rows += list(csv.DictReader(fh, delimiter="\t"))
    verdicts = Counter(r["verdict"] for r in rows)
    proposed = Counter((r["name"], r["line"]) for r in rows if r["verdict"].startswith("match") and r["name"])
    accepted, rejected = {}, Counter()
    for r in rows:
        if not r["verdict"].startswith("match") or not r["name"] or not r["line"].isdigit():
            continue
        va, name, line = int(r["va"], 16), r["name"], int(r["line"])
        key = f"0x{va:08X}"
        if va not in table:
            rejected["not-a-function"] += 1
        elif key in reg and not reg[key]["name"].startswith("pc_"):
            rejected["already-named"] += 1
        elif ((held_full[(name, f"{r['file']}:{line}")] if "<" in name
               else held[(strip_targs(name), f"{r['file']}:{line}")]) + proposed[(name, r["line"])]
              > (2 if name.endswith("::operator new") else 1)):
            # A memory-block-manager macro emits a plain and a placement
            # `operator new` at the same line, so that name may occur twice.
            rejected["name-not-unique"] += 1
        elif registry.has_bad_space(name):
            rejected["no-registry-spelling"] += 1
        else:
            al = anchors.get(r["file"], [])
            i = bisect.bisect_left(al, (va, 0))
            lo = al[i - 1][1] if i > 0 else -1
            hi = al[i][1] if i < len(al) else 10**9
            if not lo < line < hi:
                # In-class members, macro-generated functions and file-statics are
                # often emitted away from their source line. A strong body match
                # is still kept, as tentative and marked, so the order check stays
                # visible; weak matches out of order are rejected.
                if r["verdict"] != "match-strong":
                    rejected["out-of-source-order"] += 1
                    continue
                accepted[va] = (name, f"{r['file']}:{line}", "match-strong;out-of-source-order")
                continue
            accepted[va] = (name, f"{r['file']}:{line}", r["verdict"])
    print(f"rows={len(rows)} verdicts={dict(verdicts)}")
    print(f"accepted={len(accepted)} rejected={dict(rejected)}")
    if "--apply" in argv:
        for va, (name, lineage, verdict) in sorted(accepted.items()):
            key = f"0x{va:08X}"
            was = f";was:{reg[key]['name']}" if key in reg else ""  # a provisional role name gives way
            reg[key] = {"va": key, "name": name, "status": "named", "area": "", "unit": "", "lineage": lineage,
                        "evidence": f"body-review;{verdict}{was}",
                        "confidence": "strong" if verdict == "match-strong" else "tentative"}
            # verdict "match-strong;out-of-source-order" falls through to tentative above
        registry.save(reg)
        print(f"registry -> {len(reg)} rows")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
