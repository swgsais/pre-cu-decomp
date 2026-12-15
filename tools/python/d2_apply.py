"""Apply the D2 crosswalk classification to the registry.

Usage:
  python tools/python/d2_apply.py            # apply prepass + LLM results
  python tools/python/d2_apply.py --dry-run  # report what would change

Reads:
  data/crosswalk/d2_prepass.tsv      auto source-matched / divergent / ambiguous
  data/crosswalk/d2_llm_results.tsv  LLM verdicts for the ambiguous set

For every D2 function (lineage in one of the five D2 libraries) whose current
status is `named`, promote it:
  prepass source-matched            -> source-matched  (+d2-crosswalk:prepass)
  prepass divergent                 -> divergent       (+d2-crosswalk:prepass)
  prepass ambiguous + LLM matched   -> source-matched  (+d2-crosswalk:llm)
  prepass ambiguous + LLM divergent -> divergent       (+d2-crosswalk:llm)
  prepass ambiguous + LLM unknown   -> stays named (not promoted)

Rows already above `named` (reconstructed/verified) are never touched. The
evidence column is appended to, not replaced, so the original evidence is
preserved. This is the registry-merge step; run `symbols.py check` after.
"""

from __future__ import annotations

import csv
import sys
from collections import Counter
from pathlib import Path

from pcu_pe import REPO_ROOT

import symbols as registry

CROSS = REPO_ROOT / "data" / "crosswalk"
PREPASS = CROSS / "d2_prepass.tsv"
LLM = CROSS / "d2_llm_results.tsv"
SECOND = CROSS / "d2_secondpass_results.tsv"

LIBS = ("sharedFoundation", "sharedFile", "sharedMath",
        "sharedNetworkMessages", "archive")


def load_tsv(path: Path) -> dict[str, dict]:
    out: dict[str, dict] = {}
    if not path.exists():
        return out
    with path.open(encoding="utf-8", newline="") as f:
        for r in csv.DictReader(f, delimiter="\t"):
            out[r["va"].lower()] = r
    return out


def d2_lib(lineage: str) -> str | None:
    return next((L for L in LIBS if L in lineage), None)


def apply_second_pass(rows: dict, dry: bool) -> Counter:
    """Apply d2_secondpass_results.tsv to rows still `named`.

    The second pass re-decided the first pass's `unknown` set (with a fixed
    lineage-body resolver, a template-aware prompt, and a structural macro
    pass). Verdicts: source-matched / divergent promote; unknown stays named.
    """
    second = load_tsv(SECOND)
    changed: Counter = Counter()
    by_lib: Counter = Counter()
    for va, row in rows.items():
        if row["status"] != "named":
            continue
        lib = d2_lib(row.get("lineage", ""))
        if lib is None:
            continue
        s = second.get(va.lower())
        if not s:
            continue
        verdict = s.get("verdict", "").strip()
        if verdict == "source-matched":
            new, tag = "source-matched", "d2-crosswalk:secondpass"
        elif verdict == "divergent":
            new, tag = "divergent", "d2-crosswalk:secondpass"
        else:
            continue  # unknown / missing: stays named
        by_lib[lib] += 1
        changed[new] += 1
        if not dry:
            ev = row.get("evidence", "")
            row["evidence"] = (ev + ";" + tag) if ev else tag
            row["status"] = new
    return changed, by_lib


def main(argv: list[str]) -> int:
    dry = "--dry-run" in argv
    second_only = "--second-pass" in argv
    rows = registry.load()
    pre = load_tsv(PREPASS)
    llm = load_tsv(LLM)

    if second_only:
        changed, by_lib = apply_second_pass(rows, dry)
        if dry:
            print("DRY RUN — would change:")
        else:
            registry.save(rows)
            print("changed:")
        for k, v in sorted(changed.items()):
            print(f"  {k:16s} {v}")
        print("  by lib:")
        for k, v in sorted(by_lib.items()):
            print(f"    {k:22s} {v}")
        print(f"  total promoted: {sum(changed.values())}")
        return 0

    changed: Counter = Counter()
    by_lib: Counter = Counter()
    for va, row in rows.items():
        if row["status"] != "named":
            continue
        lib = d2_lib(row.get("lineage", ""))
        if lib is None:
            continue

        p = pre.get(va.lower())
        if p and p["status"] == "source-matched":
            new, tag = "source-matched", "d2-crosswalk:prepass"
        elif p and p["status"] == "divergent":
            new, tag = "divergent", "d2-crosswalk:prepass"
        elif p and p["status"] == "ambiguous":
            l = llm.get(va.lower())
            if l and l["verdict"] == "source-matched":
                new, tag = "source-matched", "d2-crosswalk:llm"
            elif l and l["verdict"] == "divergent":
                new, tag = "divergent", "d2-crosswalk:llm"
            else:
                continue  # unknown / no LLM verdict: stays named
        else:
            continue

        by_lib[lib] += 1
        changed[new] += 1
        if not dry:
            ev = row.get("evidence", "")
            row["evidence"] = (ev + ";" + tag) if ev else tag
            row["status"] = new

    if dry:
        print("DRY RUN — would change:")
    else:
        registry.save(rows)
        print("changed:")
    for k, v in sorted(changed.items()):
        print(f"  {k:16s} {v}")
    print("  by lib:")
    for k, v in sorted(by_lib.items()):
        print(f"    {k:22s} {v}")
    print(f"  total promoted: {sum(changed.values())}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
