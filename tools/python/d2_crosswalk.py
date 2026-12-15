"""D2 lineage crosswalk: structural pre-pass over the five D2 libraries.

Usage:
  python tools/python/d2_crosswalk.py            # classify, write proposals
  python tools/python/d2_crosswalk.py --stage    # also stage the ambiguous set
                                                 # for the two Qwen nodes

The D2 milestone (docs/roadmap.md) asks for a per-function
`source-matched` / `divergent` classification across sharedFoundation,
sharedFile, sharedMath, sharedNetworkMessages and archive. The 154-region
review already named ~all of these functions, but the registry rows are still
`named`, not promoted. This tool decides, from structural evidence alone,
which rows can be promoted without a second look and which genuinely need a
body-by-body LLM review.

Signals (all already in the vault / registry, no Ghidra, no binary read):
  rv        region-review verdict for the VA (match-strong / no-source-...)
  str       target string literals vs the lineage seed's string literals
  call      target callee names vs the lineage seed's call list
  name      registry name vs the lineage seed name (exact / stripped / leaf)
  size      function size in bytes (small + name-agree => trivial match)

Classification (precision first; a wrong `divergent` sends a function down the
expensive reconstruct-from-binary path, so only clear cases are auto-decided):
  source-matched   rv=match-strong, or str>=0.5, or (name-agree and size<=64
                   and no contradicting string signal)
  divergent        rv=no-source-counterpart
  ambiguous         everything else -> LLM review (both nodes)

Outputs (under data/crosswalk/):
  d2_prepass.tsv     one row per D2 function: the proposed status + signals
  d2_ambiguous.tsv   the ambiguous subset, in the region-review column format
  d2_summary.json    counts per library and tier

Nothing is merged or committed. Apply with a reviewed pass, then
`symbols.py check`.
"""

from __future__ import annotations

import csv
import json
import re
import sys
from collections import Counter
from pathlib import Path

from pcu_pe import REPO_ROOT

REG = REPO_ROOT / "symbols" / "functions.csv"
VAULT = Path("<decomp-vault>")
REVIEW = Path("<rig>/review")
OUT = REPO_ROOT / "data" / "crosswalk"

LIBS = ("sharedFoundation", "sharedFile", "sharedMath",
        "sharedNetworkMessages", "archive")

STR_MATCH = 0.5      # fraction of the seed's strings the target must share


def load_registry() -> dict[str, dict]:
    with REG.open(encoding="utf-8", newline="") as f:
        return {r["va"]: r for r in csv.DictReader(f)}


def load_call_graph() -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    with (VAULT / "raw-exports" / "call-graph.tsv").open() as f:
        next(f)
        for line in f:
            p = line.rstrip("\n").split("\t")
            if len(p) >= 2:
                out[p[0].lower()] = p[1].split()
    return out


def load_strings() -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    with (VAULT / "raw-exports" / "function-strings.tsv").open(
            encoding="utf-8", errors="replace") as f:
        next(f)
        for line in f:
            p = line.rstrip("\n").split("\t")
            if len(p) >= 4:
                out.setdefault(p[0].lower(), []).append(p[3])
    return out


def load_sizes() -> dict[str, int]:
    out: dict[str, int] = {}
    with (VAULT / "raw-exports" / "function-inventory.tsv").open() as f:
        next(f)
        for line in f:
            p = line.rstrip("\n").split("\t")
            if len(p) >= 4:
                try:
                    out[p[0].lower()] = int(p[3])
                except ValueError:
                    pass
    return out


def load_source_calls():
    """(file, line) -> row, plus name indexes for header-declaration seeds.

    Many registry `lineage` values point at a declaration in a `.h`; the
    definition (and its body) lives in a `.cpp`. `resolve_seed` falls back to
    the unique same-named definition so the structural comparison still runs.
    """
    out: dict[tuple[str, str], dict] = {}
    by_name: dict[str, list[dict]] = {}
    by_strip: dict[str, list[dict]] = {}
    with (VAULT / "raw-exports" / "source-calls.tsv").open(
            encoding="utf-8", errors="replace") as f:
        for r in csv.DictReader(f, delimiter="\t"):
            out[(r["file"], r["line"])] = r
            by_name.setdefault(r["name"], []).append(r)
            by_strip.setdefault(strip_targs(r["name"]), []).append(r)
    return out, by_name, by_strip


def load_review_verdicts() -> dict[str, str]:
    """va -> region-review verdict (from the merged region TSVs)."""
    out: dict[str, str] = {}
    for p in sorted(REVIEW.glob("*/region-*.tsv")):
        try:
            lines = p.read_text(errors="replace").splitlines()
        except OSError:
            continue
        for line in lines[1:]:
            f = line.split("\t")
            if len(f) == 6 and f[0].startswith("0x"):
                out[f[0].lower()] = f[1]
    return out


def resolve_seed(lineage: str, name: str,
                 sc: dict, by_name: dict, by_strip: dict) -> dict | None:
    """The lineage definition to compare against, or None.

    First the registry `lineage` path:line (the seed the name came from);
    then the unique same-named definition elsewhere in the tree (a `.h`
    declaration whose body lives in a `.cpp`). Ambiguous (multi) name hits
    are left to the LLM rather than guessed.
    """
    if ":" in lineage:
        f, ln = lineage.rsplit(":", 1)
        seed = sc.get((f, ln))
        if seed:
            return seed
    cands = by_name.get(name) or by_strip.get(strip_targs(name)) or []
    return cands[0] if len(cands) == 1 else None


def strip_targs(name: str) -> str:
    out, depth = [], 0
    for ch in name:
        if ch == "<":
            depth += 1
        elif ch == ">":
            depth = max(0, depth - 1)
        elif depth == 0:
            out.append(ch)
    return "".join(out)


def norm(name: str) -> str:
    name = re.sub(r"\s+", "", name)
    return re.sub(r"operator(?=[A-Za-z_])", "operator ", name)


def leaf(name: str) -> str:
    return name.rsplit("::", 1)[-1]


def src_call_leaves(row: dict) -> set[str]:
    out = set()
    for tok in row["calls"].split():
        kind, name = tok.split(":", 1)
        out.add(name if kind in ("q", "i", "n") else leaf(name))
    return out


def src_strings(row: dict) -> set[str]:
    if not row.get("strings"):
        return set()
    try:
        return set(json.loads(row["strings"]))
    except json.JSONDecodeError:
        return set()


def name_agrees(reg_name: str, seed_name: str) -> bool:
    """Exact or template-stripped name equality.

    Deliberately NOT leaf-only: `Vector::cross` and `Matrix::cross` share a
    leaf but are different functions. Leaf equality is only a *hint* for the
    LLM pass, never an auto-decision.
    """
    a, b = norm(reg_name), norm(seed_name)
    return a == b or strip_targs(a) == strip_targs(b)


# Evidence that the registry name was derived from the TARGET (its body,
# strings, exports or call graph) rather than from lineage position alone
# (rtti-slot / tu-layout / ctor-dtor). Only then does "name agrees with the
# lineage seed" count as a second, independent signal.
TARGET_SIDE = ("body-review", "string-lineage", "string-anchor", "export",
               "callgraph-lineage", "manual", "lib-signature", "stl-review",
               "install-idiom", "tu-witness")


def is_target_side(evidence: str) -> bool:
    first = evidence.split(";")[0].split(":")[0]
    return any(first == t or first.startswith(t) for t in TARGET_SIDE)


def is_compiler_generated(name: str) -> bool:
    """Bodies the compiler emits with no source definition of its own."""
    return "deleting_destructor" in name or name.startswith(
        ("operator new", "operator delete"))


def classify(row: dict, seed: dict | None, tstr: set[str],
             tcall: set[str], size: int, rv: str | None) -> tuple[str, str]:
    """Return (status, evidence) for one D2 function.

    `seed` is the lineage definition to compare against (resolved from the
    registry `lineage` path:line, or by unique name for header declarations).
    """
    sstr = src_strings(seed) if seed else set()
    scall = src_call_leaves(seed) if seed else set()

    str_ov = (len(tstr & sstr) / len(sstr)) if sstr else None
    call_ov = (len(tcall & scall) / len(tcall | scall)) if (tcall | scall) else None
    nmatch = name_agrees(row["name"], seed["name"]) if seed else False

    # --- auto source-matched ---------------------------------------------
    if rv == "match-strong":
        return "source-matched", "d2-prepass;rv-match-strong"
    if str_ov is not None and str_ov >= STR_MATCH:
        return "source-matched", f"d2-prepass;str={str_ov:.2f}"
    # Name agrees with the lineage seed AND the name was derived from the
    # target's own body/strings/exports (a second, independent signal).
    # Contradicted when the seed carries strings the target lacks.
    if (nmatch and is_target_side(row.get("evidence", ""))
            and not (sstr and not tstr)):
        return "source-matched", "d2-prepass;name+target-evidence"

    # --- auto divergent ---------------------------------------------------
    if rv == "no-source-counterpart":
        return "divergent", "d2-prepass;rv-no-counterpart"
    if seed is None and is_compiler_generated(row["name"]):
        # deleting destructor / operator new|delete: compiler-emitted, no
        # source definition to match.
        return "divergent", "d2-prepass;compiler-generated"

    # --- ambiguous: needs a body-by-body LLM review -----------------------
    bits = []
    if rv:
        bits.append(f"rv={rv}")
    if str_ov is not None:
        bits.append(f"str={str_ov:.2f}")
    if call_ov is not None:
        bits.append(f"call={call_ov:.2f}")
    if nmatch:
        bits.append("name")
    if seed is None:
        bits.append("no-seed")
    return "ambiguous", "d2-prepass;" + ";".join(bits) if bits else "d2-prepass"


def main(argv: list[str]) -> int:
    stage = "--stage" in argv
    reg = load_registry()
    cg = load_call_graph()
    fstr = load_strings()
    sizes = load_sizes()
    sc, sc_by_name, sc_by_strip = load_source_calls()
    rv = load_review_verdicts()

    OUT.mkdir(parents=True, exist_ok=True)

    rows_out = []
    ambig = []
    by_lib: Counter = Counter()
    by_status: Counter = Counter()
    by_lib_status: Counter = Counter()

    for va, row in sorted(reg.items()):
        lineage = row.get("lineage", "")
        lib = next((L for L in LIBS if L in lineage), None)
        if lib is None:
            continue
        tstr = set(fstr.get(va.lower(), []))
        tcall = set()
        for c in cg.get(va.lower(), []):
            nm = reg.get(c.lower(), {}).get("name", "")
            if nm and not nm.startswith("pc_"):
                tcall.add(leaf(nm))
        size = sizes.get(va.lower(), 0)
        seed = resolve_seed(lineage, row["name"], sc, sc_by_name, sc_by_strip)
        rvv = rv.get(va.lower())

        status, evidence = classify(row, seed, tstr, tcall, size, rvv)
        by_lib[lib] += 1
        by_status[status] += 1
        by_lib_status[(lib, status)] += 1

        rows_out.append([va, row["name"], lib, status, evidence,
                         row.get("confidence", "")])
        if status == "ambiguous":
            # region-review column format for the LLM pass
            ambig.append([va, "", row["name"], lineage, "", evidence])

    with (OUT / "d2_prepass.tsv").open("w", encoding="utf-8", newline="") as f:
        w = csv.writer(f, delimiter="\t", lineterminator="\n")
        w.writerow(["va", "name", "lib", "status", "evidence", "confidence"])
        w.writerows(rows_out)

    with (OUT / "d2_ambiguous.tsv").open("w", encoding="utf-8", newline="") as f:
        w = csv.writer(f, delimiter="\t", lineterminator="\n")
        w.writerow(["va", "verdict", "name", "file", "line", "evidence"])
        w.writerows(ambig)

    summary = {
        "total": len(rows_out),
        "byStatus": dict(by_status),
        "byLib": dict(by_lib),
        "byLibStatus": {f"{lib}/{st}": c
                        for (lib, st), c in sorted(by_lib_status.items())},
        "ambiguous": len(ambig),
    }
    (OUT / "d2_summary.json").write_text(json.dumps(summary, indent=2) + "\n",
                                         encoding="utf-8")
    print(json.dumps(summary, indent=2))

    if stage:
        stage_ambiguous(ambig)
    return 0


def stage_ambiguous(ambig: list[list[str]]) -> None:
    """Split the ambiguous set across the two nodes and write a task spec.

    The two region-reviewer nodes (A and B) each take half, in address order,
    so neither is starved and the work is reproducible. Each node writes its
    own result TSV in the region-review column format; d2_apply.py merges them.
    """
    staged = OUT / "d2_stage"
    staged.mkdir(parents=True, exist_ok=True)
    half = (len(ambig) + 1) // 2
    splits = {"a": ambig[:half], "b": ambig[half:]}
    for node, rows in splits.items():
        p = staged / f"d2_ambiguous_{node}.tsv"
        with p.open("w", encoding="utf-8", newline="") as f:
            w = csv.writer(f, delimiter="\t", lineterminator="\n")
            w.writerow(["va", "verdict", "name", "file", "line", "evidence"])
            w.writerows(rows)
        print(f"staged node {node}: {len(rows)} -> {p}")
    (staged / "tasks.txt").write_text(
        "D2 ambiguous set: confirm source-matched vs divergent per function.\n"
        "For each row read the decompiled C (VA at <decomp-vault>/decompiled/"
        "AABB/AABBCCDD.c) and the lineage source at `file` (under "
        "<lineage-src> or "
        "<lineage-upstream-src>). Decide:\n"
        "  source-matched  body agrees with the lineage definition (calls, "
        "constants, strings, control flow)\n"
        "  divergent       body differs, or no lineage counterpart exists\n"
        "Write one row per input VA, tab-separated: va\\tverdict\\tevidence\n"
        "verdict is `source-matched` or `divergent`; evidence is one short "
        "sentence naming the concrete features. Never promote a guess.\n"
    )


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
