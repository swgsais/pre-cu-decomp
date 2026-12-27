"""Write the complete function table of the target as committed data.

Usage:
  python tools/python/function_table.py <function-inventory.tsv> [<function-hashes.tsv>]

  inventory: tools/ghidra/ExportFunctionInventory.java output
  hashes:    tools/ghidra/ExportFunctionHashes.java output (optional)

Writes data/target/functions.csv with one row per function, excluding MSVC EH
funclets (Unwind@/Catch@), which belong to their parent function:

  va, size, kind (function|thunk|tiny), callers, callees, instructions, code_hash

Only facts about the binary are written (addresses, sizes, counts and a
non-reversible normalized-instruction hash), not names or code. Names come
from symbols/functions.csv. The table is regenerated after every Ghidra pass
that creates functions (CreateVtableSlotFunctions, ApplyRepoSymbols).

Rows of kind `unlisted` are functions the Ghidra inventory does not have. They are known only from
a call, a jump or a pushed address in another function. They are kept when the table is rebuilt.
"""

from __future__ import annotations

import csv
import json
import sys

from pcu_pe import REPO_ROOT, load_lock

FUNCLET = ("Unwind@", "Catch@", "Catch_All@")


def main(argv: list[str]) -> int:
    hashes = {}
    if len(argv) > 2:
        with open(argv[2], encoding="utf-8") as f:
            hashes = {r["entry"]: r for r in csv.DictReader(f, delimiter="\t")}
    rows = []
    with open(argv[1], encoding="utf-8") as f:
        for r in csv.DictReader(f, delimiter="\t"):
            if r["name"].startswith(FUNCLET):
                continue
            size = int(r["size"])
            kind = "thunk" if r["thunk"] == "true" else "tiny" if size <= 8 else "function"
            h = hashes.get(r["entry"], {})
            rows.append({"va": r["entry"], "size": size, "kind": kind, "callers": r["callers"],
                         "callees": r["callees"], "instructions": h.get("instructions", ""),
                         "code_hash": h.get("hash", "")})
    out = REPO_ROOT / "data/target/functions.csv"
    known = {r["va"] for r in rows}
    if out.exists():
        with open(out, encoding="utf-8") as f:
            rows += [r for r in csv.DictReader(f) if r["kind"] == "unlisted" and r["va"] not in known]
    rows.sort(key=lambda r: r["va"])
    with open(out, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0]), lineterminator="\n")
        w.writeheader()
        w.writerows(rows)
    kinds = {}
    for r in rows:
        kinds[r["kind"]] = kinds.get(r["kind"], 0) + 1
    print(json.dumps({"target": load_lock()["version"], "functions": len(rows), "byKind": kinds,
                      "withHash": sum(bool(r["code_hash"]) for r in rows)}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
