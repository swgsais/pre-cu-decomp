"""Merge C runtime names from CRT body review into the registry.

Usage:
  python tools/python/crt_names.py <crt-NN.tsv> ... [--apply]
  python tools/python/crt_names.py --kind=stl <stl-NN.tsv> ... [--apply]

The same merge serves the STLport body review (`--kind=stl`; evidence
`stl-review:<file>`, area `stl`, input column `source_file`).

The client statically links the VC6 multithreaded C runtime (libcmt) and the
C++ support library (libcpmt). No library file is available for byte
signatures, so these functions are named by reviewing their bodies against
the VC6 CRT sources (`<vault>/work/crt/CRT_REVIEW_INSTRUCTIONS.md`). Rows are
`va, name, confidence, crt_file, evidence`.

A row is applied when it has a name, a confidence of `strong` or `tentative`,
and a name that passes the registry spelling check. One of these must also
hold:

- the address is unnamed;
- it holds a provisional `pc_` name;
- the row's evidence starts with `correction:` and the current name does not
  come from a stronger source (`export`, `lib-signature`, `body-review`).

Names are not required to be unique, because a CRT can carry one routine
under several entry points. A rejected `(va, name)` pair is never set again.

Evidence `crt-review[:<crt_file>]`; the row's `lineage` is empty (the CRT
source is not in the lineage tree), `area` is `crt`.
"""

from __future__ import annotations

import csv
import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import symbols  # noqa: E402


def main(argv: list[str]) -> int:
    apply = "--apply" in argv
    # --kind stl: STLport body review (stl-NN.tsv, column source_file); default crt
    kind = next((a.split("=", 1)[1] for a in argv if a.startswith("--kind=")), "crt")
    paths = [a for a in argv if not a.startswith("--")]
    reg = symbols.load()
    bad = symbols.rejected_pairs()
    stats = Counter()
    rejected = []
    for p in paths:
        with open(p, encoding="utf-8") as f:
            for r in csv.DictReader(f, delimiter="\t"):
                stats["rows"] += 1
                name = (r.get("name") or "").strip()
                conf = (r.get("confidence") or "").strip()
                if not name or conf not in ("strong", "tentative"):
                    stats["no name"] += 1
                    continue
                try:
                    key = f"0x{int(r['va'], 16):08X}"
                except ValueError:
                    stats["bad va"] += 1
                    continue
                # undname spellings of compiler helpers -> project idiom names
                name = (name.replace("`scalar deleting destructor'", "deleting_destructor")
                        .replace("`vector deleting destructor'", "deleting_destructor")
                        .replace("`scalar deleting dtor'", "deleting_destructor"))
                # overloads share one name (docs/naming.md): drop a parameter list
                cut = name.find("(", name.find("operator()") + 10 if "operator()" in name else 0)
                if cut > 0 and name.endswith(")"):
                    name = name[:cut]
                if "$" in name[1:]:  # a leading $ is a real asm symbol ($I10_OUTPUT)
                    # compiler funclets (SEH filter, __finally, EH cleanup) have no
                    # public symbol; the reviewer's label becomes a provisional role
                    import re
                    role = re.sub(r"[^a-z0-9]+", "_", name.lower()).strip("_")
                    name = f"pc_crt_{role}_{int(r['va'], 16):08X}"
                    conf = "tentative"
                if symbols.has_bad_space(name):
                    stats["bad spelling"] += 1
                    continue
                if (key, name) in bad:
                    stats["rejected before"] += 1
                    continue
                cur = reg.get(key)
                ev = (r.get("evidence") or "").strip()
                if cur and not cur["name"].startswith("pc_"):
                    if cur["name"] == name:
                        stats["already so"] += 1
                        continue
                    if not ev.startswith("correction:") or cur["evidence"].startswith(
                            ("export", "lib-signature", "body-review", "crt-review")):
                        stats["kept existing"] += 1
                        continue
                    stats["corrected"] += 1
                    rejected.append((key, cur["name"], f"{kind}-review:correction"))
                else:
                    stats["named"] += 1
                crt_file = (r.get("crt_file") or r.get("source_file") or "").strip()
                evidence = f"{kind}-review" + (f":{crt_file}" if crt_file else "")
                if cur:
                    evidence += f";was:{cur['name']}"
                reg[key] = {"va": key, "name": name, "status": "named", "area": kind, "unit": "",
                            "lineage": "", "evidence": evidence, "confidence": conf}
    print(dict(stats))
    if apply:
        print(f"rejected names recorded: {symbols.reject(rejected)}")
        symbols.save(reg)
        print(f"registry -> {len(reg)} rows")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
