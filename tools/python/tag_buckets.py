"""P0.4: tag the non-actionable buckets in the registry.

Per docs/plan-2026-12-03-post-d7.md (Phase 0, decision 2026-12-03):
compiler-generated static-init rows get a `static-init` evidence tag, and
the STLport and CRT runtime rows get a `runtime` evidence tag. Status stays
`named`; the tags exclude the rows from the plan denominator (P1.3) instead
of deleting them.

Buckets (all status `named`, none in a unit, disjoint — verified 2026-12-04):
  static-init  102,182  name matches `*_static_(init|init_body|atexit|dtor)_*`
                        or evidence starts with `crt-init-table`
                        (includes 291 `static-dtor-thunk` rows)
  STLport      19,045   name starts with `pc_stl_`, `_STL::` or `pc_stlport453_`
  runtime       2,704   evidence from a runtime-library review: `crt-review`
                        (VC6 libcmt/libcpmt body review; the plan doc's bucket
                        table said 140 because 643 of these rows fell into its
                        class/global buckets — all 783 are runtime),
                        `stl-review` (145 not caught by the name patterns),
                        `lib-signature` / `lib-signature-callee` (1,774 named
                        from VC6 static-library signatures: libxml2,
                        stlport_vc6_static, zlib, CommodityAPI, libpcre) and
                        `manual-review:crt` (2); plus 12 rows whose lineage
                        path is a stlport453/boost header

Usage:
  python tools/python/tag_buckets.py [--check]
"""

from __future__ import annotations

import csv
import re
import sys
from collections import Counter

from pcu_pe import REPO_ROOT

REG = REPO_ROOT / "symbols" / "functions.csv"
FIELDS = ["va", "name", "status", "area", "unit", "lineage", "evidence", "confidence"]

SI_RE = re.compile(r"_static_(init|init_body|atexit|dtor)_")
# VC6 libcpmt exception/runtime classes named by shape (ctor-dtor /
# deleting-dtor-shape) rather than by a runtime review
RT_EXC_RE = re.compile(
    r"^(std::)?(bad_alloc|bad_cast|bad_typeid|bad_exception|__non_rtti_object|type_info|exception)(::|$)")


def bucket(r: dict) -> str | None:
    if r["status"] != "named":
        return None
    n = r["name"]
    if SI_RE.search(n) or r["evidence"].startswith("crt-init-table"):
        return "static-init"
    if n.startswith("pc_stl_") or n.startswith("_STL::") or n.startswith("pc_stlport453_"):
        return "stl"
    if r["evidence"].startswith(("crt-review", "stl-review", "lib-signature", "manual-review:crt")):
        return "crt"
    if r["lineage"].startswith(("external/3rd/library/stlport453/", "external/3rd/library/boost/")):
        return "crt"
    if RT_EXC_RE.match(r["name"]):
        return "crt"
    return None


TAG = {"static-init": "static-init", "stl": "runtime", "crt": "runtime"}


def main(check_only: bool) -> int:
    with open(REG, newline="", encoding="utf-8") as f:
        rows = list(csv.DictReader(f))
    tagged: Counter = Counter()
    already: Counter = Counter()
    for r in rows:
        b = bucket(r)
        if not b:
            continue
        tag = TAG[b]
        tags = r["evidence"].split(";")
        if tag in tags:
            already[b] += 1
            continue
        r["evidence"] = r["evidence"] + f";{tag}"
        tagged[b] += 1
    print("tagged:", dict(tagged))
    print("already tagged:", dict(already))
    if check_only:
        return 0
    with open(REG, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=FIELDS, lineterminator="\n")
        w.writeheader()
        w.writerows(rows)
    print(f"wrote {REG}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main("--check" in sys.argv[1:]))
