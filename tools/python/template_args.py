"""Put template arguments that a reviewer recorded in the evidence into the name.

Usage:
  python tools/python/template_args.py <review.tsv> ...

Region and body reviewers name template instances without their arguments
(`CuiMediatorFactory::Constructor::create`) and record the instance in the
evidence (`Constructor<SwgCuiLocations>: new SwgCuiLocations(page)`). The
registry spells instances with their arguments, as in `Watcher<Object>::Watcher`
(docs/naming.md). So that 40 instances do not collapse onto one name, this
rewrites each row in place. When the evidence starts with (or mentions)
`C<args>` and the name contains the component `C::`, the name becomes
`...C<args>::...`. Spaces after commas are dropped; spaces inside the
arguments (`const Unicode::String&`) are kept, as the naming rules allow.
Rows without such evidence are left alone.
"""

from __future__ import annotations

import csv
import re
import sys

ARG = r"<((?:[^<>]|<(?:[^<>]|<[^<>]*>)*>)*)>"


def rewrite(name: str, evidence: str) -> str:
    for m in re.finditer(r"(\w+)" + ARG, evidence):
        cls, args = m.group(1), m.group(2).replace(", ", ",").strip()
        parts = name.split("::")
        if cls in parts[:-1]:
            i = parts.index(cls)
            parts[i] = f"{cls}<{args}>"
            return "::".join(parts)
    return name


def main(argv: list[str]) -> int:
    for p in argv:
        with open(p, encoding="utf-8") as f:
            rows = list(csv.DictReader(f, delimiter="\t"))
        if not rows:
            continue
        changed = 0
        for r in rows:
            if r.get("name") and "<" not in r["name"]:
                new = rewrite(r["name"], r.get("evidence", ""))
                if new != r["name"]:
                    r["name"] = new
                    changed += 1
        with open(p, "w", encoding="utf-8", newline="") as f:
            w = csv.DictWriter(f, fieldnames=list(rows[0].keys()), delimiter="\t", lineterminator="\n")
            w.writeheader()
            w.writerows(rows)
        print(f"{p}: {changed} names given template arguments")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
