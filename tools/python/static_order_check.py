#!/usr/bin/env python3
"""Compare the order of global variables in our sources with the original.

The start-up table of the original runs the initialisers of one source file in
the order of their definitions.  So the table shows the order in which a file
(and every header with constants that it includes) defined its variables.

  python tools/python/static_order_check.py [--all]

Reads symbols/functions.csv (rows with "crt-init-table;index=N") and the sources
under src/.  Prints every file whose definitions are in another order, with the
names to move.  Exit code 1 when something was found.
"""
import bisect, collections, csv, re, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def strip_comments(text):
    keep = lambda m: re.sub(r"[^\n]", " ", m[0]) if m[0][0] == "/" else m[0]
    return re.sub(r'//[^\n]*|/\*.*?\*/|"(?:\\.|[^"\\\n])*"', keep, text, flags=re.S)


def namespaces(text, at):
    """names of the namespaces around offset AT, or None inside any other braces"""
    stack = []
    for m in re.finditer(r'"(?:\\.|[^"\\\n])*"|namespace\s*(\w*)\s*\{|\{|\}', text[:at]):
        if m[0][0] == "n":
            stack.append(m[1])
        elif m[0] == "{":
            stack.append(None)
        elif m[0] == "}" and stack:
            stack.pop()
    return None if None in stack else [x for x in stack if x]


def definition(text, name):
    """offset of the definition of the qualified NAME at namespace level, or None"""
    parts = name.split("::")
    pat = r"(?<![\w.>])((?:\w+::)*)%s\b[ \t]*(?:\[[^\n]*?\][ \t]*)*(?=[;=({]|\n)" % parts[-1]
    hits = []
    for m in re.finditer(pat, text):
        around = namespaces(text, m.start())
        if around is None:
            continue
        # the statement must start with a type, not be a call or an "extern"
        start = max(text.rfind(c, 0, m.start()) for c in ";{}") + 1
        head = re.sub(r"^\s*#.*$", "", text[start:m.start()], flags=re.M).strip()
        if not head or "=" in head or re.match(r"(extern|typedef|using|return|struct|class|enum)\b", head) or "(" in re.sub(r"<.*>", "", head):
            continue
        have = around + [x for x in m[1].split("::") if x]
        if len(parts) > 1 and have[-1:] != parts[-2:-1]:
            continue
        hits.append(m.start())
    return hits[0] if hits else None


def longest_increasing(seq):
    tail, back, idx = [], [None] * len(seq), []
    for i, x in enumerate(seq):
        k = bisect.bisect_left(tail, x)
        if k == len(tail):
            tail.append(x); idx.append(i)
        else:
            tail[k] = x; idx[k] = i
        back[i] = idx[k - 1] if k else None
    out, i = set(), idx[-1] if idx else None
    while i is not None:
        out.add(i); i = back[i]
    return out


def main():
    entries = {}
    for r in csv.DictReader(open(ROOT / "symbols/functions.csv", encoding="utf-8")):
        m = re.search(r"crt-init-table;index=(\d+)", r["evidence"])
        if m and r["status"] == "reconstructed" and "::static_init" in r["name"]:
            entries[int(m[1])] = (re.sub(r"::static_init(_body)?$", "", r["name"]), r["unit"])
    headers = collections.defaultdict(dict)
    for h in (ROOT / "src").rglob("*.h"):
        t = h.read_text(encoding="utf-8", errors="replace")
        if "MAKE_" in t:
            t = strip_comments(t)
            sp = re.findall(r"^\s*namespace\s+(\w+)", t, re.M)
            for m in re.finditer(r"^[ \t]*MAKE_\w+[ \t]*\((?:[^()\n]*,)?[ \t]*(\w+)[ \t]*\)", t, re.M):
                for s in sp:
                    headers[s + "::" + m[1]].setdefault(h, m.start())
    order = collections.defaultdict(list)          # (definition file, using file) -> [(index, name, offset)]
    texts = {}
    for i in sorted(entries):
        name, unit = entries[i]
        if name in headers:
            for h, at in headers[name].items():
                order[h, unit].append((i, name, at))
            continue
        if not unit.endswith(".cpp"):
            continue
        p = ROOT / unit
        if p not in texts:
            texts[p] = strip_comments(p.read_text(encoding="utf-8", errors="replace")) if p.exists() else ""
        at = definition(texts[p], name)
        if at is not None:
            order[p, unit].append((i, name, at))
    found = {}
    for (d, unit), l in order.items():
        good = longest_increasing([x[2] for x in l])
        moved = [(l[k][1], l[k - 1][1] if k else "(first)") for k in range(len(l)) if k not in good]
        if moved:
            found.setdefault((d, tuple(moved)), []).append(unit)
    seen = collections.Counter()
    for (d, moved), units in sorted(found.items(), key=lambda x: (str(x[0][0]), -len(x[1]))):
        seen[d] += 1
        if seen[d] > 1 and "--all" not in sys.argv:
            continue
        print("%s (%d file%s)" % (d.relative_to(ROOT).as_posix(), len(units), "s" if len(units) > 1 else ""))
        for n, after in moved[:12]:
            print("    %s belongs after %s" % (n, after))
    print("%d definition files in another order, %d compared" % (len(seen), len({d for d, _ in order})))
    return 1 if seen else 0


if __name__ == "__main__":
    sys.exit(main())
