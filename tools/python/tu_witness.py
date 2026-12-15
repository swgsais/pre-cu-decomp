"""Find which lineage translation unit a target function belongs to, from strings.

Usage:
  python tools/python/tu_witness.py <lineage-src-root> <function-strings.tsv> <out.tsv> [--validate]

A string literal that occurs in exactly one client `.cpp` of the lineage tree
(anywhere in the file: function bodies and file-scope initializers) and is
referenced from the target is a witness: the referencing function was
compiled from that file. File-scope constants are initialized by the CRT
static-initializer functions, so this also places translation units that have
no named function yet.

Output columns: va, file, strings (count of distinct witness strings).
A function with witnesses for two different files is dropped.

--validate compares each witness with the lineage file of the registry row at
that address, where one exists.
"""

from __future__ import annotations

import csv
import json
import multiprocessing
import re
import sys
from collections import Counter, defaultdict
from pathlib import Path

from source_calls import STRING_RE, _unescape, wanted
from vtable_names import clean

import symbols as registry

MIN_LEN = 6
_ROOT: Path | None = None


def _init(root: str) -> None:
    global _ROOT
    _ROOT = Path(root)


def _file_strings(rel: str) -> tuple[str, list[str]]:
    try:
        text = clean((_ROOT / rel).read_text(encoding="latin-1"))
    except OSError:
        return rel, []
    out = set()
    for m in STRING_RE.finditer(text):
        g = m.group()
        if g[0] == '"':
            v = _unescape(g)
            if len(v) >= MIN_LEN:
                out.add(v)
    return rel, sorted(out)


def main(argv: list[str]) -> int:
    args = [a for a in argv[1:] if not a.startswith("--")]
    if len(args) < 3:
        print(__doc__)
        return 2
    root = Path(args[0]).resolve()
    rels = sorted(p.relative_to(root).as_posix() for p in root.rglob("*.cpp") if wanted(p.relative_to(root)))
    owner: dict[str, set[str]] = defaultdict(set)
    with multiprocessing.Pool(initializer=_init, initargs=(str(root),)) as pool:
        for rel, strs in pool.imap(_file_strings, rels, chunksize=16):
            for s in strs:
                owner[s].add(rel)
    # strings also present in any header are not file-specific
    hdr = sorted(p.relative_to(root).as_posix() for ext in ("*.h", "*.inl", "*.hpp") for p in root.rglob(ext)
                 if wanted(p.relative_to(root)))
    with multiprocessing.Pool(initializer=_init, initargs=(str(root),)) as pool:
        for rel, strs in pool.imap(_file_strings, hdr, chunksize=16):
            for s in strs:
                owner[s].add(rel)
    unique = {s: next(iter(f)) for s, f in owner.items() if len(f) == 1 and next(iter(f)).endswith(".cpp")}

    votes: dict[int, Counter] = defaultdict(Counter)
    with open(args[1], encoding="utf-8") as f:
        next(f)
        for line in f:
            e, _va, _kind, text = line.rstrip("\n").split("\t", 3)
            s = json.loads(text)
            if s in unique:
                votes[int(e, 16)][unique[s]] += 1
    wit = {va: next(iter(c.items())) for va, c in votes.items() if len(c) == 1}
    print(f"files={len(rels)} file-unique strings={len(unique)} witnessed functions={len(wit)} "
          f"conflicting={len(votes) - len(wit)} files witnessed={len({f for f, _ in wit.values()})}")
    with open(args[2], "w", encoding="utf-8", newline="") as f:
        w = csv.writer(f, delimiter="\t", lineterminator="\n")
        w.writerow(["va", "file", "strings"])
        for va in sorted(wit):
            w.writerow([f"0x{va:08X}", wit[va][0], wit[va][1]])
    if "--validate" in argv:
        reg = registry.load()
        both = ok = 0
        bad = []
        for va, (file, n) in wit.items():
            r = reg.get(f"0x{va:08X}")
            lin = r["lineage"].split(":")[0] if r else ""
            if lin.endswith(".cpp"):
                both += 1
                if lin == file:
                    ok += 1
                elif len(bad) < 12:
                    bad.append((f"0x{va:08X}", r["name"], lin.split("/")[-1], file.split("/")[-1], n))
        print(json.dumps({"withRegistryFile": both, "agree": ok,
                          "precision": round(ok / both, 4) if both else None}))
        for b in bad:
            print("  mismatch", b)
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
