"""Unit-assignment cascade for registry rows (used by recomp_plan.py, P1.1).

Per docs/plan-2026-12-03-post-d7.md (Phase 1): every named function is in a
plan unit, tagged non-actionable (P0.4), or on the exception list. The
registry `unit` column means "the file exists under src/ in this repo"
(check() enforces it); unit membership for *planned* units lives in the plan
(data/recomp/units.csv), which recomp_plan.py builds with this cascade:

  1. existing    the registry row already has a unit (reconstructed/verified
                 rows, P0.5 tu-triage rows)
  2. lineage     the row's lineage path:line — a .cpp is its own unit; a .h
                 maps to the same-stem .cpp beside it, else the unique
                 same-stem .cpp in the same library, else the header itself
                 (header unit)
  3. func-match  the name (template args stripped) defined in the lineage
                 tree (source_calls.functions_in over all client-relevant
                 files); a unique .cpp wins, a unique header maps to its
                 same-stem .cpp
  4. class-match the class prefix (before the last `::`) declared in the
                 lineage tree — including qualified out-of-line definitions
                 (`class A::B {`) and namespace-nested classes; the last
                 segment is tried too (file-local nested classes are named
                 with their enclosing context); unit is the same-stem .cpp
                 beside the declaration, else the declaration file
  5. callgraph   unanimous vote of >=2 distinct callers/callees whose registry
                 rows already have a unit (same rule as P0.5's tu-triage,
                 area-consistent)

Everything else is an exception (data/recomp/exceptions.csv): the untriaged
provisional names (P0.5) and the real-named functions whose class is not in
the lineage (binary-only or 2005-removed classes, manual assignment).

This module is side-effect free; recomp_plan.py owns the outputs.
"""

from __future__ import annotations

import csv
import re
from collections import Counter, defaultdict
from pathlib import Path

import source_calls as sc

CALLGRAPH = "<decomp-vault>/raw-exports/call-graph.tsv"
MIN_VOTERS = 2

# `class A::B {` / `struct A::B : C {` — qualified out-of-line definition.
# Matched against the statement head (text up to the opening brace), so it
# must end at the head's end, not at a brace.
QUAL_CLASS_RE = re.compile(
    r"\b(?:class|struct)\s+([A-Za-z_]\w*(?:::[A-Za-z_]\w*)+)\s*(?:final\s*)?(?::[^;{}()]*)?$")


def is_tagged(r: dict) -> bool:
    """A row tagged non-actionable by P0.4 (static-init / runtime)."""
    tags = r["evidence"].split(";")
    return "static-init" in tags or "runtime" in tags


def is_untriaged(r: dict) -> bool:
    return "untriaged" in r["evidence"].split(";")


def class_prefix(name: str) -> str:
    """Everything before the last top-level `::` (template args ignored)."""
    depth, last = 0, -1
    for i, ch in enumerate(name):
        if ch == "<":
            depth += 1
        elif ch == ">":
            depth -= 1
        elif depth == 0 and name.startswith("::", i):
            last = i
    return name[:last] if last > 0 else ""


def last_segment(qualified: str) -> str:
    """The last `::`-segment of a qualified name, template args stripped."""
    depth, last = 0, -1
    for i, ch in enumerate(qualified):
        if ch == "<":
            depth += 1
        elif ch == ">":
            depth -= 1
        elif depth == 0 and qualified.startswith("::", i):
            last = i
    return sc.strip_targs(qualified[last + 2:] if last >= 0 else qualified)


def preprocess(raw: str) -> str:
    """Same lexical cleanup source_calls uses before scanning."""
    return sc.STRING_RE.sub('""', sc.clean(raw))


def unit_from_path(rel: str, root: Path, cpp_by_stem: dict[str, list[str]]) -> str:
    """Unit for a lineage .cpp/.h path (relative to the lineage src root)."""
    if rel.endswith(".cpp"):
        return rel
    d, stem = rel.rsplit("/", 1)
    stem = stem.rsplit(".", 1)[0]
    cand = f"{d}/{stem}.cpp"
    if (root / cand).exists():
        return cand
    lib = "/".join(rel.split("/")[:4]) if rel.startswith(("engine/", "game/")) else ""
    hits = [c for c in cpp_by_stem.get(stem, []) if not lib or c.startswith(lib)]
    if len(hits) == 1:
        return hits[0]
    return rel  # header-only / template unit


def build_class_index(root: Path, rels: list[str]) -> dict[str, set[str]]:
    """Qualified class name -> set of files declaring it.

    Uses the same scope tracking as source_calls.functions_in so the
    qualification matches the function names it indexes.
    """
    idx: dict[str, set[str]] = defaultdict(set)
    for rel in rels:
        p = root / rel
        try:
            text = preprocess(p.read_text(encoding="latin-1"))
        except OSError:
            continue
        n = len(text)
        i = 0
        ns: list[tuple[str, int, bool]] = []
        depth = 0
        stmt_start = 0
        while i < n:
            ch = text[i]
            if ch == ";":
                stmt_start = i + 1
            elif ch == "}":
                depth -= 1
                if ns and ns[-1][1] == depth:
                    ns.pop()
                stmt_start = i + 1
            elif ch == "{":
                head = text[stmt_start:i]
                hs = head.strip()
                nm = re.match(r"(?:inline\s+)?namespace\s*([A-Za-z_]\w*)?\s*$", hs)
                qm = QUAL_CLASS_RE.search(hs)
                cm = None if (nm or qm) else sc.CLASS_HEAD_RE.search(sc.ACCESS_STRIP_RE.sub(" ", hs))
                if nm or cm or qm or re.match(r'extern\s*""\s*$', hs):
                    name = qm.group(1) if qm else (cm.group(1) if cm else ((nm.group(1) or "") if nm else ""))
                    if cm or qm:
                        prefix = "::".join(x[0] for x in ns if x[0])
                        # a qualified out-of-line definition carries its own scope
                        key = name if (qm and "::" in name and not prefix) else ((prefix + "::" + name) if prefix else name)
                        idx[key].add(rel)
                    ns.append((name, depth, bool(cm) or bool(qm)))
                    depth += 1
                    stmt_start = i + 1
                else:
                    d, j = 0, i
                    while j < n:
                        if text[j] == "{":
                            d += 1
                        elif text[j] == "}":
                            d -= 1
                            if d == 0:
                                break
                        j += 1
                    i = j
                i += 1
                continue
            i += 1
    return idx


class Assigner:
    """Builds the lineage indexes once, then assigns units to rows."""

    def __init__(self, src_root: Path, reg: dict[str, dict]):
        self.root = src_root
        self.reg = reg
        self.binary_only: dict[str, str] = {}
        self.cpp_by_stem: dict[str, list[str]] = defaultdict(list)
        self.rels = sorted({p.relative_to(src_root).as_posix() for ext in ("*.cpp", "*.h", "*.inl", "*.hpp")
                            for p in src_root.rglob(ext) if sc.wanted(p.relative_to(src_root))})
        for rel in self.rels:
            if rel.endswith(".cpp"):
                self.cpp_by_stem[rel.rsplit("/", 1)[1].rsplit(".", 1)[0]].append(rel)
        self.func_idx: dict[str, set[str]] = defaultdict(set)
        for rel in self.rels:
            p = src_root / rel
            try:
                text = preprocess(p.read_text(encoding="latin-1"))
            except OSError:
                continue
            for name, _off, _np, _c, _i, _b in sc.functions_in(text):
                self.func_idx[sc.strip_targs(name)].add(rel)
        self.class_idx = build_class_index(src_root, self.rels)
        # caller index for the callgraph method
        self.callers: dict[str, set[str]] = defaultdict(set)
        self.callees: dict[str, list[str]] = {}
        with open(CALLGRAPH, encoding="utf-8") as f:
            for row in csv.DictReader(f, delimiter="\t"):
                e = row["entry"][2:]
                cs = row["callees"].split()
                self.callees[e] = cs
                for c in cs:
                    if len(c) == 8:
                        self.callers[c].add(e)
        self.unit_of = {va: r["unit"] for va, r in reg.items() if r["unit"]}

    def _unit_for_definition(self, definition: str, cls: str) -> str:
        """Unit for a crosswalk class definition path (same-stem .cpp beside
        the header, falling back to the unique same-stem .cpp in the library)."""
        if definition.endswith(".cpp"):
            return definition
        d, stem = definition.rsplit("/", 1)[0], cls.split("::")[0].split("<")[0]
        cand = f"{d}/{stem}.cpp"
        if (self.root / cand).exists():
            return cand
        lib = "/".join(definition.split("/")[:4])
        hits = [c for c in self.cpp_by_stem.get(stem, []) if c.startswith(lib)] or self.cpp_by_stem.get(stem, [])
        return hits[0] if len(hits) == 1 else ""

    def _vote(self, vas: set[str]) -> tuple[str | None, int]:
        votes = Counter()
        for va in vas:
            u = self.unit_of.get("0x" + va)
            if u:
                votes[u] += 1
        if len(votes) == 1 and sum(votes.values()) >= MIN_VOTERS:
            return next(iter(votes)), sum(votes.values())
        return None, 0

    def _consistent(self, r: dict, unit: str) -> bool:
        if r["area"] in ("", "misc", "unk"):
            return True
        return unit.split("library/", 1)[1].split("/", 1)[0] == r["area"]

    def _pick(self, files: set[str]) -> str:
        """Prefer a unique .cpp; a unique header maps to its same-stem .cpp;
        '' when ambiguous."""
        cpps = sorted(f for f in files if f.endswith(".cpp"))
        if len(cpps) == 1:
            return cpps[0]
        if len(files) == 1:
            return unit_from_path(next(iter(files)), self.root, self.cpp_by_stem)
        return ""

    def _class_unit(self, name: str) -> str:
        """Unit for a method of a class: by full prefix, then by last segment
        (file-local nested classes are named with their enclosing context)."""
        cp = class_prefix(name)
        if not cp:
            return ""
        if cp in self.class_idx:
            u = self._pick(self.class_idx[cp])
            if u:
                return u
        seg = last_segment(cp)
        if seg and seg != cp and seg in self.class_idx:
            return self._pick(self.class_idx[seg])
        return ""

    def assign(self, r: dict) -> tuple[str, str]:
        """(unit, method) for a registry row. unit '' = exception.

        Method is one of: existing, lineage, func-match, class-match,
        callgraph, untriaged, tagged, or '' (no-lineage-evidence exception).
        Applies to every row without a unit, whatever its status.
        """
        if r["unit"]:
            return r["unit"], "existing"
        if is_tagged(r):
            return "", "tagged"
        if is_untriaged(r):
            return "", "untriaged"
        if r["lineage"]:
            return "src/" + unit_from_path(r["lineage"].split(":")[0], self.root, self.cpp_by_stem), "lineage"
        if sc.strip_targs(r["name"]) in self.func_idx:
            u = self._pick(self.func_idx[sc.strip_targs(r["name"])])
            if u:
                return "src/" + u, "func-match"
        cp = class_prefix(r["name"])
        if cp and cp in self.binary_only:
            return "src/" + self.binary_only[cp], "binary-only"
        u = self._class_unit(r["name"])
        if u:
            return "src/" + u, "class-match"
        u, _n = self._vote(self.callers.get(r["va"][2:], set()))
        if u and self._consistent(r, u):
            return u, "callgraph"
        u, _n = self._vote(set(self.callees.get(r["va"][2:], [])))
        if u and self._consistent(r, u):
            return u, "callgraph"
        return "", ""

    def resolve(self, reg: dict[str, dict]) -> dict[str, tuple[str, str]]:
        """Cascade over all rows, then a class-consistency pass: a row whose
        class has no unit of its own but whose siblings form a strict
        lineage-anchored majority joins them (synthetic methods like
        deleting_destructor, and small ctors/dtors whose call-graph votes
        leak across library boundaries)."""
        out: dict[str, tuple[str, str]] = {va: self.assign(r) for va, r in reg.items()}
        # per class: units held by rows assigned by a strong method
        anchored: dict[str, Counter] = defaultdict(Counter)
        for va, (u, m) in out.items():
            if u and m in ("existing", "lineage", "func-match", "class-match", "binary-only") and "::" in reg[va]["name"]:
                anchored[class_prefix(reg[va]["name"])][u] += 1

        def majority(cp: str) -> str:
            c = anchored.get(cp)
            if not c:
                return ""
            top, n = c.most_common(1)[0]
            if n >= 3 and n >= 2 * (sum(c.values()) - n):
                return top
            return ""

        for va, (u, m) in out.items():
            if u or m in ("tagged", "untriaged"):
                continue
            cp = class_prefix(reg[va]["name"])
            mu = majority(cp) if cp else ""
            if mu:
                out[va] = (mu, "class-consistency")
        for va, (u, m) in out.items():
            if m != "callgraph" or "::" not in reg[va]["name"]:
                continue
            mu = majority(class_prefix(reg[va]["name"]))
            if mu and mu != u:
                out[va] = (mu, "class-consistency")
        return out
