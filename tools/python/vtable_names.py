"""Name virtual functions from RTTI vtables plus lineage declaration order.

Usage:
  python tools/python/vtable_names.py <lineage-src-root> [--apply]

For every class whose definition is known in the lineage tree, compute the
MSVC primary-vtable layout from its header:

  slots(C) = slots(primary base) with overridden entries re-owned by C,
             then C's new virtuals in declaration order.

A class is accepted only when every check passes:
  1. computed slot count == binary primary vtable slot count;
  2. every inherited slot points at the same target as the base's vtable;
  3. its primary base (if any) was itself accepted.

Slots owned by an accepted class name their target `Class::method`, unless the
target is claimed by several different names (identical-code folding,
_purecall) or the slot is part of an ambiguous overload set. The destructor
slot is named `Class::deleting_destructor` (MSVC scalar/vector deleting
destructor, which calls the real `~Class`).

Writes data/crosswalk/vtable_layout_check.csv always; with --apply merges
names into symbols/functions.csv (status named, confidence strong).
"""

from __future__ import annotations

import csv
import re
import sys
from collections import Counter, defaultdict
from pathlib import Path

from pcu_pe import REPO_ROOT

import symbols as registry

COMMENT_RE = re.compile(r"//[^\n]*|/\*.*?\*/", re.S)
PREPROC_RE = re.compile(r"^[ \t]*#(?:[^\n\\]|\\\n[^\n]*)*", re.M)
ACCESS_RE = re.compile(r"\b(public|protected|private)\s*:(?!:)")
OPERATOR_RE = re.compile(r"\boperator\s*(\(\)|[^\s(]+)\s*\(")
NAME_RE = re.compile(r"(~?\s*[A-Za-z_]\w*)\s*\(")


def blank(m: re.Match) -> str:
    return re.sub(r"[^\n]", " ", m.group())


# Release (`SwgClient_r`) configuration. `_DEBUG` is undefined; DEBUG_LEVEL 0
# makes production.h define PRODUCTION 1. Unknown macros keep their branch.
RELEASE_DEFINES = {
    "DEBUG_LEVEL": 0,
    "PRODUCTION": 1,
    "OBJECT_SUPPORTS_DESTROYED_FLAG": 1,
    "OBJECT_SUPPORTS_IS_ALTERING_FLAG": 1,
    "WIN32": 1,
    "_WIN32": 1,
}
RELEASE_UNDEFINED = {"_DEBUG", "DEBUG"}
DIRECTIVE_RE = re.compile(r"^[ \t]*#[ \t]*(if|ifdef|ifndef|elif|else|endif)\b(.*)$")


def _eval_condition(kind: str, expr: str) -> bool | None:
    """True/False for a decidable condition, None when unknown."""
    expr = expr.strip()
    if kind in ("ifdef", "ifndef"):
        name = expr.split()[0] if expr else ""
        if name in RELEASE_UNDEFINED:
            val = False
        elif name in RELEASE_DEFINES:
            val = True
        else:
            return None
        return val if kind == "ifdef" else not val
    e = re.sub(r"\bdefined\s*\(\s*(\w+)\s*\)|\bdefined\s+(\w+)",
               lambda m: "1" if (m.group(1) or m.group(2)) in RELEASE_DEFINES else
               "0" if (m.group(1) or m.group(2)) in RELEASE_UNDEFINED else "UNKNOWN", expr)
    unknown = False

    def ident(m: re.Match) -> str:
        nonlocal unknown
        w = m.group()
        if w in ("and", "or", "not"):
            return w
        if w in RELEASE_DEFINES:
            return str(RELEASE_DEFINES[w])
        if w in RELEASE_UNDEFINED:
            return "0"
        unknown = True
        return "0"

    e = re.sub(r"\b[A-Za-z_]\w*\b", ident, e.replace("&&", " and ").replace("||", " or ")
               .replace("!=", " __NE__ ").replace("!", " not ").replace(" __NE__ ", " != "))
    if unknown:
        return None
    try:
        return bool(eval(e, {"__builtins__": {}}, {}))  # noqa: S307 - digits/operators only
    except Exception:
        return None


def strip_inactive(text: str) -> str:
    """Blank lines inside preprocessor branches inactive in the Release build."""
    lines = text.split("\n")
    stack: list[tuple[bool, bool]] = []  # (branch active, some earlier branch taken)
    out = []
    for line in lines:
        m = DIRECTIVE_RE.match(line)
        active = all(a for a, _ in stack)
        if m:
            kind, expr = m.group(1), m.group(2)
            if kind in ("if", "ifdef", "ifndef"):
                v = _eval_condition(kind, expr)
                taken = True if v is None else v
                stack.append((taken, taken))
            elif kind == "elif" and stack:
                _, done = stack[-1]
                v = _eval_condition("if", expr)
                now = (not done) and (True if v is None else v)
                stack[-1] = (now, done or now)
            elif kind == "else" and stack:
                _, done = stack[-1]
                stack[-1] = (not done, True)
            elif kind == "endif" and stack:
                stack.pop()
            out.append(line)
        else:
            out.append(line if active else re.sub(r"[^\n]", " ", line))
    return "\n".join(out)


def clean(text: str) -> str:
    """Remove comments, Release-inactive branches and preprocessor lines,
    preserving offsets/newlines."""
    return PREPROC_RE.sub(blank, strip_inactive(COMMENT_RE.sub(blank, text)))


def split_top(s: str, sep: str = ",") -> list[str]:
    out, depth, cur = [], 0, []
    for ch in s:
        if ch in "<(":
            depth += 1
        elif ch in ">)":
            depth -= 1
        if ch == sep and depth == 0:
            out.append("".join(cur))
            cur = []
        else:
            cur.append(ch)
    out.append("".join(cur))
    return [x.strip() for x in out if x.strip()]


class Decl:
    __slots__ = ("key", "name", "line", "dtor", "virtual_syntax", "overloaded")

    def __init__(self, name: str, line: int, dtor: bool, nparams: int, const: bool, virtual_syntax: bool = True):
        self.name, self.line, self.dtor = name, line, dtor
        self.virtual_syntax = virtual_syntax
        self.overloaded = False
        self.key = "~" if dtor else f"{name}/{nparams}/{int(const)}"


def parse_class(text: str, leaf: str) -> tuple[list[str], list[Decl]] | None:
    """Return (base names, virtual declarations in order) for class `leaf`."""
    m = re.search(
        r"\b(?:class|struct)\s+(?:[A-Z_]+_API\s+)?" + re.escape(leaf) + r"\b\s*(?:final\s*)?(:[^;{]*)?\{", text
    )
    if not m:
        return None
    bases = []
    if m.group(1):
        for b in split_top(m.group(1)[1:]):
            b = re.sub(r"\b(public|protected|private|virtual)\b", "", b).strip()
            if b:
                bases.append(b)
    i, depth, start = m.end(), 0, m.end()
    stmt_start = i
    decls: list[Decl] = []
    inline_start = None
    while i < len(text):
        ch = text[i]
        if ch == "{":
            if depth == 0:
                inline_start = i
            depth += 1
        elif ch == "}":
            if depth == 0:
                break  # end of class body
            depth -= 1
            if depth == 0:
                stmt = text[stmt_start:inline_start]
                if re.match(r"\s*(?:(?:public|protected|private)\s*:\s*)*(class|struct|union|enum)\b", stmt):
                    j = text.find(";", i)  # nested type: skip through its terminating ';'
                    i = j if j > 0 else i
                    stmt_start = i + 1
                else:
                    _consider(stmt, stmt_start, text, leaf, decls)
                    stmt_start = i + 1
        elif ch == ";" and depth == 0:
            _consider(text[stmt_start:i], stmt_start, text, leaf, decls)
            stmt_start = i + 1
        i += 1
    return bases, decls


def _consider(stmt: str, offset: int, text: str, leaf: str, decls: list[Decl]) -> None:
    s = ACCESS_RE.sub(" ", stmt)
    is_virtual = re.search(r"\bvirtual\b", s) is not None
    dtor = re.search(r"~\s*" + re.escape(leaf) + r"\s*\(", s) is not None
    if not (is_virtual or dtor):
        return
    if re.search(r"\b(typedef|friend|using)\b", s):
        return
    op = OPERATOR_RE.search(s)
    if dtor:
        name = "~" + leaf
        paren = s.find("(", s.find("~"))
    elif op:
        name = "operator" + op.group(1)
        paren = op.end() - 1
    else:
        nm = NAME_RE.search(s)
        if not nm:
            return
        name = re.sub(r"\s+", "", nm.group(1))
        paren = nm.end() - 1
    # parameter count and trailing const
    depth, j = 0, paren
    while j < len(s):
        if s[j] == "(":
            depth += 1
        elif s[j] == ")":
            depth -= 1
            if depth == 0:
                break
        j += 1
    params = s[paren + 1 : j].strip()
    nparams = 0 if params in ("", "void") else len(split_top(params))
    const = re.match(r"\s*const\b", s[j + 1 :]) is not None
    first_tok = len(stmt) - len(stmt.lstrip())
    line = text.count("\n", 0, offset + first_tok) + 1
    decls.append(Decl(name, line, dtor, nparams, const, virtual_syntax=is_virtual))




Slot = tuple  # (owner class, Decl, ambiguous: bool)

# MSVC deleting destructors are short thunks (call ~C, test flag, call operator
# delete): 33 bytes at the median here. A much larger slot target is some other
# function, meaning the class had no virtual destructor at that slot in 2005.
DELETING_DTOR_MAX_SIZE = 96

_KEYWORD_RE = re.compile(r"\b(?:class|struct|union|enum) ")
_PUNCT_SPACE_RE = re.compile(r" ?([<>,*&]) ?")


def strip_targs(name: str) -> str:
    """`Ns::Foo<A<B>,C>::Bar` -> `Ns::Foo::Bar` (drop balanced template arguments)."""
    out, depth = [], 0
    for ch in name:
        if ch == "<":
            depth += 1
        elif ch == ">":
            depth -= 1
        elif depth == 0:
            out.append(ch)
    return "".join(out)


def registry_class(qn: str) -> str:
    """Registry spelling of a class (docs/naming.md): no elaborated-type
    keywords, no spaces next to punctuation; `unsigned int` keeps its space."""
    return _PUNCT_SPACE_RE.sub(lambda m: m.group(1), _KEYWORD_RE.sub("", qn)).strip()


class Engine:
    def __init__(self, src_root: Path):
        self.src_root = src_root
        self.classes = {r["class"]: r for r in csv.DictReader(open(REPO_ROOT / "data/rtti/classes.csv", encoding="utf-8"))}
        self.xw = {r["class"]: r for r in csv.DictReader(open(REPO_ROOT / "data/crosswalk/class_source.csv", encoding="utf-8"))}
        self.targets: dict[str, list[int]] = defaultdict(list)
        for r in csv.DictReader(open(REPO_ROOT / "data/rtti/vtable_slots.csv", encoding="utf-8")):
            self.targets[r["vtable"]].append(int(r["target"], 16))
        self.by_leaf: dict[str, list[str]] = defaultdict(list)
        for qn in self.classes:
            if "<" not in qn:
                self.by_leaf[qn.split("::")[-1]].append(qn)
        # RTTI base list per class, in hierarchy order (direct bases come first per subtree)
        self.rtti_bases: dict[str, list[str]] = defaultdict(list)
        for r in csv.DictReader(open(REPO_ROOT / "data/rtti/bases.csv", encoding="utf-8")):
            self.rtti_bases[r["class"]].append(r["base"])
        self.texts: dict[str, str] = {}
        self.parsed: dict[str, tuple | str] = {}
        self.drops: dict[str, frozenset] = {}
        self.repair_score: dict[str, int] = {}
        self.ambiguous: dict[str, set[int]] = {}
        self.memo_layout: dict[str, list | None] = {}
        self.memo_status: dict[str, str] = {}
        for qn in self.classes:
            self.parse(qn)
        self.children: dict[str, list[str]] = defaultdict(list)
        for qn, p in self.parsed.items():
            if isinstance(p, tuple) and p[0]:
                self.children[p[0]].append(qn)

    # -- parsing -----------------------------------------------------------
    def _text(self, rel: str) -> str:
        if rel not in self.texts:
            p = self.src_root / rel
            self.texts[rel] = clean(p.read_text(encoding="latin-1")) if p.exists() else ""
        return self.texts[rel]

    def _resolve(self, base: str, ctx: str) -> str | None:
        if "<" in base or "<" in ctx:
            # Template base or template context: the header names a pattern
            # (`AutoDeltaVariable<ValueType>`); the concrete base comes from RTTI.
            leaf = strip_targs(base).split("::")[-1].strip()
            for rb in self.rtti_bases.get(ctx, []):
                if strip_targs(rb).split("::")[-1] == leaf:
                    return rb
            if "<" in base:
                return None
        b = re.sub(r"<.*", "", base).strip()
        if b in self.classes:
            return b
        if "::" in ctx:
            ns = ctx.rsplit("::", 1)[0] + "::" + b
            if ns in self.classes:
                return ns
        cands = self.by_leaf.get(b.split("::")[-1], [])
        return cands[0] if len(cands) == 1 else None

    def parse(self, qn: str) -> None:
        c, x = self.classes[qn], self.xw.get(qn)
        if c["polymorphic"] != "True" or not c["primary_vtable"]:
            self.parsed[qn] = "not-polymorphic"
        elif "<" in qn and (qn.startswith("_STL::") or not x or x["status"] != "source-known"
                            or not x["definition"]):
            self.parsed[qn] = "template-instance"
        elif not x or x["status"] != "source-known" or not x["definition"]:
            self.parsed[qn] = "no-lineage-definition"
        else:
            text = self._text(x["definition"])
            res = parse_class(text, strip_targs(qn).split("::")[-1]) if text else None
            if res is None:
                self.parsed[qn] = "parse-failed"
                return
            bases, decls = res
            poly = [r for r in (self._resolve(b, qn) for b in bases)
                    if r and self.classes[r]["polymorphic"] == "True"]
            counts = Counter(d.name for d in decls if not d.dtor)
            for d in decls:
                d.overloaded = counts[d.name] > 1 and not d.dtor
            self.parsed[qn] = (poly[0] if poly else None, poly[1:], decls, x["definition"])

    # -- layout --------------------------------------------------------------
    def reset(self) -> None:
        self.memo_layout.clear()
        self.memo_status.clear()

    def layout(self, qn: str) -> list | None:
        if qn in self.memo_layout:
            return self.memo_layout[qn]
        self.memo_layout[qn] = None  # cycle guard
        p = self.parsed[qn]
        if not isinstance(p, tuple):
            return None
        primary, secondary, decls, _ = p
        slots: list = []
        if primary:
            pl = self.layout(primary)
            if pl is None:
                return None
            slots = list(pl)
        other: set[str] = set()
        for s in secondary:
            sl = self.layout(s)
            if sl is None:
                return None
            other |= {d.key for _, d, _ in sl}
        inherited = len(slots)
        dropped = self.drops.get(qn, frozenset())
        for i, d in enumerate(decls):
            if i in dropped:
                continue
            idx = next((j for j in range(inherited) if slots[j][1].key == d.key), None)
            if idx is not None:
                slots[idx] = (qn, d, d.overloaded or slots[idx][2])
            elif d.dtor and not d.virtual_syntax:
                continue
            elif d.key in other:
                continue
            else:
                slots.append((qn, d, d.overloaded))
        for j in range(inherited):
            if slots[j][1].dtor and slots[j][0] != qn:  # implicit destructor override
                slots[j] = (qn, Decl("~" + qn.split("::")[-1], 0, True, 0, False), False)
        for j in self.ambiguous.get(qn, ()):
            if j < len(slots):
                slots[j] = (slots[j][0], slots[j][1], True)
        self.memo_layout[qn] = slots
        return slots

    def status(self, qn: str) -> str:
        if qn in self.memo_status:
            return self.memo_status[qn]
        self.memo_status[qn] = "cycle"
        p = self.parsed[qn]
        if not isinstance(p, tuple):
            st = p
        elif p[0] and self.status(p[0]) != "accepted":
            st = f"base-rejected:{p[0]}"
        else:
            sl = self.layout(qn)
            c = self.classes[qn]
            n = int(c["primary_slots"] or 0)
            tg = self.targets.get(c["primary_vtable"], [])
            if sl is None:
                st = "secondary-base-unparsed"
            elif len(sl) != n:
                st = f"count-mismatch:{len(sl)}"
            else:
                st = "accepted"
        self.memo_status[qn] = st
        return st

    def binary_owned(self, qn: str) -> list[bool]:
        """Per slot: does qn's vtable differ from its immediate parent's there?"""
        c = self.classes[qn]
        tg = self.targets.get(c["primary_vtable"], [])
        parent = self.parsed[qn][0] if isinstance(self.parsed[qn], tuple) else None
        pt = self.targets.get(self.classes[parent]["primary_vtable"], []) if parent else []
        return [i >= len(pt) or tg[i] != pt[i] for i in range(len(tg))]

    def disagreements(self, qn: str) -> list[int]:
        """Slots where lineage ownership (declared/overridden by qn) and binary
        ownership (target differs from parent) disagree."""
        sl = self.layout(qn) or []
        own = self.binary_owned(qn)
        return [i for i, (o, _, _) in enumerate(sl) if i < len(own) and (o == qn) != own[i]]

    def strict(self, qn: str) -> bool:
        return self.status(qn) == "accepted" and not self.disagreements(qn)

    def descendants(self, qn: str) -> list[str]:
        out, stack = [], list(self.children.get(qn, []))
        while stack:
            c = stack.pop()
            out.append(c)
            stack.extend(self.children.get(c, []))
        return out

    # -- repair ----------------------------------------------------------------
    def _chain_keys(self, d: str, root: str) -> set[str] | None:
        """Virtual keys declared on the primary chain from `d` up to (excluding) `root`."""
        keys, cur = set(), d
        while cur and cur != root:
            p = self.parsed.get(cur)
            if not isinstance(p, tuple):
                return None
            keys |= {x.key for x in p[2] if not x.dtor}
            cur = p[0]
        return keys

    def _align(self, qn: str, new_decls: list[int], first_slot: int) -> list[int] | None:
        """DP-align own appended declarations to binary slots [first_slot, n).
        Returns indices (into decls) to drop, or None."""
        decls = self.parsed[qn][2]
        c = self.classes[qn]
        tg = self.targets[c["primary_vtable"]]
        n_bin = int(c["primary_slots"]) - first_slot
        items = new_decls
        if n_bin < 0 or len(items) < n_bin:
            return None
        witnesses = []
        for d in self.descendants(qn):
            keys = self._chain_keys(d, qn)
            dv = self.classes[d]["primary_vtable"]
            if keys is None or not dv:
                continue
            witnesses.append((keys, self.targets[dv]))
        overridden = [{w for w, (_, t) in enumerate(witnesses)
                       if first_slot + i < len(t) and t[first_slot + i] != tg[first_slot + i]}
                      for i in range(n_bin)]
        declared = [{w for w, (k, _) in enumerate(witnesses) if decls[j].key in k} for j in items]
        NEG = float("-inf")
        m, k = len(items), n_bin
        dp = [[NEG] * (k + 1) for _ in range(m + 1)]
        back = [[None] * (k + 1) for _ in range(m + 1)]
        dp[0][0] = 0.0
        for i in range(1, m + 1):
            for j in range(0, k + 1):
                best, how = NEG, None
                if dp[i - 1][j] > NEG and not decls[items[i - 1]].dtor:  # drop item i-1 (never the destructor)
                    v = dp[i - 1][j] - len(declared[i - 1]) - 0.01
                    if v > best:
                        best, how = v, "drop"
                if j and dp[i - 1][j - 1] > NEG:
                    o, sd = overridden[j - 1], declared[i - 1]
                    v = dp[i - 1][j - 1] + 2 * len(o & sd) - len(o ^ sd)
                    if v > best:
                        best, how = v, "match"
                dp[i][j], back[i][j] = best, how
        if dp[m][k] == NEG:
            return None
        drops, i, j = [], m, k
        while i:
            if back[i][j] == "drop":
                drops.append(items[i - 1])
                i -= 1
            else:
                i, j = i - 1, j - 1
        return drops

    def _score(self, qn: str, combo) -> int | None:
        self.drops[qn] = frozenset(combo)
        self.reset()
        if self.status(qn) != "accepted":
            return None
        return sum(self.strict(d) for d in self.descendants(qn))

    def repair(self, max_brute: int = 2, max_align: int = 12) -> list[dict]:
        """Drop later-era virtuals from classes whose lineage layout is longer
        than the binary. Brute force for small gaps, DP alignment for larger
        ones; a drop set is kept only if it lets descendants match the binary.
        Tied drop sets are accepted only with their differing slots marked
        ambiguous (left unnamed)."""
        from itertools import combinations

        def depth(qn: str) -> int:
            d, p = 0, self.parsed[qn]
            while isinstance(p, tuple) and p[0] and d < 64:
                d, p = d + 1, self.parsed[p[0]]
            return d

        records = []
        order = sorted((q for q, p in self.parsed.items() if isinstance(p, tuple)), key=depth)
        for qn in order:
            self.reset()
            st = self.status(qn)
            if not st.startswith("count-mismatch"):
                continue
            diff = int(st.split(":")[1]) - int(self.classes[qn]["primary_slots"])
            if not 1 <= diff <= max_align:
                continue
            sl = self.layout(qn)
            primary = self.parsed[qn][0]
            inherited = len(self.layout(primary)) if primary else 0
            decls = self.parsed[qn][2]
            appended = [decls.index(d) for (o, d, _) in sl[inherited:] if o == qn]
            droppable = [i for i in appended if not decls[i].dtor]
            if diff <= max_brute:
                combos = list(combinations(droppable, diff))
                method = "brute"
            else:
                al = self._align(qn, appended, inherited)
                combos = [tuple(al)] if al and len(al) == diff else []
                method = "align"
            results = []
            for combo in combos:
                sc = self._score(qn, combo)
                if sc is not None:
                    results.append((sc, combo))
            self.drops.pop(qn, None)
            if not results:
                continue
            results.sort(key=lambda r: -r[0])
            top = results[0][0]
            n_desc = len(self.descendants(qn))
            if top < 1 or (top < 3 and top != n_desc):
                continue  # too few independent witnesses
            tied = [c for sc, c in results if sc == top]
            ambiguous: set[int] = set()
            if len(tied) > 1:
                names = []
                for combo in tied:
                    self.drops[qn] = frozenset(combo)
                    self.reset()
                    names.append([d.name for _, d, _ in self.layout(qn)])
                ambiguous = {i for i in range(len(names[0])) if len({n[i] for n in names}) > 1}
            self.drops[qn] = frozenset(tied[0])
            self.ambiguous[qn] = ambiguous
            self.repair_score[qn] = top
            records.append({"class": qn, "method": method,
                            "dropped": ";".join(decls[i].name for i in tied[0]),
                            "descendants_accepted": top, "descendants": len(self.descendants(qn)),
                            "tied_sets": len(tied), "ambiguous_slots": ";".join(map(str, sorted(ambiguous)))})
        self.reset()
        return records

    def chain_confidence(self, qn: str) -> str:
        p, worst = qn, None
        while p:
            if p in self.repair_score:
                worst = min(worst or 99, self.repair_score[p])
            pp = self.parsed.get(p)
            p = pp[0] if isinstance(pp, tuple) else None
        return "strong" if worst is None or worst >= 3 else "tentative"


def main(argv: list[str]) -> int:
    src_root = Path(argv[1]).resolve()
    apply = "--apply" in argv
    eng = Engine(src_root)
    repairs = eng.repair()

    rows, claims, proposals = [], defaultdict(set), []
    oversized_dtors = 0
    sizes: dict[int, int] = {}
    ft = REPO_ROOT / "data/target/functions.csv"
    if ft.exists():
        with ft.open(encoding="utf-8") as f:
            sizes = {int(r["va"], 16): int(r["size"]) for r in csv.DictReader(f)}
    lineage_only = binary_only = 0
    for qn in sorted(eng.classes):
        c = eng.classes[qn]
        if c["polymorphic"] != "True" or not c["primary_vtable"]:
            continue
        st = eng.status(qn)
        sl = eng.layout(qn) if isinstance(eng.parsed[qn], tuple) else None
        rows.append({"class": qn, "binary_slots": c["primary_slots"],
                     "lineage_slots": len(sl) if sl is not None else "", "result": st,
                     "repaired": "yes" if qn in eng.repair_score else "",
                     "ownership_disagreements": len(eng.disagreements(qn)) if st == "accepted" else ""})
        if st != "accepted":
            continue
        tg = eng.targets[c["primary_vtable"]]
        lineage = eng.parsed[qn][3]
        conf = eng.chain_confidence(qn)
        own = eng.binary_owned(qn)
        for i, (owner, d, amb) in enumerate(sl):
            if not own[i]:
                if owner == qn:
                    lineage_only += 1  # later header declares an override 2005 lacks (or folded)
                continue
            rq = registry_class(qn)
            name = f"{rq}::deleting_destructor" if d.dtor else f"{rq}::{d.name}"
            claims[tg[i]].add(name)
            if amb:
                continue
            if d.dtor and sizes.get(tg[i], 0) > DELETING_DTOR_MAX_SIZE:
                oversized_dtors += 1  # not a scalar/vector deleting destructor thunk
                continue
            if owner == qn:
                ev, line = "rtti-slot;lineage-order", d.line
            else:
                ev, line = "rtti-slot;lineage-order;binary-only-override", 0
                binary_only += 1
            proposals.append((tg[i], name, f"{lineage}:{line}" if line else lineage, conf, ev))

    out = REPO_ROOT / "data/crosswalk"
    with (out / "vtable_layout_check.csv").open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0]), lineterminator="\n")
        w.writeheader()
        w.writerows(rows)
    with (out / "vtable_repairs.csv").open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=["class", "method", "dropped", "descendants_accepted", "descendants",
                                       "tied_sets", "ambiguous_slots"],
                           lineterminator="\n")
        w.writeheader()
        w.writerows(repairs)

    named = {va: (n, lin, conf, ev) for va, n, lin, conf, ev in proposals if len(claims[va]) == 1}
    folded = sum(1 for va, *_ in proposals if len(claims[va]) > 1)
    res = Counter(r["result"].split(":")[0] for r in rows)
    print(dict(res.most_common()))
    print(f"repairs={len(repairs)} accepted={res['accepted']} proposals={len(proposals)} "
          f"folded={folded} unique={len(named)} "
          f"strong={sum(v[2] == 'strong' for v in named.values())} "
          f"binary_only_overrides={binary_only} lineage_only_overrides={lineage_only} "
          f"oversized_dtors_skipped={oversized_dtors}")

    if apply:
        reg = registry.load()
        added = 0
        areas = {registry_class(q): x["area"].split("/")[-1] for q, x in eng.xw.items()}
        keep = {f"0x{va:08X}" for va in named}
        stale = [k for k, r in reg.items()
                 if r["status"] == "named" and r["evidence"].startswith("rtti-slot") and k not in keep]
        for k in stale:
            del reg[k]
        for va, (name, lin, conf, ev) in named.items():
            key = f"0x{va:08X}"
            cur = reg.get(key)
            if cur and cur["status"] != "unmapped" and "rtti-slot" not in cur["evidence"]:
                continue  # never overwrite export/analyst rows
            cls = name.rsplit("::", 1)[0]
            area = areas.get(cls, "")
            reg[key] = {"va": key, "name": name, "status": "named", "area": area, "unit": "",
                        "lineage": lin, "evidence": ev, "confidence": conf}
            added += 1
        registry.save(reg)
        print(f"registry +{added} (removed {len(stale)} stale) -> {len(reg)} rows")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
