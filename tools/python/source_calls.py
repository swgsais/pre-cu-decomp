"""Extract function definitions and their ordered call sites from the lineage tree.

Usage:
  python tools/python/source_calls.py <lineage-src-root> <out.tsv>

For every function definition in client-relevant sources and headers
(out-of-line, and inline inside class bodies),
write one row: qualified name, file, line, parameter count, const flag, the
ordered list of call sites in its body (constructor initializers first) and
the string literals it uses (JSON list, 4+ characters).

Each call site is `kind:name`:
  q:Class::method    explicitly qualified call
  b:name             bare call (same class, base class, or free function)
  m:name             member call through `.` or `->` (receiver type unknown)
  n:Class            `new Class(...)`
  i:name             constructor-initializer entry (base or member)

This is a lexical extraction, not a C++ parse: it is a *seed* for call-graph
propagation (`callgraph_names.py`), which aligns these lists against the
target's real call lists and only keeps names several callers agree on. The
output is derived from the lineage tree, so it goes to the vault, not Git.
"""

from __future__ import annotations

import csv
import json
import multiprocessing
import re
import sys
from pathlib import Path

from vtable_names import clean, split_top

SKIP_DIR_PARTS = {"linux", "solaris", "server", "Server"}
KEYWORDS = {
    "if", "while", "for", "switch", "return", "sizeof", "catch", "throw", "delete", "new", "else", "do",
    "static_cast", "dynamic_cast", "const_cast", "reinterpret_cast", "safe_cast", "typeid", "defined",
    "operator", "case", "default", "goto", "void", "int", "float", "double", "bool", "char", "long",
    "short", "unsigned", "signed", "const", "volatile", "__asm", "_asm", "alignof", "decltype", "noexcept",
    "template", "typename", "class", "struct", "union", "enum", "namespace", "using", "try",
}
STRING_RE = re.compile(r'"(?:\\.|[^"\\\n])*"|\'(?:\\.|[^\'\\\n])*\'')
QNAME = r"(?:[A-Za-z_]\w*(?:<[^()<>;{}]*(?:<[^()<>;{}]*>[^()<>;{}]*)*>)?\s*::\s*)+(?:~\s*[A-Za-z_]\w*|operator\s*(?:\(\)|\[\]|[^\s(\w]+|\s+[\w:*& ]+?)|[A-Za-z_]\w*)"
HEAD_RE = re.compile(r"(" + QNAME + r")\s*\($")
UNQUAL_RE = re.compile(r"(?<![\w:~])(~\s*[A-Za-z_]\w*|operator\s*(?:\(\)|\[\]|[^\s(\w]+)|[A-Za-z_]\w*)\s*\($")
CLASS_HEAD_RE = re.compile(
    r"(?:template\s*<[^{}]*>\s*)?\b(?:class|struct)\s+(?:[A-Z_]+_API\s+)?([A-Za-z_]\w*)\s*(?:final\s*)?(?::[^;{}()]*)?$")
CALL_RE = re.compile(r"(\.|->|\bnew\s+)?\s*((?:[A-Za-z_]\w*\s*::\s*)*~?[A-Za-z_]\w*)\s*\(")
MACRO_RE = re.compile(r"^[A-Z][A-Z0-9_]*$")


def match_paren(s: str, i: int) -> int:
    """Index of the `)` matching the `(` at i, or -1."""
    depth = 0
    for j in range(i, len(s)):
        if s[j] == "(":
            depth += 1
        elif s[j] == ")":
            depth -= 1
            if depth == 0:
                return j
    return -1


def strip_targs(name: str) -> str:
    out, depth = [], 0
    for ch in name:
        if ch == "<":
            depth += 1
        elif ch == ">":
            depth -= 1
        elif depth == 0:
            out.append(ch)
    return "".join(out)


def calls_in(text: str, kind_override: str | None = None) -> list[str]:
    out = []
    for m in CALL_RE.finditer(text):
        pre, name = m.group(1), re.sub(r"\s+", "", m.group(2))
        leaf = name.rsplit("::", 1)[-1]
        if leaf in KEYWORDS or name in KEYWORDS or MACRO_RE.match(leaf):
            continue
        if kind_override:
            out.append(f"{kind_override}:{name}")
        elif pre and pre.strip() == "new":
            out.append(f"n:{name}")
        elif pre:
            out.append(f"m:{leaf}")
        elif "::" in name:
            out.append(f"q:{name}")
        else:
            out.append(f"b:{name}")
    return out


def functions_in(text: str):
    """Yield (qualified name, offset, nparams, const, init text, body text)."""
    n = len(text)
    i = 0
    ns: list[tuple[str, int, bool]] = []  # (scope name, depth at which it closes, is class)
    depth = 0
    stmt_start = 0
    while i < n:
        ch = text[i]
        if ch == ";" :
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
            cm = None if nm else CLASS_HEAD_RE.search(ACCESS_STRIP_RE.sub(" ", hs))
            if nm or cm or re.match(r'extern\s*""\s*$', hs):
                ns.append(((cm.group(1) if cm else (nm.group(1) or "" if nm else "")), depth, bool(cm)))
                depth += 1
                stmt_start = i + 1
                i += 1
                continue
            # find the body end
            d, j = 0, i
            while j < n:
                if text[j] == "{":
                    d += 1
                elif text[j] == "}":
                    d -= 1
                    if d == 0:
                        break
                j += 1
            fn = _definition(head, in_class=bool(ns and ns[-1][2]))
            if fn:
                name, nparams, const, init, name_at = fn
                prefix = "::".join(x[0] for x in ns if x[0])
                if prefix and not name.startswith(prefix + "::"):
                    name = prefix + "::" + name
                # The line of the definition is the line holding its name: a
                # statement can start earlier (access labels, return type, template).
                yield name, stmt_start + name_at, nparams, const, init, text[i + 1 : j]
            i = j + 1
            stmt_start = i
            continue
        i += 1


def _drop_template_prefix(head: str) -> str:
    """Blank leading `template <...>` clauses (balanced), keeping offsets."""
    while True:
        m = re.match(r"\s*template\s*<", head)
        if not m:
            return head
        depth, j = 0, m.end() - 1
        while j < len(head):
            if head[j] == "<":
                depth += 1
            elif head[j] == ">":
                depth -= 1
                if depth == 0:
                    break
            j += 1
        if j >= len(head):
            return head
        head = " " * (j + 1) + head[j + 1 :]


ACCESS_STRIP_RE = re.compile(r"\b(?:public|protected|private)\s*:(?!:)")


def _definition(head: str, in_class: bool = False):
    """Parse a statement head ending before `{`; return a definition or None."""
    if in_class:
        head = ACCESS_STRIP_RE.sub(lambda m: " " * len(m.group()), head)  # keep offsets
        if re.search(r"\b(friend|typedef|using)\b", head.split("(")[0]):
            return None
    head = _drop_template_prefix(head)
    if "(" not in head or re.search(r"\b(class|struct|union|enum|typedef)\b[^()]*$", head.split("(")[0]):
        return None
    # first top-level '(' whose preceding text ends in a qualified name
    depth = 0
    for k, ch in enumerate(head):
        if ch == "(":
            if depth == 0:
                m = HEAD_RE.search(head[: k + 1])
                if not m and in_class:
                    m = UNQUAL_RE.search(head[: k + 1])
                    if m and re.sub(r"\s+", "", m.group(1)) in KEYWORDS:
                        m = None
                if not m and not in_class:
                    # Free function (file-static or inside a namespace block): it must
                    # have a return type before the name, so macro invocations with a
                    # brace body are not taken for definitions.
                    m = UNQUAL_RE.search(head[: k + 1])
                    if m:
                        nm = re.sub(r"\s+", "", m.group(1))
                        before = head[: m.start(1)].strip()
                        if (nm in KEYWORDS or MACRO_RE.match(nm) or nm.startswith(("~", "operator"))
                                or not re.search(r"[A-Za-z_]\w*[\s*&>]*$", before)
                                or re.search(r"\b(return|else|new|delete|case|goto|throw|typedef|using)\s*$", before)):
                            m = None
                if m:
                    close = match_paren(head, k)
                    if close < 0:
                        return None
                    params = head[k + 1 : close].strip()
                    nparams = 0 if params in ("", "void") else len(split_top(params))
                    tail = head[close + 1 :]
                    const = re.match(r"\s*const\b", tail) is not None
                    init = tail.split(":", 1)[1] if ":" in tail else ""
                    if "=" in strip_parens(tail):
                        return None  # initializer of a variable, not a function body
                    name = re.sub(r"\s+", "", m.group(1))
                    name = re.sub(r"operator(?=[A-Za-z_])", "operator ", name)
                    return strip_targs(name), nparams, const, init, m.start(1)
                return None
            depth += 1
        elif ch == ")":
            depth -= 1
        elif ch == "=" and depth == 0:
            return None
    return None


def strip_parens(s: str) -> str:
    out, depth = [], 0
    for ch in s:
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
        elif depth == 0:
            out.append(ch)
    return "".join(out)


# Third-party libraries that can be part of the 2005 client executable. Everything
# else under external/3rd is tooling, later-era code or a separate DLL.
THIRD_PARTY_IN_CLIENT = {
    "ui", "dpvs", "udplibrary", "zlib", "libjpeg", "stlport453", "pcre", "libxml", "soePlatform",
    "platform", "blat194", "stationapi", "ms_unicode",
}
# Applications are separate executables or DLLs; only SwgClient is this target.
APPLICATIONS_IN_CLIENT = {"SwgClient"}


def wanted(rel: Path) -> bool:
    parts = rel.parts
    if set(parts) & SKIP_DIR_PARTS:
        return False
    s = rel.as_posix()
    if "/server/" in s or s.startswith("build/"):
        return False
    if "application" in parts:
        i = parts.index("application")
        return len(parts) > i + 1 and parts[i + 1] in APPLICATIONS_IN_CLIENT
    if s.startswith("external/3rd/library/"):
        return len(parts) > 3 and parts[3] in THIRD_PARTY_IN_CLIENT
    return True


LIT_RE = re.compile("\x01(\\d+)\x01")
_ROOT: Path | None = None


def _unescape(lit: str) -> str:
    body = lit[1:-1]
    try:
        return body.encode("latin-1", "backslashreplace").decode("unicode_escape")
    except UnicodeDecodeError:
        return body


def _one_file(rel_s: str) -> list[list]:
    p = _ROOT / rel_s
    try:
        raw = p.read_text(encoding="latin-1")
    except OSError:
        return []
    lits: list[str] = []

    def keep(m: re.Match) -> str:
        g = m.group()
        if g[0] != '"':
            return "''" + re.sub(r"[^\n]", "", g)
        lits.append(g)
        return f'"\x01{len(lits) - 1}\x01"'

    text = STRING_RE.sub(keep, clean(raw))
    out = []
    for name, off, nparams, const, init, body in functions_in(text):
        calls = calls_in(init, "i") + calls_in(body)
        strs = []
        for m in LIT_RE.finditer(init + body):
            v = _unescape(lits[int(m.group(1))])
            if len(v) >= 4 and v not in strs:
                strs.append(v)
        out.append([name, rel_s, text.count("\n", 0, off) + 1, nparams, int(const), " ".join(calls),
                    json.dumps(strs, ensure_ascii=True) if strs else ""])
    return out


def _init(root: str) -> None:
    global _ROOT
    _ROOT = Path(root)


def main(argv: list[str]) -> int:
    if len(argv) < 3:
        print(__doc__)
        return 2
    root = Path(argv[1]).resolve()
    rels = sorted({p.relative_to(root).as_posix() for ext in ("*.cpp", "*.h", "*.inl", "*.hpp")
                   for p in root.rglob(ext) if wanted(p.relative_to(root))})
    rows = 0
    with multiprocessing.Pool(initializer=_init, initargs=(str(root),)) as pool, \
            open(argv[2], "w", encoding="utf-8", newline="") as f:
        w = csv.writer(f, delimiter="\t", lineterminator="\n")
        w.writerow(["name", "file", "line", "nparams", "const", "calls", "strings"])
        for out in pool.imap(_one_file, rels, chunksize=8):
            w.writerows(out)
            rows += len(out)
    print(f"files={len(rels)} definitions={rows}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
