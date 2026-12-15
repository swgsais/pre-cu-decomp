"""Normalise template-argument spelling in registry names.

Usage:
  python tools/python/normalize_template_names.py [--apply]

Reviewers spelled a const key type two ways: `pair<const X,V>` and
`pair<X const,V>`. The registry uses the second form (docs/methods,
region-review instructions), so one instance can otherwise appear under two
names. This rewrites every template argument of the form `const T` (T up to
the next `,` or `>` at the same nesting depth) as `T const`, and removes any
space after a comma between template arguments. Other spaces inside template
arguments (`unsigned short`) are kept. The old name is recorded in the
evidence (`normalized-from:`).
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import symbols  # noqa: E402


def normalize(name: str) -> str:
    # The UdpLibrary in this binary is the global-namespace copy (RTTI
    # `.?AVUdpManagerHandler@@`; no `CommoditiesUdpLibrary` string in the
    # image). The prefix came from signature matches against the namespaced
    # copy in the later CommodityAPI.lib.
    if name.startswith("CommoditiesUdpLibrary::"):
        name = name[len("CommoditiesUdpLibrary::"):]
    # `vector<T>const&` -> `vector<T> const&` (the registry's majority form)
    name = re.sub(r">const(?=[&*,> ]|$)", "> const", name)
    out = []
    i = 0
    depth = 0
    n = len(name)
    while i < n:
        ch = name[i]
        if ch in "<," and depth >= 0:
            out.append(ch)
            if ch == "<":
                depth += 1
            i += 1
            # drop spaces after a template-argument comma
            if ch == ",":
                while i < n and name[i] == " ":
                    i += 1
            if name.startswith("const ", i):
                # capture the argument after `const `
                j = i + 6
                d = 0
                while j < n:
                    c = name[j]
                    if c == "<":
                        d += 1
                    elif c == ">":
                        if d == 0:
                            break
                        d -= 1
                    elif c == "," and d == 0:
                        break
                    j += 1
                arg = name[i + 6:j].rstrip()
                if arg and not arg.endswith(" const"):
                    core = normalize(arg)
                    tail = ""
                    while core and core[-1] in "&*":
                        tail = core[-1] + tail
                        core = core[:-1].rstrip()
                    out.append(f"{core} const{tail}")
                    i = j
                    continue
            continue
        if ch == ">":
            depth -= 1
        out.append(ch)
        i += 1
    return "".join(out)


PROXY = "_STL::_STLP_alloc_proxy<"
NODE_PREFIXES = ("_STL::_Rb_tree_node<", "_STL::_List_node<", "_STL::_Slist_node<")


def split_args(s: str, start: int) -> tuple[list[str], int]:
    """Top-level template arguments of the list opening at s[start-1] == '<'; returns (args, index of '>')."""
    args, depth, cur = [], 0, start
    i = start
    while i < len(s):
        c = s[i]
        if c == "<":
            depth += 1
        elif c == ">":
            if depth == 0:
                args.append(s[cur:i])
                return args, i
            depth -= 1
        elif c == "," and depth == 0:
            args.append(s[cur:i])
            cur = i + 1
        i += 1
    return args, -1


def unrebind_proxy(name: str) -> str:
    """VC6 has no member template classes, so STLport 4.5.3's _Alloc_traits passes the
    container's allocator through unchanged (_alloc.h:422): a node proxy is
    _STLP_alloc_proxy<_Rb_tree_node<V>*,_Rb_tree_node<V>,allocator<V>>, not
    ...,allocator<_Rb_tree_node<V>>>."""
    pos = 0
    while True:
        i = name.find(PROXY, pos)
        if i < 0:
            return name
        a = i + len(PROXY)
        args, end = split_args(name, a)
        pos = a
        if end < 0 or len(args) != 3:
            continue
        node = args[1]
        want = f"_STL::allocator<{node}>"
        if node.startswith(NODE_PREFIXES) and args[2] == want:
            inner, _ = split_args(node, node.index("<") + 1)
            if len(inner) == 1:
                new = f"{args[0]},{args[1]},_STL::allocator<{inner[0]}>"
                name = name[:a] + new + name[end:]


def main(argv: list[str]) -> int:
    apply = "--apply" in argv
    reg = symbols.load()
    changed = 0
    for r in reg.values():
        new = unrebind_proxy(normalize(r["name"]))
        if new != r["name"] and not symbols.has_bad_space(new):
            if apply:
                r["evidence"] = f"{r['evidence']};normalized-from:{r['name']}"
                r["name"] = new
            changed += 1
    print(f"names normalised: {changed}")
    if apply:
        symbols.save(reg)
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
