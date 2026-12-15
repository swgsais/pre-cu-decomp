"""D2 second pass: classify the first pass's remaining `unknown` rows.

Usage:
  python tools/python/d2_second_pass.py                 # both phases
  python tools/python/d2_second_pass.py --phase macro   # structural pass only
  python tools/python/d2_second_pass.py --phase llm     # LLM re-run only
  python tools/python/d2_second_pass.py --limit 20      # test: first 20 LLM rows

Two phases:

  A. Structural macro pass (no LLM). Rows whose lineage file has no explicit
     definition but does carry a CONTROLLER_MESSAGE_*/MEMORY_BLOCK_MANAGER_*
     macro invocation: the target body is checked against the known macro
     expansion (callee anchors in the decompiled C, string anchors from
     function-strings.tsv).

  B. LLM re-run. The rest, with a fixed lineage-body resolver — the first
     pass's resolver returned the wrong body for declaration lines (it took
     the next `{` after the declaration instead of the out-of-class template
     definition) — and a template-aware prompt with a larger target-body cap.

Reads:
  data/crosswalk/d2_llm_results.tsv    first-pass verdicts (the unknown set)
  symbols/functions.csv                registry
  <decomp-vault>/decompiled/...    target bodies
  <decomp-vault>/raw-exports/function-strings.tsv

Writes:
  data/crosswalk/d2_secondpass_results.tsv   va  verdict  evidence  phase
  (resumable: VAs already present in the output are skipped)

Nothing is merged into the registry here; that is `d2_apply.py --second-pass`.
Node endpoints come from D2_NODE_A / D2_NODE_B (default the two local vLLM
instances). Model id from D2_MODEL (default qwen38-27b).
"""

from __future__ import annotations

import csv
import json
import os
import re
import sys
import threading
import time
import urllib.request
from collections import Counter
from pathlib import Path

from pcu_pe import REPO_ROOT

CROSS = REPO_ROOT / "data" / "crosswalk"
FIRST_PASS = CROSS / "d2_llm_results.tsv"
OUT = CROSS / "d2_secondpass_results.tsv"
REGISTRY = REPO_ROOT / "symbols" / "functions.csv"

VAULT = Path("<decomp-vault>")
LINEAGE = Path("<lineage-src>")
STRINGS = VAULT / "raw-exports" / "function-strings.tsv"

NODE_A = os.environ.get("D2_NODE_A", "http://127.0.0.1:8000")
NODE_B = os.environ.get("D2_NODE_B", "http://127.0.0.1:8001")
MODEL = os.environ.get("D2_MODEL", "qwen38-27b")
MAX_TOKENS = int(os.environ.get("D2_MAX_TOKENS", "4096"))
TIMEOUT = int(os.environ.get("D2_TIMEOUT", "600"))
BATCH = 20
TARGET_CAP = 40  # first pass used 18; small template bodies need more

NOISE = re.compile(r"ExceptionList|LAB_|local_\d|puStack|in_ECX|param_\d")

# Lines that are pure Ghidra boilerplate (exception frame, byte-packing,
# local declarations). Unlike the first pass's NOISE filter, this must not
# remove lines that merely *mention* a local — those carry the real
# operations (calls, assignments).
_DECL_RE = re.compile(
    r"^(?:undefined\w*|__int64|int|uint\w*|float|double|char|void|bool|long|"
    r"short|size_t|unsigned|signed|wchar_t)\s*(?:\*+\s*)?(?:[\w:]+\s*)?"
    r"(?:\w+\s*)?(?:\[\s*\d+\s*\])?;?$")
_BOILER_RE = re.compile(
    r"^(?:ExceptionList\s*=|local_\w+\s*=\s*ExceptionList"
    r"|puStack_\w+\s*=\s*&LAB_\w+"
    r"|local_\w+\s*=\s*CONCAT\w*\("
    r"|local_\w+\s*=\s*&local_\w+"
    r"|local_\w+\s*=\s*0x[0-9a-fA-F]+;)")


def _keep(line: str) -> bool:
    s = line.strip()
    if not s or s in ("{", "}") or s.startswith(("//", "*")):
        return False
    if "CONCAT" in s:
        return False
    if "(" in s:
        return True  # call, signature, or cast-expression
    if s.startswith("return"):
        return True
    if _DECL_RE.match(s):
        return False
    if _BOILER_RE.match(s):
        return False
    return True


def target_body(va: str, cap: int = TARGET_CAP) -> str:
    v = int(va, 16)
    p = VAULT / "decompiled" / ("%04X" % (v >> 16)) / ("%08X.c" % v)
    if not p.exists():
        return "(no decompiled body)"
    out = []
    for raw in p.read_text(errors="replace").splitlines():
        if _keep(raw):
            out.append(raw.strip())
        if len(out) >= cap:
            break
    return " ".join(out) if out else "(empty body)"


# ---------------------------------------------------------------------------
# shared lookups
# ---------------------------------------------------------------------------

_file_cache: dict[str, list[str] | None] = {}


def get_lines(rel: str) -> list[str] | None:
    if rel not in _file_cache:
        p = LINEAGE / rel
        _file_cache[rel] = p.read_text("latin-1").splitlines() if p.exists() else None
    return _file_cache[rel]


def raw_body(va: str) -> str:
    """Full decompiled text (comments stripped) — for anchor checks, where
    the NOISE filter would remove the very lines we need (param_N args)."""
    v = int(va, 16)
    p = VAULT / "decompiled" / ("%04X" % (v >> 16)) / ("%08X.c" % v)
    if not p.exists():
        return "(no decompiled body)"
    out = []
    for raw in p.read_text(errors="replace").splitlines():
        s = raw.strip()
        if s and not s.startswith(("//", "*")) and s not in ("{", "}"):
            out.append(s)
    return " ".join(out) if out else "(empty body)"


_callers: dict[str, list[str]] | None = None


def callees(va: str) -> list[str]:
    """Callee VAs from the raw call graph (uppercase, no 0x prefix)."""
    global _callers
    if _callers is None:
        _callers = {}
        with (VAULT / "raw-exports" / "call-graph.tsv").open() as f:
            for r in csv.DictReader(f, delimiter="\t"):
                _callers[r["entry"].lower()] = r["callees"].split()
    return _callers.get(va.lower(), [])


_reg_names: dict[str, str] | None = None


def reg_name(va: str) -> str:
    global _reg_names
    if _reg_names is None:
        _reg_names = {}
        with REGISTRY.open() as f:
            for r in csv.DictReader(f):
                _reg_names[r["va"].lower()] = r["name"]
    return _reg_names.get(va.lower(), "")


_strings: dict[str, list[str]] | None = None


def fn_strings(va: str) -> list[str]:
    global _strings
    if _strings is None:
        _strings = {}
        with STRINGS.open() as f:
            for r in csv.DictReader(f, delimiter="\t"):
                _strings.setdefault(r["entry"].lower(), []).append(r["text"])
    return _strings.get(va.lower(), [])


# ---------------------------------------------------------------------------
# fixed lineage-body resolver
# ---------------------------------------------------------------------------

def _extract_body(lines: list[str], i: int) -> str | None:
    """Body starting from the first `{` at/after line index i, or None.

    Unlike the first pass, returns None when no `{` appears within the
    window, so a declaration line never yields a wrong body.
    """
    j = i
    while j < min(i + 8, len(lines)) and "{" not in lines[j]:
        j += 1
    if j >= min(i + 8, len(lines)):
        return None
    depth, k, end = 0, j, j
    while k < len(lines):
        depth += lines[k].count("{") - lines[k].count("}")
        end = k
        if depth <= 0 and k > j:
            break
        k += 1
    return "\n".join(lines[i:min(end + 1, len(lines))])


def _pointed_is_declaration(lines: list[str], i: int) -> bool:
    j = i
    while j < min(i + 8, len(lines)) and "{" not in lines[j]:
        j += 1
    return j >= min(i + 8, len(lines)) and lines[i].rstrip().endswith(";")


def _classpart(name: str) -> tuple[str | None, bool]:
    """`Archive::AutoDeltaVariable<int>::unpack` -> (AutoDeltaVariable, True)."""
    cp = name.rsplit("::", 1)[0]
    m = re.search(r"([\w]+)<.*>$", cp)
    if m:
        return m.group(1), True
    m = re.search(r"([\w]+)$", cp)
    return (m.group(1), False) if m else (None, False)


def _find_definition(lines: list[str], name: str) -> str | None:
    """Out-of-class definition, preferring the same class (template-aware)."""
    leaf = name.rsplit("::", 1)[-1]
    cls, is_tpl = _classpart(name)
    if cls:
        if is_tpl:
            pat = re.compile(re.escape(cls) + r"\s*<[^;{}]*>\s*::\s*"
                             + re.escape(leaf) + r"\s*\(")
        else:
            pat = re.compile(r"(?<![\w])" + re.escape(cls) + r"\s*::\s*"
                             + re.escape(leaf) + r"\s*\(")
        for i, line in enumerate(lines):
            if line.strip().startswith(("//", "*", "/*")):
                continue
            if pat.search(line):
                body = _extract_body(lines, i)
                if body:
                    return body
    pat2 = re.compile(r"::" + re.escape(leaf) + r"\s*\(")
    for i, line in enumerate(lines):
        if line.strip().startswith(("//", "*", "/*")):
            continue
        if pat2.search(line):
            body = _extract_body(lines, i)
            if body:
                return body
    return None


def lineage_body_fixed(lineage: str, name: str = "") -> str:
    if not lineage:
        return "(no lineage pointer)"
    f, ln = (lineage.rsplit(":", 1) + [""])[:2] if ":" in lineage else (lineage, "")
    lines = get_lines(f)
    if lines is None:
        return "(lineage file not found: %s)" % f
    if ln.isdigit() and 0 <= int(ln) - 1 < len(lines):
        i = int(ln) - 1
        if not _pointed_is_declaration(lines, i):
            body = _extract_body(lines, i)
            if body:
                return body[:1500]
    if name:
        body = _find_definition(lines, name)
        if body:
            return "(definition found in %s)\n%s" % (f, body[:1500])
    if f.endswith(".h"):
        cpp = str(f)[:-2] + ".cpp"
        clines = get_lines(cpp)
        if clines and name:
            body = _find_definition(clines, name)
            if body:
                return "(definition found in %s)\n%s" % (cpp, body[:1500])
    return "(declaration only, no body located for %s)" % (name or f)


# ---------------------------------------------------------------------------
# phase A: structural macro pass
# ---------------------------------------------------------------------------

MACRO_RE = re.compile(
    r"\b(CONTROLLER_MESSAGE_\w*IMPLEMENTATION\w*"
    r"|MEMORY_BLOCK_MANAGER_\w*"
    r"|GAME_NETWORK_MESSAGE\w*)\s*\(")

# leaf -> (required callee anchors in the decompiled body, optional
# (kind, text) string anchor)
_MACRO_ANCHORS = {
    "installMemoryBlockManager": (
        ("MemoryBlockManager::MemoryBlockManager",), "mbm-string"),
    "removeMemoryBlockManager": (
        ("MemoryBlockManager::~MemoryBlockManager",), None),
    "operator new": (
        ("MemoryBlockManager::allocate",), None),
    "operator delete": (
        ("MemoryBlockManager::free",), None),
    "install": (
        ("registerControllerMessageHandler", "ExitChain::add"), "remove-string"),
    "pack": (("Archive::put",), None),
    "unpack": (("Archive::get",), None),
}


def _macro_in_file(lines: list[str], cls: str | None) -> str | None:
    for line in lines:
        m = MACRO_RE.search(line)
        if m and (cls is None or cls in line):
            return m.group(1)
    return None


def has_explicit_def(row: dict) -> bool:
    """True when the fixed resolver finds a real definition (in the pointed-at
    line, the same file, or the sibling .cpp) — such rows go to the LLM pass
    with that body instead of the macro pass."""
    lg = row["lineage"]
    if not lg:
        return False
    f, ln = (lg.rsplit(":", 1) + [""])[:2] if ":" in lg else (lg, "")
    lines = get_lines(f)
    if lines is None:
        return False
    if ln.isdigit() and 0 <= int(ln) - 1 < len(lines):
        i = int(ln) - 1
        if not _pointed_is_declaration(lines, i) and _extract_body(lines, i):
            return True
    if _find_definition(lines, row["name"]):
        return True
    if f.endswith(".h"):
        clines = get_lines(str(f)[:-2] + ".cpp")
        if clines and _find_definition(clines, row["name"]):
            return True
    return False


def _forwarder_callee(row: dict, want: str) -> str | None:
    """For a one-call forwarder body, the registry name of the callee, when it
    is exactly the expected `<Class>Archive::put|get`."""
    cs = callees(row["va"])
    if len(cs) != 1:
        return None
    name = reg_name(cs[0])
    if name == want:
        return name
    return None


def macro_verdict(row: dict) -> tuple[str, str] | None:
    """(verdict, evidence) for a macro-generated row, or None to skip.

    MBM-family leaves (installMemoryBlockManager, removeMemoryBlockManager,
    operator new|delete, install) are generated by every CONTROLLER_MESSAGE_*
    and MEMORY_BLOCK_MANAGER_* implementation macro. pack/unpack are only
    macro-generated by the *_WITH_ARCHIVE variants, as one-line forwarders to
    `<Class>Archive::put|get` (possibly via an unnamed callee).
    """
    leaf = row["name"].rsplit("::", 1)[-1]
    if leaf in ("pack", "unpack"):
        spec = (("Archive::put",), None) if leaf == "pack" else (("Archive::get",), None)
        archive_only = True
    else:
        spec = _MACRO_ANCHORS.get(leaf)
        archive_only = False
    if spec is None:
        return None
    callees_, str_kind = spec
    lg = row["lineage"]
    f, _ = (lg.rsplit(":", 1) + [""])[:2] if ":" in lg else (lg, "")
    lines = get_lines(f)
    if lines is None:
        return None
    cls, _ = _classpart(row["name"])
    macro = _macro_in_file(lines, cls)
    if macro is None:
        return None
    if archive_only and not macro.endswith("WITH_ARCHIVE"):
        return None  # pack/unpack must be explicit: LLM pass decides
    body = raw_body(row["va"])
    if "(no decompiled body)" in body or "(empty body)" in body:
        return ("unknown", "macro %s but no target body" % macro)
    ev = "macro %s" % macro
    if leaf in ("pack", "unpack"):
        want = "%sArchive::%s" % (cls, "put" if leaf == "pack" else "get")
        if want in body:
            ev += ";callee=%s" % want
        else:
            fwd = _forwarder_callee(row, want)
            if fwd is None:
                return ("divergent",
                        "macro %s expects %s, target body lacks it" % (macro, want))
            ev += ";forwarder-callee=%s" % fwd
    else:
        for a in callees_:
            if a not in body:
                return ("divergent",
                        "macro %s expects %s, target body lacks it" % (macro, a))
    if str_kind == "mbm-string" and cls:
        want = cls + " memoryBlockManager"
        if want not in fn_strings(row["va"]):
            return ("divergent",
                    "macro %s expects string %r, absent from target" % (macro, want))
        ev += ";string=%s" % want
    if str_kind == "remove-string" and cls:
        want = cls + "::remove"
        if want not in fn_strings(row["va"]):
            return ("unknown",
                    "macro %s callee anchors ok but string %r absent" % (macro, want))
        ev += ";string=%s" % want
    return ("source-matched", ev)


# ---------------------------------------------------------------------------
# phase B: LLM re-run
# ---------------------------------------------------------------------------

def build_prompt(batch: list[dict]) -> list[dict]:
    sys_prompt = (
        "You are classifying functions of a 2005 Windows game client "
        "(reverse-engineered) against a later-era C++ source tree of the same "
        "engine (the 'lineage'). For each function you are given the target's "
        "decompiled C body and the lineage source definition.\n"
        "Decide whether the target function is the SAME routine as the lineage "
        "definition.\n"
        "Verdicts:\n"
        "  source-matched  the target body agrees with the lineage definition "
        "on several independent features (callees by name, string literals, "
        "constants, control flow, parameter count). Position alone is not "
        "enough; you need body agreement.\n"
        "  divergent       the body clearly differs from the lineage "
        "definition, OR the function has no lineage counterpart (compiler-"
        "generated, STL helper, or a 2005-only function absent from the "
        "source).\n"
        "  unknown         the evidence is too weak to decide either way.\n"
        "Template rule: when the LINEAGE body is a template definition "
        "(contains `template<...>` and a generic type such as ValueType), the "
        "target is one of its instantiations. Substitute the concrete type "
        "shown in the target (int, float, _STL::basic_string<...>, ...) for "
        "the template parameter, then compare operations: the same callees, "
        "member accesses, control flow and constants mean source-matched. A "
        "generic template parameter is NOT a reason to answer unknown; only "
        "agreeing or conflicting operations matter.\n"
        "Be conservative: a wrong source-matched is worse than unknown. When "
        "the lineage body is missing or only a declaration, you cannot claim "
        "source-matched from position; use divergent only if the body is "
        "clearly a compiler/STL/2005-only helper, else unknown.\n"
        "Reply with EXACTLY one line per function, tab-separated, in the same "
        "order, no other text:\n"
        "<va>\\t<verdict>\\t<evidence>\n"
        "where <verdict> is one of source-matched, divergent, unknown and "
        "<evidence> is one short clause naming the concrete agreeing or "
        "conflicting features (no tabs)."
    )
    parts = []
    for r in batch:
        parts.append(
            "FUNCTION %s  name=%s\n"
            "TARGET BODY:\n%s\n"
            "LINEAGE (%s):\n%s\n"
            % (r["va"], r["name"], target_body(r["va"]),
               r["lineage"] or "(none)", lineage_body_fixed(r["lineage"], r["name"]))
        )
    return [
        {"role": "system", "content": sys_prompt},
        {"role": "user", "content": "\n\n".join(parts)},
    ]


def call_node(endpoint: str, messages: list[dict]) -> str:
    body = json.dumps({
        "model": MODEL,
        "messages": messages,
        "max_tokens": MAX_TOKENS,
        "temperature": 0.0,
    }).encode()
    req = urllib.request.Request(
        endpoint + "/v1/chat/completions", data=body,
        headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=TIMEOUT) as resp:
        data = json.loads(resp.read())
    return data["choices"][0]["message"]["content"]


def parse_reply(reply: str, batch: list[dict]) -> dict[str, tuple[str, str]]:
    out: dict[str, tuple[str, str]] = {}
    vas = [r["va"].lower() for r in batch]
    for line in reply.splitlines():
        parts = line.rstrip().split("\t")
        if len(parts) < 3:
            continue
        va = parts[0].strip().lower()
        verdict = parts[1].strip()
        if va in vas and verdict in ("source-matched", "divergent", "unknown"):
            out[va] = (verdict, " ".join(parts[2:]).strip())
    return out


def load_done() -> set[str]:
    if not OUT.exists():
        return set()
    with OUT.open() as f:
        return {r["va"].lower() for r in csv.DictReader(f, delimiter="\t")}


def write_rows(rows: list[tuple[str, str, str, str]]) -> None:
    new = not OUT.exists()
    with OUT.open("a", newline="") as f:
        w = csv.writer(f, delimiter="\t")
        if new:
            w.writerow(["va", "verdict", "evidence", "phase"])
        for r in rows:
            w.writerow(r)


def main(argv: list[str]) -> int:
    phase = "both"
    limit = 0
    for a in argv:
        if a == "--phase":
            argv.remove(a)
            phase = argv.pop(0)
        elif a == "--limit":
            argv.remove(a)
            limit = int(argv.pop(0))

    unknown = {}
    with FIRST_PASS.open() as f:
        for r in csv.DictReader(f, delimiter="\t"):
            if r["verdict"].strip() == "unknown":
                unknown[r["va"].lower()] = r["va"]
    reg = {}
    with REGISTRY.open() as f:
        for r in csv.DictReader(f):
            if r["va"].lower() in unknown and r["status"] == "named":
                reg[r["va"].lower()] = r
    todo = {va: reg[va] for va in unknown if va in reg}
    print("first-pass unknown: %d, named in registry: %d"
          % (len(unknown), len(todo)))

    done = load_done()
    pending = {va: r for va, r in todo.items() if va not in done}

    # ---- phase A: structural macro pass ----
    if phase in ("both", "macro"):
        macro_rows = []
        rest = {}
        for va, r in pending.items():
            if has_explicit_def(r):
                rest[va] = r  # real body to compare: LLM pass
                continue
            v = macro_verdict(r)
            if v is None:
                rest[va] = r
            else:
                macro_rows.append((r["va"], v[0], v[1], "macro"))
        write_rows(macro_rows)
        print("phase A (macro): %d decided, %d left for LLM"
              % (len(macro_rows), len(rest)))
        for k, c in Counter(x[1] for x in macro_rows).items():
            print("  %s %d" % (k, c))
        pending = rest

    # ---- phase B: LLM re-run ----
    if phase in ("both", "llm") and pending:
        if limit:
            pending = dict(list(pending.items())[:limit])
        items = list(pending.items())
        halves = [items[: (len(items) + 1) // 2], items[(len(items) + 1) // 2:]]
        nodes = [NODE_A, NODE_B]

        def worker(node: str, chunk: list[tuple[str, dict]]) -> None:
            local: list[tuple[str, str, str, str]] = []
            for i in range(0, len(chunk), BATCH):
                batch = [r for _, r in chunk[i:i + BATCH]]
                try:
                    reply = call_node(node, build_prompt(batch))
                except Exception as e:
                    print("node error %s: %s" % (node, e), flush=True)
                    time.sleep(5)
                    continue
                parsed = parse_reply(reply, batch)
                for r in batch:
                    va = r["va"].lower()
                    if va in parsed:
                        local.append((r["va"], parsed[va][0], parsed[va][1], "llm"))
                write_rows(local)
                local = []
                print("  %s: %d/%d" % (node, min(i + BATCH, len(chunk)), len(chunk)),
                      flush=True)

        threads = [threading.Thread(target=worker, args=(n, c))
                   for n, c in zip(nodes, halves) if c]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

    # ---- summary ----
    with OUT.open() as f:
        all_rows = list(csv.DictReader(f, delimiter="\t"))
    c = Counter(r["verdict"] for r in all_rows)
    print("second-pass total: %d" % len(all_rows))
    for k, v in sorted(c.items()):
        print("  %s %d" % (k, v))
    still = set(todo) - {r["va"].lower() for r in all_rows}
    print("still undecided: %d" % len(still))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
