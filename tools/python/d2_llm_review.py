"""D2 ambiguous-set LLM review on the two local Qwen nodes.

Usage:
  python tools/python/d2_llm_review.py            # review all ambiguous
  python tools/python/d2_llm_review.py --limit 8  # test: first 8 only
  python tools/python/d2_llm_review.py --resume   # skip VAs already done

Reads data/crosswalk/d2_ambiguous.tsv (the prepass's ambiguous set) and, for
each function, asks a node to compare the target's decompiled C body against
the lineage source body (when one was resolved) and decide:

  source-matched   the target body agrees with the lineage definition
  divergent        the body differs, or no lineage counterpart exists
  unknown          not enough evidence to tell

Two worker threads run in parallel, one per vLLM node (:8000, :8001). Results
are appended to data/crosswalk/d2_llm_results.tsv as they land, so a crash is
resumable with --resume. Nothing is merged into the registry here; that is
d2_apply.py's job after a human/stronger-reviewer pass.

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
from pathlib import Path

from pcu_pe import REPO_ROOT

CROSS = REPO_ROOT / "data" / "crosswalk"
AMBIG = CROSS / "d2_ambiguous.tsv"
RESULTS = CROSS / "d2_llm_results.tsv"
PROGRESS = CROSS / "d2_llm_progress.tsv"

VAULT = Path("<decomp-vault>")
LINEAGE = Path("<lineage-src>")

NODE_A = os.environ.get("D2_NODE_A", "http://127.0.0.1:8000")
NODE_B = os.environ.get("D2_NODE_B", "http://127.0.0.1:8001")
MODEL = os.environ.get("D2_MODEL", "qwen38-27b")

BATCH = int(os.environ.get("D2_BATCH", "20"))
MAX_TOKENS = int(os.environ.get("D2_MAX_TOKENS", "4096"))
TIMEOUT = int(os.environ.get("D2_TIMEOUT", "600"))

NOISE = re.compile(
    r"ExceptionList|_STACK|puStack|local_\d+ = (NULL|0x0|puVar\d+|uStack)|"
    r"^\s*//|^\s*\}|^\s*\{|__try|__except|EXCEPTION_REGISTRATION"
)

VERDICTS = {"source-matched", "divergent", "unknown"}


def compact_body(va: str, cap: int = 18) -> str:
    """The target's decompiled C, exception-frame lines stripped, capped."""
    v = int(va, 16)
    p = VAULT / "decompiled" / ("%04X" % (v >> 16)) / ("%08X.c" % v)
    if not p.exists():
        return "(no decompiled body)"
    out = []
    for raw in p.read_text(errors="replace").splitlines():
        if NOISE.search(raw):
            continue
        s = raw.strip()
        if s and s not in ("{", "}"):
            out.append(s)
        if len(out) >= cap:
            break
    return " ".join(out) if out else "(empty body)"


def _extract_body(lines: list[str], i: int) -> str | None:
    """Body starting from the first `{` at/after line index i, or None."""
    j = i
    while j < min(i + 8, len(lines)) and "{" not in lines[j]:
        j += 1
    if j >= len(lines):
        return None
    depth, k, end = 0, j, j
    while k < len(lines):
        depth += lines[k].count("{") - lines[k].count("}")
        end = k
        if depth <= 0 and k > j:
            break
        k += 1
    return "\n".join(lines[i:min(end + 1, len(lines))])


def _method_leaf(name: str) -> str:
    return name.rsplit("::", 1)[-1]


def _find_definition(lines: list[str], name: str) -> str | None:
    """Out-of-class definition of `name` anywhere in the file.

    Template members are declared in the class body but defined later as
    `inline void Class<T>::method(...)`; the registry `lineage` points at the
    declaration, so the body is found by the qualified method leaf.
    """
    leaf = _method_leaf(name)
    pat = re.compile(r"::" + re.escape(leaf) + r"\s*\(")
    for i, line in enumerate(lines):
        if pat.search(line) and not line.strip().startswith(("//", "*", "/*")):
            body = _extract_body(lines, i)
            if body:
                return body
    return None


def lineage_body(lineage: str, name: str = "") -> str:
    """The lineage definition the registry `lineage` points at, or a note.

    Falls back to the out-of-class definition in the same file (and, for a
    `.h` declaration, the sibling `.cpp`) when the pointed-at line is only a
    declaration.
    """
    if not lineage:
        return "(no lineage pointer)"
    if ":" in lineage:
        f, ln = lineage.rsplit(":", 1)
    else:
        f, ln = lineage, ""
    p = LINEAGE / f
    if not p.exists():
        return "(lineage file not found: %s)" % f
    lines = p.read_text("latin-1").splitlines()
    if ln and ln.isdigit():
        i = int(ln) - 1
        if 0 <= i < len(lines):
            body = _extract_body(lines, i)
            if body:
                return body[:1500]
    # declaration-only (or file-only): look for the definition in this file
    if name:
        body = _find_definition(lines, name)
        if body:
            return "(definition found in %s)\n%s" % (f, body[:1500])
    # then the sibling .cpp
    if f.endswith(".h"):
        cpp = str(f)[:-2] + ".cpp"
        cp = LINEAGE / cpp
        if cp.exists():
            clines = cp.read_text("latin-1").splitlines()
            if name:
                body = _find_definition(clines, name)
                if body:
                    return "(definition found in %s)\n%s" % (cpp, body[:1500])
    return "(declaration only, no body located for %s)" % (name or f)


def build_prompt(batch: list[dict]) -> list[dict]:
    sys_prompt = (
        "You are classifying functions of a 2005 Windows game client "
        "(reverse-engineered) against a later-era C++ source tree of the same "
        "engine (the 'lineage'). For each function you are given the target's "
        "decompiled C body and, when available, the lineage source definition. "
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
            % (r["va"], r["name"], compact_body(r["va"]),
               r["file"] or "(none)", lineage_body(r["file"], r["name"]))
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
    """Map va -> (verdict, evidence) from the model's reply."""
    want = {r["va"].lower() for r in batch}
    out: dict[str, tuple[str, str]] = {}
    for line in reply.splitlines():
        parts = line.split("\t")
        if len(parts) < 2:
            continue
        va = parts[0].strip().lower()
        if va not in want:
            continue
        verdict = parts[1].strip().lower()
        if verdict not in VERDICTS:
            verdict = "unknown"
        evidence = parts[2].strip() if len(parts) > 2 else ""
        out[va] = (verdict, evidence)
    return out


def parse_reply_lenient(reply: str, batch: list[dict]) -> dict[str, tuple[str, str]]:
    """Fallback: find each VA anywhere in the reply and the nearest verdict.

    Handles backticked VAs, prose lines, and verdicts that appear after the
    VA on the same line. Used only for rows the strict parser missed.
    """
    out: dict[str, tuple[str, str]] = {}
    for r in batch:
        va = r["va"].lower()
        # locate the VA (with or without 0x, backticks, case)
        idx = None
        for needle in (va, va[2:], va.upper(), va[2:].upper()):
            i = reply.find(needle)
            if i >= 0:
                idx = i
                break
        if idx is None:
            continue
        tail = reply[idx:idx + 400]
        m = re.search(
            r"\b(source-matched|divergent|unknown)\b", tail, re.IGNORECASE)
        verdict = m.group(1).lower() if m else "unknown"
        # evidence: text after the verdict, up to the next VA or 120 chars
        ev = tail[m.end():].strip() if m else tail.strip()
        ev = re.sub(r"0x[0-9A-Fa-f]{8}", "", ev).strip(" \t:-")[:120]
        out[va] = (verdict, ev)
    return out


def load_done() -> set[str]:
    if not PROGRESS.exists():
        return set()
    with PROGRESS.open() as f:
        next(f, None)
        return {line.split("\t")[0].lower()
                for line in f if line.strip() and not line.startswith("#")}


def retry_unparsed() -> int:
    """Re-run the rows the strict parser missed, with smaller batches, a
    stricter prompt and the lenient parser as fallback. Rewrites RESULTS in
    place (only the previously-unparsed rows change)."""
    with RESULTS.open(newline="") as f:
        allrows = list(csv.reader(f, delimiter="\t"))
    header, body = allrows[0], allrows[1:]
    by_va = {r[0].lower(): r for r in body}
    unparsed = [r for r in body if len(r) >= 3 and r[2] == "unparsed"]
    print(f"unparsed={len(unparsed)} of {len(body)}", flush=True)
    if not unparsed:
        return 0
    ambig = {r["va"].lower(): r for r in
             csv.DictReader(AMBIG.open(), delimiter="\t")}
    todo = [ambig[r[0].lower()] for r in unparsed if r[0].lower() in ambig]

    small = int(os.environ.get("D2_RETRY_BATCH", "5"))
    q = __import__("queue").Queue()
    for i in range(0, len(todo), small):
        q.put(todo[i:i + small])
    lock = threading.Lock()
    fixed: dict[str, list[str]] = {}

    def worker(node: str) -> None:
        while True:
            try:
                batch = q.get_nowait()
            except Exception:
                return
            try:
                msgs = build_prompt(batch)
                msgs[0]["content"] += (
                    "\nIMPORTANT: reply with exactly one line per function, "
                    "tab-separated, no backticks, no prose. If you cannot "
                    "decide a function, its verdict is unknown.")
                reply = call_node(node, msgs)
                parsed = parse_reply(reply, batch)
                missing = [r for r in batch if r["va"].lower() not in parsed]
                if missing:
                    parsed.update(parse_reply_lenient(reply, missing))
                with lock:
                    for r in batch:
                        va = r["va"].lower()
                        if va in parsed:
                            v, e = parsed[va]
                            fixed[va] = [r["va"], v, e]
            except Exception as e:  # noqa: BLE001
                print(f"[{node[-4:]}] FAIL {type(e).__name__}: {e}", flush=True)

    threads = [threading.Thread(target=worker, args=(n,))
               for n in (NODE_A, NODE_B)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    newbody = []
    for r in body:
        if len(r) >= 3 and r[2] == "unparsed" and r[0].lower() in fixed:
            newbody.append(fixed[r[0].lower()])
        else:
            newbody.append(r)
    with RESULTS.open("w", newline="") as f:
        w = csv.writer(f, delimiter="\t", lineterminator="\n")
        w.writerow(header)
        w.writerows(newbody)
    still = sum(1 for r in newbody if len(r) >= 3 and r[2] == "unparsed")
    print(f"fixed={len(fixed)} still-unparsed={still} -> {RESULTS}", flush=True)
    return 0


def main(argv: list[str]) -> int:
    limit = None
    resume = "--resume" in argv
    for a in argv:
        if a.startswith("--limit="):
            limit = int(a.split("=", 1)[1])
        elif a == "--limit":
            limit = int(argv[argv.index(a) + 1])

    if "--retry-unparsed" in argv:
        return retry_unparsed()

    rows = list(csv.DictReader(AMBIG.open(), delimiter="\t"))
    done = load_done() if resume else set()
    todo = [r for r in rows if r["va"].lower() not in done]
    if limit is not None:
        todo = todo[:limit]
    print(f"ambiguous={len(rows)} done={len(done)} todo={len(todo)} "
          f"batch={BATCH} nodes={NODE_A},{NODE_B}", flush=True)
    if not todo:
        return 0

    # shared queue of batches; two workers pull from it
    batches = [todo[i:i + BATCH] for i in range(0, len(todo), BATCH)]
    q = __import__("queue").Queue()
    for b in batches:
        q.put(b)

    lock = threading.Lock()
    t0 = time.time()
    counters = {"ok": 0, "fail": 0, "unparsed": 0}

    def worker(node: str) -> None:
        while True:
            try:
                batch = q.get_nowait()
            except Exception:
                return
            try:
                reply = call_node(node, build_prompt(batch))
                parsed = parse_reply(reply, batch)
                with lock:
                    with RESULTS.open("a", newline="") as f:
                        w = csv.writer(f, delimiter="\t", lineterminator="\n")
                        for r in batch:
                            va = r["va"].lower()
                            if va in parsed:
                                v, e = parsed[va]
                                w.writerow([r["va"], v, e])
                                counters["ok"] += 1
                            else:
                                w.writerow([r["va"], "unknown", "unparsed"])
                                counters["unparsed"] += 1
                    with PROGRESS.open("a") as f:
                        for r in batch:
                            f.write(r["va"] + "\t\n")
                    n = len(batch)
                    dt = time.time() - t0
                    rate = (counters["ok"] + counters["unparsed"]) / max(1, dt)
                    print(f"[{node[-4:]}] batch {n} fns  "
                          f"ok={counters['ok']} fail={counters['fail']} "
                          f"unparsed={counters['unparsed']}  "
                          f"{rate:.1f} fn/s", flush=True)
            except Exception as e:  # noqa: BLE001
                with lock:
                    counters["fail"] += 1
                    print(f"[{node[-4:]}] FAIL {type(e).__name__}: {e} "
                          f"({len(batch)} fns requeued)", flush=True)
                for r in batch:  # requeue one function at a time
                    q.put([r])

    if not RESULTS.exists():
        RESULTS.write_text("va\tverdict\tevidence\n")
    if not PROGRESS.exists():
        PROGRESS.write_text("va\tverdict\n")

    threads = [threading.Thread(target=worker, args=(n,))
               for n in (NODE_A, NODE_B)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    dt = time.time() - t0
    print(f"\nDONE in {dt/60:.1f} min: ok={counters['ok']} "
          f"fail={counters['fail']} unparsed={counters['unparsed']} "
          f"-> {RESULTS}", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
