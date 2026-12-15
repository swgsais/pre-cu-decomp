"""Give unnamed functions a provisional role from their most similar named function.

Usage:
  python tools/python/similar_names.py <SwgClient.exe> <function-inventory.tsv> [--validate] [--apply]

Most functions still unnamed after the exact passes are template instances
(STLport containers, MessageDispatch, Archive) whose code differs from an
already named instance only in element sizes, field offsets and call
targets, so neither the exact code hash nor a byte signature joins them.

Each function is disassembled (llvm-objdump) and reduced to a token per
instruction: the mnemonic plus the operand kinds (register name, `imm`, `mem`,
`addr`). The similarity of two functions is the Jaccard index of their token
4-gram sets, found through MinHash locality-sensitive hashing and then
computed exactly. An unnamed function takes the role of its most similar
named function when:

- the similarity is at least MIN_SIM and the sizes are within SIZE_RATIO;
- the best candidates do not disagree: every candidate within
  MARGIN of the best has the same role.

The role becomes a provisional name `pc_<area>_<role>_<VA>` (docs/naming.md).
A pc_ neighbour passes on its area and role. An original-named neighbour
passes on a role spelled from its name (`vector_m_insert_overflow` from
`_STL::vector<...>::_M_insert_overflow`), with area `stl` for `_STL::`,
otherwise the lineage library. Evidence
`code-similar:<neighbour VA>;sim=<J>`, confidence `tentative`.

--validate hides each named function in turn and predicts its role from the
others with the same rules, reporting how often the prediction is right.
"""

from __future__ import annotations

import csv
import re
import subprocess
import sys
from collections import defaultdict
from pathlib import Path

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parent))
import symbols  # noqa: E402

import os as _os

MIN_SIM = float(_os.environ.get("SIM_MIN", "0.80"))
MARGIN = float(_os.environ.get("SIM_MARGIN", "0.03"))
SIZE_RATIO = float(_os.environ.get("SIM_SIZE_RATIO", "1.3"))
MIN_TOKENS = int(_os.environ.get("SIM_MIN_TOKENS", "6"))
MIN_AGREE = int(_os.environ.get("SIM_MIN_AGREE", "1"))
NUM_PERM = 64
BANDS = 16
EH_PREFIXES = ("Unwind@", "Catch@", "__ehhandler", "Catch_All@")

REG = re.compile(r"^%?(e?[abcd]x|[abcd][lh]|e?[sd]i|e?[sb]p|st\(\d\)|st|xmm\d|mm\d|[cdefgs]s)$")


def operand_kind(op: str) -> str:
    op = op.strip()
    if not op:
        return ""
    if "(" in op or "[" in op or op.startswith("*"):
        return "mem"
    if op.startswith("$"):
        return "imm"
    if op.startswith("%"):
        return op[1:]
    if re.match(r"^0x[0-9a-f]+$", op) or re.match(r"^[0-9a-f]+$", op):
        return "addr"
    return op if REG.match(op) else "sym"


def split_operands(s: str) -> list[str]:
    out, depth, cur = [], 0, ""
    for ch in s:
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
        if ch == "," and depth == 0:
            out.append(cur)
            cur = ""
        else:
            cur += ch
    if cur:
        out.append(cur)
    return out


def disassemble(exe: str, lo: int, hi: int):
    """Yield (address, token) for every instruction in [lo, hi)."""
    proc = subprocess.Popen(
        ["llvm-objdump-19", "-d", "--no-show-raw-insn", f"--start-address={hex(lo)}", f"--stop-address={hex(hi)}", exe],
        stdout=subprocess.PIPE, text=True, bufsize=1 << 20)
    for line in proc.stdout:
        if len(line) < 10 or line[0] != " " or ":" not in line[:12]:
            continue
        addr_s, _, rest = line.partition(":")
        try:
            addr = int(addr_s.strip(), 16)
        except ValueError:
            continue
        rest = rest.strip()
        if not rest:
            continue
        parts = rest.split(None, 1)
        mnem = parts[0]
        if mnem in ("lock", "rep", "repe", "repne", "repz", "repnz") and len(parts) > 1:
            sub = parts[1].split(None, 1)
            mnem = mnem + "_" + sub[0]
            ops = sub[1] if len(sub) > 1 else ""
        else:
            ops = parts[1] if len(parts) > 1 else ""
        ops = ops.split("<")[0].split("#")[0]
        kinds = ",".join(operand_kind(o) for o in split_operands(ops))
        yield addr, f"{mnem} {kinds}"
    proc.wait()


def role_from_original(name: str) -> str:
    base = re.sub(r"<[^<>]*>", "", name)
    while "<" in base:
        base = re.sub(r"<[^<>]*>", "", base)
    parts = [p for p in base.split("::") if p]
    if parts and parts[0] == "_STL":
        parts = parts[1:]
    tail = parts[-2:] if len(parts) >= 2 else parts
    role = "_".join(tail)
    role = role.replace("~", "dtor_").replace("operator", "op_")
    role = re.sub(r"[^A-Za-z0-9]+", "_", role)
    role = re.sub(r"(?<=[a-z0-9])([A-Z])", r"_\1", role).lower()
    role = re.sub(r"_+", "_", role).strip("_")
    return role[:60] or "func"


def area_of(row: dict) -> str:
    if row["name"].startswith("pc_"):
        return row["name"].split("_")[1]
    if row["name"].startswith("_STL::"):
        return "stl"
    lin = row["lineage"]
    if lin.count("/") > 3:
        lib = lin.split("/")[3].lower()
        return re.sub(r"[^a-z0-9]", "", lib.replace("shared", "").replace("client", "")) or "misc"
    if row["evidence"].startswith("lib-signature"):
        return "lib"
    return "misc"


def role_of(row: dict) -> str:
    n = row["name"]
    if n.startswith("pc_"):
        # pc_<area>_<role>_<VA>
        return "_".join(n.split("_")[2:-1])
    return role_from_original(n)


def main(argv: list[str]) -> int:
    apply = "--apply" in argv
    validate = "--validate" in argv
    args = [a for a in argv if not a.startswith("--")]
    exe, inventory = args[0], args[1]
    with open(inventory, encoding="utf-8") as f:
        inv = [r for r in csv.DictReader(f, delimiter="\t")
               if r["thunk"] == "false" and not r["name"].startswith(EH_PREFIXES)]
    inv.sort(key=lambda r: int(r["entry"], 16))
    starts = [int(r["entry"], 16) for r in inv]
    sizes = {int(r["entry"], 16): int(r["size"]) for r in inv}
    lo, hi = starts[0], starts[-1] + sizes[starts[-1]]

    # tokens per function: assign each instruction to the function whose entry precedes it
    import bisect
    import os
    import pickle
    cache = os.environ.get("SIM_TOKEN_CACHE")
    if cache and os.path.exists(cache):
        with open(cache, "rb") as f:
            toks = pickle.load(f)
    else:
        toks = defaultdict(list)
        for addr, tok in disassemble(exe, lo, hi):
            i = bisect.bisect_right(starts, addr) - 1
            if i < 0:
                continue
            s = starts[i]
            if addr < s + sizes[s]:
                toks[s].append(tok)
        toks = dict(toks)
        if cache:
            with open(cache, "wb") as f:
                pickle.dump(toks, f)
    print(f"functions disassembled={len(toks)}")

    vocab: dict[str, int] = {}
    shingles: dict[int, np.ndarray] = {}
    for s, t in toks.items():
        if len(t) < MIN_TOKENS:
            continue
        grams = {hash((t[k], t[k + 1], t[k + 2], t[k + 3])) & 0xFFFFFFFF for k in range(len(t) - 3)}
        shingles[s] = np.fromiter(grams, dtype=np.uint64, count=len(grams))
    rng = np.random.default_rng(1)
    a = rng.integers(1, (1 << 61) - 1, NUM_PERM, dtype=np.uint64)
    b = rng.integers(0, (1 << 61) - 1, NUM_PERM, dtype=np.uint64)
    P = np.uint64((1 << 61) - 1)
    sig = {}
    for s, g in shingles.items():
        h = (np.outer(g, a) + b) % P
        sig[s] = h.min(axis=0)
    rows_per_band = NUM_PERM // BANDS
    buckets: dict[tuple, list[int]] = defaultdict(list)
    for s, v in sig.items():
        for bd in range(BANDS):
            buckets[(bd, v[bd * rows_per_band:(bd + 1) * rows_per_band].tobytes())].append(s)
    print(f"functions with shingles={len(shingles)} buckets={len(buckets)}")

    reg = symbols.load()
    named = {}
    for k, r in reg.items():
        va = int(k, 16)
        if va in shingles and r["status"] != "unmapped" and r["name"]:
            if r["evidence"].startswith("code-similar"):
                continue  # never learn from this pass's own output
            named[va] = r
    sets = {s: set(g.tolist()) for s, g in shingles.items()}

    def candidates(s: int):
        seen = set()
        v = sig[s]
        for bd in range(BANDS):
            for o in buckets.get((bd, v[bd * rows_per_band:(bd + 1) * rows_per_band].tobytes()), ()):
                if o != s and o not in seen:
                    seen.add(o)
                    yield o

    def predict(s: int, pool: dict[int, dict], exclude: int | None = None):
        best = []
        A = sets[s]
        for o in candidates(s):
            if o == exclude or o not in pool:
                continue
            r1, r2 = sizes[s], sizes[o]
            if max(r1, r2) > SIZE_RATIO * min(r1, r2):
                continue
            B = sets[o]
            j = len(A & B) / len(A | B)
            if j >= MIN_SIM:
                best.append((j, o))
        if not best:
            return None
        best.sort(reverse=True)
        top = best[0][0]
        close = [o for j, o in best if j >= top - MARGIN]
        roles = {(area_of(pool[o]), role_of(pool[o])) for o in close}
        if len(roles) != 1 or len(close) < MIN_AGREE:
            return None
        area, role = roles.pop()
        return area, role, best[0][1], top

    if validate:
        import random
        random.seed(5)
        sample = random.sample(sorted(named), min(4000, len(named)))
        right = wrong = none = method_right = 0
        wrongs = []
        for s in sample:
            p = predict(s, named, exclude=s)
            if p is None:
                none += 1
            elif p[1] == role_of(named[s]):
                right += 1
            else:
                wrong += 1
                # same member name on another class (a template instance or an override)
                if p[1].split("_")[-1] == role_of(named[s]).split("_")[-1]:
                    method_right += 1
                elif len(wrongs) < 15:
                    wrongs.append((f"0x{s:08X}", named[s]["name"][:60], p[1]))
        n = max(1, right + wrong)
        print(f"validate: sample={len(sample)} predicted={right + wrong} exact-role={right} "
              f"same-member-other-class={method_right} different={wrong - method_right} "
              f"precision exact={right / n:.3f} member={(right + method_right) / n:.3f} "
              f"coverage={(right + wrong) / len(sample):.3f}")
        for w in wrongs:
            print("   ", *w)

    unnamed = [s for s in shingles if f"0x{s:08X}" not in reg and sizes[s] > 8]
    out = {}
    for s in unnamed:
        p = predict(s, named)
        if p:
            out[s] = p
    print(f"unnamed with shingles={len(unnamed)} given a role={len(out)}")
    by_area = defaultdict(int)
    for s, (area, role, o, j) in out.items():
        by_area[area] += 1
    print(dict(sorted(by_area.items(), key=lambda x: -x[1])[:15]))
    if apply:
        for s, (area, role, o, j) in out.items():
            key = f"0x{s:08X}"
            reg[key] = {"va": key, "name": f"pc_{area}_{role}_{s:08X}", "status": "named", "area": area,
                        "unit": "", "lineage": "", "evidence": f"code-similar:0x{o:08X};sim={j:.2f}",
                        "confidence": "tentative"}
        symbols.save(reg)
        print(f"registry -> {len(reg)} rows")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
