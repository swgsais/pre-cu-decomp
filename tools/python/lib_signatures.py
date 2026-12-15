"""Name functions by matching them byte-for-byte against prebuilt static libraries.

Usage:
  python tools/python/lib_signatures.py <SwgClient.exe> <function-inventory.tsv> <lib-or-obj> ... [--apply]

The client links third-party code (C runtime, STLport, libxml2, PCRE, zlib,
libjpeg, platform libraries) that has no C++ lineage definition, so the
source-based passes cannot name it. Where the lineage tree ships the static
library the client was linked against, the object code is the same code that
is in the exe, except for the 4-byte fields the linker patches.

For every COFF object in each archive this reads the code sections, the
function symbols in them and their relocations. A function's signature is its
bytes with every relocated field masked. A signature is accepted at an exe
function start when every unmasked byte matches and the function is at least
MIN_LEN bytes with at least MIN_FIXED unmasked bytes.

Accepted matches must be unambiguous both ways: one exe function for the
signature, and one distinct name for the exe function (identical code under
several names, for example folded wrappers, is skipped). A matched function's
REL32 call/jump relocations to function symbols then name their targets too
(evidence `lib-signature-callee`), which covers file-static helpers whose own
bytes are too short or too common to match alone.

Rows already named with an original name are not changed; provisional `pc_`
names and unnamed functions are. Evidence `lib-signature:<library>:<object>`,
confidence `strong` (`confirmed` from 64 unmasked bytes).
"""

from __future__ import annotations

import csv
import re
import struct
import subprocess
import sys
from collections import defaultdict
from pathlib import Path

import pefile

sys.path.insert(0, str(Path(__file__).resolve().parent))
import symbols  # noqa: E402

MIN_LEN = 12
MIN_FIXED = 10
REGION_FIXED = 64
REGION_GAP = 0x40000
REGION_PAD = 0x2000
IMAGE_SCN_CNT_CODE = 0x20
REL_I386_DIR32 = 0x06
REL_I386_DIR32NB = 0x07
REL_I386_SECREL = 0x0B
REL_I386_REL32 = 0x14


def archive_members(data: bytes):
    """Yield (name, bytes) for the COFF objects in an ar archive (or a bare .obj)."""
    if not data.startswith(b"!<arch>\n"):
        yield "", data
        return
    pos = 8
    longnames = b""
    while pos + 60 <= len(data):
        hdr = data[pos:pos + 60]
        name = hdr[:16].decode("latin-1").rstrip()
        size = int(hdr[48:58].decode("latin-1").strip() or 0)
        body = data[pos + 60:pos + 60 + size]
        pos += 60 + size + (size & 1)
        if name == "//":
            longnames = body
            continue
        if name in ("/", ""):
            continue
        if name.startswith("/") and name[1:].isdigit():
            off = int(name[1:])
            end = longnames.find(b"\0", off)
            name = longnames[off:end if end >= 0 else None].decode("latin-1").rstrip("/\n")
        else:
            name = name.rstrip("/")
        yield name, body


def coff_functions(obj: bytes):
    """Return [(symbol, code bytes, mask, call-relocs)] for the functions in one i386 COFF object."""
    if len(obj) < 20:
        return []
    machine, nsec, _, symptr, nsym, optsize, _ = struct.unpack_from("<HHIIIHH", obj, 0)
    if machine != 0x14C or symptr == 0:
        return []
    strtab_off = symptr + nsym * 18
    strtab = obj[strtab_off:]

    def sym_name(raw: bytes) -> str:
        if raw[:4] == b"\0\0\0\0":
            off = struct.unpack_from("<I", raw, 4)[0]
            end = strtab.find(b"\0", off)
            return strtab[off:end].decode("latin-1")
        return raw.rstrip(b"\0").decode("latin-1")

    sections = []
    for i in range(nsec):
        o = 20 + optsize + 40 * i
        name, vsize, vaddr, size, rawptr, relptr, _, nrel, _, flags = struct.unpack_from("<8sIIIIIIHHI", obj, o)
        sections.append((size, rawptr, relptr, nrel, flags))
    syms = {}
    i = 0
    while i < nsym:
        o = symptr + 18 * i
        raw = obj[o:o + 8]
        value, secno, typ, cls, naux = struct.unpack_from("<IhHBB", obj, o + 8)
        syms[i] = (sym_name(raw), value, secno, typ, cls)
        i += 1 + naux
    out = []
    by_sec = defaultdict(list)
    for idx, (name, value, secno, typ, cls) in syms.items():
        if secno <= 0 or secno > nsec:
            continue
        if (typ >> 4) != 2 or cls not in (2, 3):  # function symbol, external or static
            continue
        by_sec[secno].append((value, name))
    for secno, funcs in by_sec.items():
        size, rawptr, relptr, nrel, flags = sections[secno - 1]
        if not flags & IMAGE_SCN_CNT_CODE or rawptr == 0:
            continue
        code = obj[rawptr:rawptr + size]
        mask = bytearray(b"\xff" * size)
        rels = []
        for r in range(nrel):
            va, symidx, rtype = struct.unpack_from("<IIH", obj, relptr + 10 * r)
            if rtype in (REL_I386_DIR32, REL_I386_DIR32NB, REL_I386_REL32, REL_I386_SECREL):
                for k in range(4):
                    if va + k < size:
                        mask[va + k] = 0
            if rtype == REL_I386_REL32 and symidx in syms:
                tname, tval, tsec, ttyp, tcls = syms[symidx]
                rels.append((va, tname, tval, tsec, ttyp))
        funcs.sort()
        for j, (start, name) in enumerate(funcs):
            end = funcs[j + 1][0] if j + 1 < len(funcs) else size
            body = code[start:end]
            m = bytes(mask[start:end])
            # trailing int3/nop padding between functions in one section
            while len(body) > 1 and body[-1] in (0xCC, 0x90) and m[-1]:
                body, m = body[:-1], m[:-1]
            calls = [(va - start, tname, ttyp) for va, tname, tval, tsec, ttyp in rels if start <= va < end]
            out.append((name, body, m, calls))
    return out


_UNDNAME: dict[str, str] = {}


def prime_demangler(names) -> None:
    """Demangle all MSVC names in one llvm-undname run (one subprocess per name is too slow)."""
    todo = sorted({n for n in names if n.startswith("?") and n not in _UNDNAME})
    if not todo:
        return
    res = subprocess.run(["llvm-undname-19", "--no-calling-convention", "--no-access-specifier",
                          "--no-return-type", "--no-member-type"],
                         input="\n".join(todo) + "\n", capture_output=True, text=True, timeout=600)
    lines = res.stdout.splitlines()
    i = 0
    while i < len(lines):
        if lines[i] in todo and i + 1 < len(lines) and not lines[i + 1].startswith("?"):
            full = lines[i + 1].strip()
            # strip the parameter list, keep template arguments in the qualified name
            depth = 0
            cut = len(full)
            for k, ch in enumerate(full):
                if ch == "<":
                    depth += 1
                elif ch == ">":
                    depth -= 1
                elif ch == "(" and depth == 0 and not full[:k].endswith("operator"):
                    cut = k
                    break
            _UNDNAME[lines[i]] = full[:cut].strip()
            i += 2
        else:
            i += 1
    for n in todo:
        _UNDNAME.setdefault(n, "")


_KEYWORD_RE = re.compile(r"\b(?:class|struct|union|enum) ")


def normalize(full: str) -> str:
    """Spell a demangled name the way docs/naming.md wants it.

    `class`/`struct` keywords go, the space after a template-argument comma
    goes, and a constructor or destructor drops the template arguments that
    undname repeats on the member name.
    """
    s = _KEYWORD_RE.sub("", full)
    s = s.replace(", ", ",")
    # compiler-generated helpers use the project's idiom names
    s = s.replace("`scalar deleting dtor'", "deleting_destructor")
    s = s.replace("`vector deleting dtor'", "deleting_destructor")
    s = s.replace("`vbase dtor'", "vbase_destructor")
    parts = []
    depth = 0
    cur = ""
    i = 0
    while i < len(s):
        if s.startswith("::", i) and depth == 0:
            parts.append(cur)
            cur = ""
            i += 2
            continue
        ch = s[i]
        depth += ch == "<"
        depth -= ch == ">"
        cur += ch
        i += 1
    parts.append(cur)
    if len(parts) >= 2:
        owner = parts[-2].split("<")[0]
        last = parts[-1]
        bare = last.lstrip("~").split("<")[0]
        if bare == owner and "<" in last:
            parts[-1] = ("~" if last.startswith("~") else "") + bare
    return "::".join(parts)


def demangle(name: str) -> str:
    if name.startswith("?"):
        if name not in _UNDNAME:
            prime_demangler([name])
        return normalize(_UNDNAME.get(name, ""))
    if name.startswith("_") and "@" in name:  # __stdcall _name@N
        return name[1:name.index("@")]
    if name.startswith("@") and "@" in name[1:]:  # __fastcall @name@N
        return name[1:name.index("@", 1)]
    return name[1:] if name.startswith("_") else name


def main(argv: list[str]) -> int:
    apply = "--apply" in argv
    args = [a for a in argv if not a.startswith("--")]
    if len(args) < 3:
        print(__doc__)
        return 2
    exe, inventory, libs = args[0], args[1], args[2:]
    pe = pefile.PE(exe, fast_load=True)
    base = pe.OPTIONAL_HEADER.ImageBase
    text = next(s for s in pe.sections if s.Name.rstrip(b"\0") == b".text")
    tdata = text.get_data()
    tva = base + text.VirtualAddress

    with open(inventory, encoding="utf-8") as f:
        starts = sorted(int(r["entry"], 16) for r in csv.DictReader(f, delimiter="\t"))
    starts = [a for a in starts if tva <= a < tva + len(tdata)]

    sigs = []  # (libname, member, symbol, body, mask, calls)
    for lib in libs:
        data = Path(lib).read_bytes()
        libname = Path(lib).name
        for member, obj in archive_members(data):
            for sym, body, mask, calls in coff_functions(obj):
                fixed = sum(1 for b in mask if b)
                if len(body) >= MIN_LEN and fixed >= MIN_FIXED:
                    sigs.append((libname, member.replace("\\", "/").split("/")[-1], sym, body, mask, calls))
    print(f"signatures={len(sigs)} from {len(libs)} libraries; exe function starts={len(starts)}")

    # Index exe function starts by their first k bytes (k = 1..8). Each
    # signature looks up the starts that share its leading unmasked run, then
    # compares its unmasked runs as slices.
    by_prefix = [None] + [defaultdict(list) for _ in range(8)]
    for a in starts:
        off = a - tva
        for k in range(1, 9):
            by_prefix[k][tdata[off:off + k]].append(off)
    hits = defaultdict(set)   # sig -> exe VAs
    at = defaultdict(set)     # exe VA -> sig indexes
    for i, (_, _, _, body, mask, _) in enumerate(sigs):
        lead = 0
        while lead < len(mask) and mask[lead]:
            lead += 1
        if lead == 0:
            continue
        runs = []
        j = 0
        while j < len(mask):
            if mask[j]:
                s = j
                while j < len(mask) and mask[j]:
                    j += 1
                runs.append((s, j))
            else:
                j += 1
        k = min(lead, 8)
        n = len(body)
        for off in by_prefix[k].get(body[:k], ()):
            if off + n > len(tdata):
                continue
            if all(tdata[off + s:off + e] == body[s:e] for s, e in runs):
                hits[i].add(tva + off)
                at[tva + off].add(i)

    names = {}
    def accept(va: int, name: str, ev: str, conf: str):
        if not name or va in names and names[va][0] != name:
            names[va] = ("", "", "")  # conflicting names: drop
            return
        names.setdefault(va, (name, ev, conf))

    prime_demangler({sigs[i][2] for idxs in at.values() for i in idxs}
                    | {t for idxs in at.values() for i in idxs for _, t, _ in sigs[i][5]})
    # A library is linked as one block. Its region is the span of its long,
    # unambiguous matches (REGION_FIXED unmasked bytes or more), widened by
    # REGION_PAD; shorter matches and callee names are accepted only inside it,
    # which rejects small library functions that coincide with client code
    # elsewhere (identical destructors, folded wrappers).
    anchors = defaultdict(list)
    for a, idxs in at.items():
        if len(idxs) == 1:
            i = next(iter(idxs))
            if len(hits[i]) == 1 and sum(1 for b in sigs[i][4] if b) >= REGION_FIXED:
                anchors[sigs[i][0]].append(a)
    regions = {}
    for lib, vas in anchors.items():
        vas.sort()
        # the densest run: split where consecutive anchors are far apart
        runs, cur = [], [vas[0]]
        for v in vas[1:]:
            if v - cur[-1] > REGION_GAP:
                runs.append(cur)
                cur = []
            cur.append(v)
        runs.append(cur)
        best = max(runs, key=len)
        regions[lib] = (best[0] - REGION_PAD, best[-1] + REGION_PAD)
        print(f"region {lib}: 0x{regions[lib][0]:08X}-0x{regions[lib][1]:08X} anchors={len(best)}/{len(vas)}")

    def in_region(lib: str, va: int) -> bool:
        lo, hi = regions.get(lib, (1, 0))
        return lo <= va <= hi

    callee_votes = defaultdict(set)
    for a, idxs in at.items():
        cand = {demangle(sigs[i][2]) for i in idxs}
        if len(cand) != 1:
            continue
        i = next(iter(idxs))
        if any(len(hits[j]) != 1 for j in idxs):
            continue
        lib, member, sym, body, mask, calls = sigs[i]
        if not in_region(lib, a):
            continue
        fixed = sum(1 for b in mask if b)
        accept(a, cand.pop(), f"lib-signature:{lib}:{member};fixed={fixed}", "confirmed" if fixed >= 64 else "strong")
        for off, tname, ttyp in calls:
            pos = a - tva + off
            target = a + off + 4 + struct.unpack_from("<i", tdata, pos)[0]
            if (ttyp >> 4) == 2 and in_region(lib, target):
                callee_votes[target].add((demangle(tname), lib, member))
    for va, votes in callee_votes.items():
        nm = {v[0] for v in votes}
        if len(nm) == 1 and va not in names:
            n, lib, member = next(iter(votes))
            accept(va, n, f"lib-signature-callee:{lib}:{member}", "strong")
    names = {k: v for k, v in names.items() if v[0]}

    # Signatures that matched no function start may still be in the exe at a
    # start Ghidra did not create (merged into a neighbour, or never reached).
    # Search each library region at every byte for the long ones and report
    # them; tools/ghidra/CreateOrphanFunctions.java can create them.
    missing = []
    seen_va = set(names)
    for i, (lib, member, sym, body, mask, _) in enumerate(sigs):
        if hits[i] or lib not in regions or sum(1 for b in mask if b) < REGION_FIXED:
            continue
        lo, hi = regions[lib]
        lead = 0
        while lead < len(mask) and mask[lead]:
            lead += 1
        if lead < 4:
            continue
        found = []
        pos = max(0, lo - tva)
        end = min(len(tdata), hi - tva)
        while True:
            pos = tdata.find(body[:lead], pos, end)
            if pos < 0:
                break
            if all((tdata[pos + k] ^ body[k]) & mask[k] == 0 for k in range(len(body))):
                found.append(tva + pos)
            pos += 1
        if len(found) == 1 and found[0] not in seen_va:
            missing.append((found[0], demangle(sym), lib, member))
    if missing:
        out = Path(__file__).resolve().parents[2] / "data" / "target" / "lib_signature_starts.csv"
        with open(out, "w", newline="", encoding="utf-8") as f:
            w = csv.writer(f, lineterminator="\n")
            w.writerow(["va", "name", "library", "object"])
            for va, n, lib, member in sorted(missing):
                w.writerow([f"0x{va:08X}", n, lib, member])
        print(f"library functions at starts Ghidra has not created: {len(missing)} -> {out}")
    print(f"matched functions={len(names)} (direct={sum(1 for v in names.values() if not v[1].startswith('lib-signature-callee'))})")

    rows = symbols.load()
    changed = 0
    by_lib = defaultdict(int)
    agree = disagree = 0
    for va, (name, ev, conf) in sorted(names.items()):
        key = f"0x{va:08X}"
        cur = rows.get(key)
        if cur and not cur["name"].startswith("pc_"):
            if cur["name"] == name or cur["name"].endswith("::" + name) or name.endswith("::" + cur["name"]):
                agree += 1
            else:
                disagree += 1
                if "--verbose" in argv:
                    print(f"  differs {key}: registry {cur['name']!r} library {name!r} ({ev})")
                # a long exact library match outranks a heuristic name, not a reviewed one
                if conf == "confirmed" and not cur["evidence"].startswith(("body-review", "export", "manual")):
                    if apply:
                        rows[key] = {"va": key, "name": name, "status": "named", "area": "", "unit": "",
                                     "lineage": "", "evidence": f"{ev};correction;was:{cur['name']}",
                                     "confidence": conf}
                    changed += 1
            continue
        by_lib[ev.split(":")[1]] += 1
        changed += 1
        if apply:
            if cur:
                ev = f"{ev};was:{cur['name']}"
            rows[key] = {"va": key, "name": name, "status": "named", "area": "", "unit": "",
                         "lineage": "", "evidence": ev, "confidence": conf}
    print(f"new or replaced provisional names={changed}", dict(by_lib))
    print(f"existing original names: agree={agree} differ={disagree}")
    if apply:
        symbols.save(rows)
        print(f"registry -> {len(rows)} rows")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
