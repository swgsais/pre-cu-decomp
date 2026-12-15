"""Recover MSVC x86 RTTI: type descriptors, complete object locators, class
hierarchies and vtables from the locked target.

Usage: python tools/python/rtti_inventory.py <target.exe>
Writes:
  data/rtti/classes.csv   one row per type descriptor
  data/rtti/vtables.csv   one row per vtable (class, subobject offset, slots)
  data/rtti/bases.csv     class -> base class edges from hierarchy descriptors
  data/rtti/vtable_slots.csv  (class, vtable, slot, target VA)

Layouts (MSVC, 32-bit absolute pointers):
  TypeDescriptor        +0 pVFTable  +4 spare  +8 char name[]
  CompleteObjectLocator +0 sig(0) +4 offset +8 cdOffset +12 pTypeDescriptor +16 pCHD
  ClassHierarchyDesc    +0 sig +4 attributes +8 numBaseClasses +12 pBaseClassArray
  BaseClassDescriptor   +0 pTypeDescriptor +4 numContainedBases +8 mdisp +12 pdisp
                        +16 vdisp +20 attributes
"""

from __future__ import annotations

import csv
import re
import struct
import sys
from collections import defaultdict
from pathlib import Path

from pcu_pe import REPO_ROOT, Image, demangle_type_descriptor, fmt_va, verify_target

OUT = REPO_ROOT / "data" / "rtti"
NAME_RE = re.compile(rb"\.\?A[VU][A-Za-z0-9_@?$]+@@\0")


def main(argv: list[str]) -> int:
    target = Path(argv[1])
    verify_target(target)
    img = Image(target)
    d = img.data
    OUT.mkdir(parents=True, exist_ok=True)

    # 1. Type descriptors: name string at TD+8; TD+0 points at type_info's vftable.
    tds: dict[int, dict] = {}
    vft_votes: dict[int, int] = defaultdict(int)
    for m in NAME_RE.finditer(d):
        name_va = img.va_of(m.start())
        if name_va is None:
            continue
        td = name_va - 8
        vft, spare = img.u32(td), img.u32(td + 4)
        if vft is None or spare != 0:
            continue
        raw = m.group()[:-1].decode("latin-1")
        tds[td] = {"raw": raw, "vft": vft}
        vft_votes[vft] += 1
    type_info_vft = max(vft_votes, key=vft_votes.get)
    tds = {k: v for k, v in tds.items() if v["vft"] == type_info_vft}

    # 2. Complete object locators: scan readable data for sig==0 and pTD in tds.
    cols: dict[int, dict] = {}
    for sec_name in (".rdata", ".data"):
        s = img.section(sec_name)
        end = s.raw + min(s.vsize, s.rsize) - 20
        for o in range(s.raw, end, 4):
            sig, offset, cd, ptd, pchd = struct.unpack_from("<IIIII", d, o)
            if sig != 0 or ptd not in tds:
                continue
            if img.section_of(pchd) is None or offset > 0x10000:
                continue
            cols[s.va + (o - s.raw)] = {"offset": offset, "cd": cd, "td": ptd, "chd": pchd}

    # 3. Vtables: a dword equal to a COL address, followed by code pointers.
    col_refs: dict[int, int] = {}
    for sec_name in (".rdata", ".data"):
        s = img.section(sec_name)
        end = s.raw + min(s.vsize, s.rsize) - 8
        for o in range(s.raw, end, 4):
            v = struct.unpack_from("<I", d, o)[0]
            if v in cols:
                first = struct.unpack_from("<I", d, o + 4)[0]
                if img.is_code(first):
                    col_refs[s.va + (o - s.raw) + 4] = v
    vtable_starts = set(col_refs)

    vtables = []
    slots = []
    for vt in sorted(col_refs):
        col = cols[col_refs[vt]]
        n = 0
        while True:
            va = vt + 4 * n
            if n and (va in vtable_starts or (va + 4) in vtable_starts and img.u32(va) in cols):
                break
            t = img.u32(va)
            if t is None or not img.is_code(t):
                break
            slots.append((tds[col["td"]]["raw"], vt, n, t))
            n += 1
        vtables.append(
            {
                "class": demangle_type_descriptor(tds[col["td"]]["raw"]),
                "type_descriptor": fmt_va(col["td"]),
                "col": fmt_va(col_refs[vt]),
                "vtable": fmt_va(vt),
                "subobject_offset": col["offset"],
                "slot_count": n,
            }
        )

    # 4. Hierarchies.
    bases = []
    base_count: dict[int, int] = {}
    seen_chd = set()
    for col in cols.values():
        chd = col["chd"]
        if (col["td"], chd) in seen_chd:
            continue
        seen_chd.add((col["td"], chd))
        num, arr = img.u32(chd + 8), img.u32(chd + 12)
        if num is None or arr is None or num > 512:
            continue
        base_count[col["td"]] = num - 1
        for i in range(1, num):  # entry 0 is the class itself
            bcd = img.u32(arr + 4 * i)
            if bcd is None:
                continue
            btd = img.u32(bcd)
            if btd not in tds:
                continue
            mdisp = struct.unpack("<i", struct.pack("<I", img.u32(bcd + 8) or 0))[0]
            pdisp = struct.unpack("<i", struct.pack("<I", img.u32(bcd + 12) or 0))[0]
            bases.append(
                {
                    "class": demangle_type_descriptor(tds[col["td"]]["raw"]),
                    "base": demangle_type_descriptor(tds[btd]["raw"]),
                    "order": i,
                    "mdisp": mdisp,
                    "pdisp": pdisp,
                    "virtual": pdisp != -1,
                }
            )

    vt_by_td: dict[int, list] = defaultdict(list)
    for v in vtables:
        vt_by_td[int(v["type_descriptor"], 16)].append(v)

    classes = []
    for td, info in sorted(tds.items()):
        vts = vt_by_td.get(td, [])
        primary = next((v for v in vts if v["subobject_offset"] == 0), None)
        classes.append(
            {
                "class": demangle_type_descriptor(info["raw"]),
                "decorated": info["raw"],
                "type_descriptor": fmt_va(td),
                "kind": "struct" if info["raw"].startswith(".?AU") else "class",
                "polymorphic": bool(vts),
                "vtable_count": len(vts),
                "primary_vtable": primary["vtable"] if primary else "",
                "primary_slots": primary["slot_count"] if primary else "",
                "base_count": base_count.get(td, ""),
            }
        )

    def dump(name: str, rows: list[dict]) -> None:
        with (OUT / name).open("w", newline="", encoding="utf-8") as f:
            w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
            w.writeheader()
            w.writerows(rows)

    dump("classes.csv", classes)
    dump("vtables.csv", vtables)
    dump("bases.csv", bases)
    dump(
        "vtable_slots.csv",
        [
            {"class": demangle_type_descriptor(r), "vtable": fmt_va(vt), "slot": i, "target": fmt_va(t)}
            for r, vt, i, t in slots
        ],
    )
    print(
        f"type_info_vftable={fmt_va(type_info_vft)} type_descriptors={len(tds)} "
        f"cols={len(cols)} vtables={len(vtables)} slots={len(slots)} base_edges={len(bases)}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
