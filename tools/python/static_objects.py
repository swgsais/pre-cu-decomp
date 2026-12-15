"""Build the table of statically constructed global objects.

Usage:
  python tools/python/static_objects.py <target.exe> <static-init-functions.tsv> <static-init-strings.tsv>

For every CRT dynamic-initializer entry (tools/ghidra/CreateStaticInitFunctions.java)
that registers a destructor, the atexit stub pushes a thunk
`mov ecx, <object> ; jmp <destructor>`. That gives the object's address and,
through the destructor, its class. The string literals its initializer body
uses come from tools/python/static_init_strings.py.

Writes data/target/static_objects.csv:
  index        position in the CRT initializer table (link order)
  stub         table entry
  object       address of the global object
  destructor   function that destroys it
  class        registry name of the destructor's class, or a reviewed role
  strings      string literals the initializer uses, `|`-separated, code order
"""

from __future__ import annotations

import csv
import json
import struct
import sys
from collections import Counter
from pathlib import Path

import pefile

from pcu_pe import REPO_ROOT, verify_target

import symbols as registry

NOISE = {"basic_string", "vector", "deque", "map", "set"}
ROLE_CLASS = {
    "string_base_dtor": "_STL::basic_string<char>",
    "wstring_base_dtor": "_STL::basic_string<unsigned short>",
}


def class_of_dtor(name: str) -> str:
    if not name:
        return ""
    if name.startswith("pc_"):
        role = name.split("_", 2)[2].rsplit("_", 1)[0]
        return ROLE_CLASS.get(role, f"({role})")
    i = name.rfind("::~")
    return name[:i] if i > 0 else f"({name})"


def main(argv: list[str]) -> int:
    if len(argv) < 4:
        print(__doc__)
        return 2
    verify_target(Path(argv[1]))
    pe = pefile.PE(argv[1], fast_load=True)
    base = pe.OPTIONAL_HEADER.ImageBase
    reg = registry.load()
    strings = {}
    with open(argv[3], encoding="utf-8") as f:
        for r in csv.DictReader(f, delimiter="\t"):
            if r["strings"]:
                strings[r["index"]] = [s for s in json.loads(r["strings"]) if s not in NOISE]
    rows = []
    with open(argv[2], encoding="utf-8") as f:
        for r in csv.DictReader(f, delimiter="\t"):
            if not r["dtor"]:
                continue
            va = int(r["dtor"], 16)
            b = pe.get_data(va - base, 10)
            if b[0] != 0xB9 or b[5] not in (0xE8, 0xE9):
                continue
            obj = struct.unpack("<I", b[1:5])[0]
            dtor = (va + 10 + struct.unpack("<i", b[6:10])[0]) & 0xFFFFFFFF
            name = reg.get(f"0x{dtor:08X}", {}).get("name", "")
            rows.append({"index": r["index"], "stub": r["stub"], "object": f"0x{obj:08X}",
                         "destructor": f"0x{dtor:08X}", "class": class_of_dtor(name),
                         "strings": "|".join(strings.get(r["index"], []))})
    out = REPO_ROOT / "data/target/static_objects.csv"
    with out.open("w", encoding="utf-8", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0]), lineterminator="\n")
        w.writeheader()
        w.writerows(rows)
    by = Counter(r["class"] or "(unidentified)" for r in rows)
    print(f"objects={len(rows)} classes={len(by)} with strings={sum(1 for r in rows if r['strings'])}")
    for k, n in by.most_common(8):
        print(f"  {n:6d} {k}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
