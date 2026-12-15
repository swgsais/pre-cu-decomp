"""List the string literals each CRT static-initializer body refers to.

Usage:
  python tools/python/static_init_strings.py <target.exe> <static-init-functions.tsv> <out.tsv>

The initializer functions are created by CreateStaticInitFunctions.java without
auto-analysis, so Ghidra has no string references for them. This reads the
bytes of each initializer body directly: every 4-byte immediate that points
at a NUL-terminated printable string of 3+ characters in `.rdata` or `.data`
is recorded, in code order.

Output columns: index, stub, init, strings (JSON list, code order). The output
uses the same string spelling as ExportFunctionStrings.java and goes to the
vault.
"""

from __future__ import annotations

import csv
import json
import struct
import sys
from pathlib import Path

from pcu_pe import REPO_ROOT, verify_target

import pefile

PRINTABLE = set(range(0x20, 0x7F)) | {9, 10, 13}


def main(argv: list[str]) -> int:
    if len(argv) < 4:
        print(__doc__)
        return 2
    verify_target(Path(argv[1]))
    pe = pefile.PE(argv[1], fast_load=True)
    base = pe.OPTIONAL_HEADER.ImageBase
    secs = {}
    for s in pe.sections:
        name = s.Name.rstrip(b"\0").decode()
        secs[name] = (base + s.VirtualAddress, s.get_data())
    text_va, text = secs[".text"]
    data_ranges = [(va, d) for n, (va, d) in secs.items() if n in (".rdata", ".data")]

    def string_at(va: int) -> str | None:
        for sva, d in data_ranges:
            off = va - sva
            if 0 <= off < len(d):
                end = d.find(b"\0", off, off + 512)
                if end < 0 or end - off < 3:
                    return None
                raw = d[off:end]
                if all(b in PRINTABLE for b in raw):
                    return raw.decode("latin-1")
                return None
        return None

    with open(REPO_ROOT / "data/target/functions.csv", encoding="utf-8") as f:
        size = {int(r["va"], 16): int(r["size"]) for r in csv.DictReader(f)}
    lo = min(v for v, _ in data_ranges)
    hi = max(v + len(d) for v, d in data_ranges)
    rows = with_str = 0
    with open(argv[2], encoding="utf-8") as f, open(argv[3], "w", encoding="utf-8", newline="") as o:
        w = csv.writer(o, delimiter="\t", lineterminator="\n")
        w.writerow(["index", "stub", "init", "strings"])
        for r in csv.DictReader(f, delimiter="\t"):
            body = int(r["init"] or r["stub"], 16)
            n = size.get(body, 0)
            if not n or n > 4096:
                continue
            code = text[body - text_va: body - text_va + n]
            found: list[str] = []
            for i in range(len(code) - 3):
                v = struct.unpack_from("<I", code, i)[0]
                if lo <= v < hi:
                    s = string_at(v)
                    if s is not None and s not in found:
                        found.append(s)
            rows += 1
            with_str += bool(found)
            w.writerow([r["index"], r["stub"], f"0x{body:08X}", json.dumps(found, ensure_ascii=True) if found else ""])
    print(f"initializers={rows} with strings={with_str}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
