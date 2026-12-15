"""List code-section byte runs that no function covers.

Usage:
  python tools/python/code_coverage.py <target.exe> <function-inventory.tsv> <out.tsv> [minNonPadding]

Marks every byte inside a function body (entry + size from the inventory of
tools/ghidra/ExportFunctionInventory.java) and writes the runs in `.text`
outside all bodies that contain at least `minNonPadding` (default 1) bytes
other than 0x90, 0xCC and 0x00. Columns: va, length, non_padding. Input for
tools/ghidra/TriageUncoveredRuns.java. Output goes to the vault.
"""

from __future__ import annotations

import csv
import sys
from pathlib import Path

import pefile

from pcu_pe import verify_target


def main(argv: list[str]) -> int:
    if len(argv) < 4:
        print(__doc__)
        return 2
    verify_target(Path(argv[1]))
    min_np = int(argv[4]) if len(argv) > 4 else 1
    pe = pefile.PE(argv[1], fast_load=True)
    text = next(s for s in pe.sections if s.Name.startswith(b".text"))
    base = pe.OPTIONAL_HEADER.ImageBase + text.VirtualAddress
    data = text.get_data()
    n = text.Misc_VirtualSize
    cov = bytearray(n)
    with open(argv[2], encoding="utf-8") as f:
        for r in csv.DictReader(f, delimiter="\t"):
            a = int(r["entry"], 16) - base
            s = int(r["size"])
            if 0 <= a < n:
                cov[a:a + s] = b"\x01" * min(s, n - a)
    runs = []
    i = 0
    while i < n:
        if cov[i]:
            i += 1
            continue
        j = i
        while j < n and not cov[j]:
            j += 1
        body = data[i:j].strip(b"\x90\xcc\x00")
        if len(body) >= min_np:
            runs.append((base + i, j - i, len(body)))
        i = j
    with open(argv[3], "w", encoding="utf-8") as f:
        f.write("va\tlength\tnon_padding\n")
        for a, ln, b in runs:
            f.write(f"0x{a:08X}\t{ln}\t{b}\n")
    print(f"covered={100 * sum(cov) / n:.1f}% runs={len(runs)} non-padding bytes={sum(r[2] for r in runs)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
