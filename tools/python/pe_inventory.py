"""Emit PE layout, imports and exports of the locked target as committed data.

Usage: python tools/python/pe_inventory.py <target.exe>
Writes: data/target/pe.json, data/target/imports.csv, data/target/exports.csv
"""

from __future__ import annotations

import csv
import json
import sys
from pathlib import Path

import pefile

from pcu_pe import REPO_ROOT, Image, UNDNAME_NAME_ONLY, fmt_va, undecorate, verify_target

OUT = REPO_ROOT / "data" / "target"


def main(argv: list[str]) -> int:
    target = Path(argv[1])
    digest = verify_target(target)
    img = Image(target)
    pe = img.pe
    pe.parse_data_directories(
        directories=[
            pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"],
            pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_EXPORT"],
            pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_DEBUG"],
        ]
    )
    OUT.mkdir(parents=True, exist_ok=True)

    imports = []
    for entry in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []):
        dll = entry.dll.decode("ascii", "replace")
        for imp in entry.imports:
            imports.append(
                {
                    "dll": dll,
                    "name": imp.name.decode("ascii", "replace") if imp.name else "",
                    "ordinal": imp.ordinal if imp.import_by_ordinal else "",
                    "iat_va": fmt_va(imp.address),
                }
            )
    with (OUT / "imports.csv").open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=["dll", "name", "ordinal", "iat_va"])
        w.writeheader()
        w.writerows(imports)

    exports = []
    exp = getattr(pe, "DIRECTORY_ENTRY_EXPORT", None)
    if exp:
        for sym in exp.symbols:
            raw = sym.name.decode("latin-1") if sym.name else ""
            exports.append(
                {
                    "va": fmt_va(img.base + sym.address),
                    "ordinal": sym.ordinal,
                    "decorated": raw,
                    "undecorated": undecorate(raw) if raw else "",
                    "qualified_name": undecorate(raw, UNDNAME_NAME_ONLY) if raw else "",
                    "section": (img.section_of(img.base + sym.address) or type("S", (), {"name": ""})).name,
                }
            )
    exports.sort(key=lambda r: r["va"])
    with (OUT / "exports.csv").open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(
            f, fieldnames=["va", "ordinal", "decorated", "undecorated", "qualified_name", "section"]
        )
        w.writeheader()
        w.writerows(exports)

    summary = {
        "schemaVersion": 1,
        "sha256": digest,
        "imageBase": fmt_va(img.base),
        "entryPoint": fmt_va(img.base + pe.OPTIONAL_HEADER.AddressOfEntryPoint),
        "timestamp": pe.FILE_HEADER.TimeDateStamp,
        "characteristics": hex(pe.FILE_HEADER.Characteristics),
        "linker": f"{pe.OPTIONAL_HEADER.MajorLinkerVersion}.{pe.OPTIONAL_HEADER.MinorLinkerVersion:02d}",
        "sections": [
            {"name": s.name, "va": fmt_va(s.va), "vsize": hex(s.vsize), "raw": hex(s.raw), "rsize": hex(s.rsize)}
            for s in img.sections
        ],
        "importDlls": sorted({i["dll"] for i in imports}, key=str.lower),
        "importCount": len(imports),
        "exportCount": len(exports),
    }
    (OUT / "pe.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    print(f"imports={len(imports)} exports={len(exports)} dlls={len(summary['importDlls'])}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
