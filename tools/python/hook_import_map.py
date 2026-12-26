#!/usr/bin/env python3
"""List the original executable's imports by name with the address of their import table slot.

usage: hook_import_map.py <original-exe> <out.tsv>

gen_hooks.py uses the list for calls into libraries the original imports (dpvs.dll, mss32.dll):
a rebuilt function that calls such a symbol gets a stub that jumps through the original's slot,
so both run the same loaded library. The executable has a fixed base, so the slot address is
constant. Rows are observed in the import directory.
"""
import sys
import pefile


def main():
    exe, out = sys.argv[1:3]
    pe = pefile.PE(exe)
    rows = []
    for e in pe.DIRECTORY_ENTRY_IMPORT:
        for i in e.imports:
            if i.name:
                rows.append((i.name.decode('latin1'), i.address, e.dll.decode('latin1')))
    with open(out, 'w', newline='\n', encoding='utf-8') as f:
        f.write('symbol\tslot_va\tlibrary\n')
        for name, va, dll in sorted(rows):
            f.write('%s\t0x%08X\t%s\n' % (name, va, dll))
    print('imports by name', len(rows))


if __name__ == '__main__':
    main()
