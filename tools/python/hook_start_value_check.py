"""Compare the stored start value of every bound variable with the original file.

usage: hook_start_value_check.py <original exe> <rebuilt dll> <rebuilt map> [binding table ...]

Reports three kinds:
  DIFF     both files store a value and the values differ
  RUNTIME  our file stores a value, the original sets the variable at startup (a lead only)
  CONST    our variable is a stored constant, but the bound address is only set at startup:
           the binding is almost certainly wrong
"""
import collections
import re
import struct
import sys

import pefile

SIZES = {'M': 4, 'H': 4, 'I': 4, 'J': 4, 'K': 4, 'N': 8, '_N': 1, 'E': 1, 'D': 1, 'G': 2, 'F': 2}


def main():
    exe = pefile.PE(sys.argv[1], fast_load=True)
    dll = pefile.PE(sys.argv[2], fast_load=True)
    tables = sys.argv[4:] or ['data/recomp/global_map.tsv', 'data/recomp/global_manual.tsv']
    exe_image, dll_image = exe.get_memory_mapped_image(), dll.get_memory_mapped_image()
    exe_base, dll_base = exe.OPTIONAL_HEADER.ImageBase, dll.OPTIONAL_HEADER.ImageBase
    # a section keeps only the part of its memory that the file stores; the rest starts as zero
    stored = [(s.VirtualAddress, s.VirtualAddress + s.SizeOfRawData) for s in exe.sections]
    readonly = [(s.VirtualAddress, s.VirtualAddress + s.Misc_VirtualSize) for s in dll.sections
                if s.Name.startswith(b'.rdata')]

    ours = {}
    for line in open(sys.argv[3], errors='replace'):
        m = re.match(r' 000[2-9]:[0-9a-f]{8}\s+(\S+)\s+([0-9a-f]{8}) ', line)
        if m:
            ours.setdefault(m[1], int(m[2], 16) - dll_base)

    bound = {}
    for table in tables:  # a later table wins
        for line in open(table, encoding='utf-8'):
            part = line.rstrip('\n').split('\t')
            if len(part) > 1 and part[1].startswith('0x'):
                bound[part[0]] = int(part[1], 16) - exe_base

    kinds = collections.Counter()
    for symbol, there in sorted(bound.items(), key=lambda x: x[1]):
        m = re.search(r'@@?[0-4](M|N|H|I|J|K|_N|E|G|F|D)([AB])$', symbol)
        here = ours.get(symbol)
        if not m or here is None:
            continue
        size = SIZES[m[1]]
        mine, other = bytes(dll_image[here:here + size]), bytes(exe_image[there:there + size])
        in_file = any(a <= there < b for a, b in stored)
        if not in_file and m[2] == 'B' and any(a <= here < b for a, b in readonly):
            kind = 'CONST'
        elif mine == other:
            continue
        else:
            kind = 'DIFF' if in_file else 'RUNTIME'
        kinds[kind] += 1
        show = '<' + {'M': 'f', 'N': 'd'}.get(m[1], {1: 'B', 2: 'H', 4: 'I'}.get(size, 'I'))
        print(f'{kind}\t0x{there + exe_base:08X}\t{struct.unpack(show, mine)[0]:.6g}\t{struct.unpack(show, other)[0]:.6g}\t{symbol}')
    print(len(bound), 'bound variables', dict(kinds), file=sys.stderr)


main()
