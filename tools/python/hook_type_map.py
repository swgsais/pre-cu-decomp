#!/usr/bin/env python3
"""Map the type descriptors (`??_R0...`) of our library to the original's.

usage: hook_type_map.py <original-exe> <libsyms.txt> <out.tsv>   (run from the repository root)

A type descriptor holds its own decorated name (`.?AVFoo@@`, `.PAV?$Bar@H@@`), so the two sides
are matched by that text. It matters because MessageDispatch::TransceiverBase keys its receivers
by the pointer that typeid(...).name() returns: with two descriptors for one type, a receiver
connected by our code never hears a message that original code emits.

The original spells the wide character type `unsigned short` (G), our library `char16_t` (_S).
The namespace `_STL` begins with the same two letters and must stay as it is.
"""
import re, struct, sys
import pefile

EXE, SYMS, OUT = sys.argv[1:4]
pe = pefile.PE(EXE, fast_load=True)
base = pe.OPTIONAL_HEADER.ImageBase
found = {}
for s in pe.sections:
    if s.Characteristics & 0x20:
        continue
    d = s.get_data()
    for m in re.finditer(rb'\.(?=[?PQA])[ -~]+\0', d):
        at = m.start() - 8
        if at >= 0 and at % 4 == 0 and struct.unpack_from('<I', d, at + 4)[0] == 0:
            found.setdefault(m[0][:-1].decode(), set()).add(
                (base + s.VirtualAddress + at, struct.unpack_from('<I', d, at)[0]))
# every descriptor starts with the address of type_info's vtable
votes = {}
for v in found.values():
    for _, vt in v:
        votes[vt] = votes.get(vt, 0) + 1
vtable = max(votes, key=votes.get)
desc = {n: [a for a, vt in v if vt == vtable] for n, v in found.items()}
syms = sorted({x for l in open(SYMS) for x in re.findall(r'\?\?_R0\S+@8(?!\S)', l)})
rows, absent, repeated = [], 0, 0
for s in syms:
    a = desc.get('.' + re.sub('_S(?!TL@)', 'G', s[5:-2])) or desc.get('.' + s[5:-2])
    if not a:
        absent += 1
    elif len(a) > 1:
        repeated += 1
    else:
        rows.append((s, a[0]))
with open(OUT, 'w', newline='\n') as f:
    f.write('symbol\tva\tevidence\n')
    for s, a in rows:
        f.write('%s\t0x%08X\ttype descriptor with the same name text\n' % (s, a))
print('type descriptors: ours', len(syms), 'original', sum(map(bool, desc.values())), 'mapped', len(rows), 'absent', absent, 'repeated', repeated)
