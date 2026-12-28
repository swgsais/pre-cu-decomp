#!/usr/bin/env python3
"""Map the type descriptors (`??_R0...`) of our library to the original's.

usage: hook_type_map.py <original-exe> <libsyms.txt> <out.tsv> [<link map>]   (run from the repository root)

A type descriptor holds its own decorated name (`.?AVFoo@@`, `.PAV?$Bar@H@@`), so the two sides
are matched by that text. It matters because MessageDispatch::TransceiverBase keys its receivers
by the pointer that typeid(...).name() returns: with two descriptors for one type, a receiver
connected by our code never hears a message that original code emits.

The original spells the wide character type `unsigned short` (G), our library `char16_t` (_S).
The namespace `_STL` begins with the same two letters and must stay as it is.

An unnamed namespace is `?A0x<hash>` in ours and `?%<source path><number>` in the original. Without a
shared descriptor, dynamic_cast gives null for an object that original code made. Our names are private
to their object file, so they come from the link map. They are matched by the rest of the name, and by
the source file where several files use the same name.
"""
import re, struct, sys
import pefile

EXE, SYMS, OUT = sys.argv[1:4]
MAP = sys.argv[4] if len(sys.argv) > 4 else None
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


def plain(name):
    return re.sub(r'\?(A0x[0-9a-f]{8}|%[^@]*)(?=@)', '?A', name)


unnamed, private = {}, {}
for n, a in desc.items():
    if '?%' in n:
        source = re.search(r'([\w]+)\.cpp\d*@', n)
        unnamed.setdefault(plain(n), []).extend((x, source and source[1].lower()) for x in a)
for l in open(MAP, errors='replace') if MAP else ():
    m = re.match(r' 000[2-9]:[0-9a-f]{8}\s+(\?\?_R0\S*\?A0x\S+)\s+[0-9a-f]{8}\s.*?([\w.]+)\.obj\s*$', l)
    if m:
        k = '.' + re.sub('_S(?!TL@)', 'G', plain(m[1][5:-2]))
        private.setdefault(k, {})[m[1]] = m[2].lower()
done = {s for s, _ in rows}
paired = left = 0
for k, names in private.items():
    for s, file in names.items():
        a = unnamed.get(k, [])
        by_file = [x for x, f in a if f == file]
        if len(by_file) != 1 and len(a) == 1 and len(names) == 1:
            by_file = [a[0][0]]
        if len(by_file) == 1 and s not in done:
            rows.append((s, by_file[0]))
            paired += 1
        else:
            left += 1
with open(OUT, 'w', newline='\n') as f:
    f.write('symbol\tva\tevidence\n')
    for s, a in rows:
        f.write('%s\t0x%08X\ttype descriptor with the same name text\n' % (s, a))
print('type descriptors: ours', len(syms), 'original', sum(map(bool, desc.values())), 'mapped', len(rows), 'absent', absent, 'repeated', repeated,
      'unnamed namespace', paired, 'left', left)
