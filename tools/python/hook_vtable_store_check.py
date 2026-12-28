#!/usr/bin/env python3
"""Do an original function and its replacement mention the same vtables?

A constructor or destructor stores the vtable of its class, so a pair that joins two classes, or a
constructor with a destructor of another class, shows up here without running anything.

usage: hook_vtable_store_check.py <target.exe> <swgrecomp.dll> <swgrecomp.map> <pairs.txt> <out.tsv>
"""
import bisect, collections, csv, re, struct, sys
import capstone, pefile

exe, dll = pefile.PE(sys.argv[1], fast_load=True), pefile.PE(sys.argv[2])
eb, db = exe.OPTIONAL_HEADER.ImageBase, dll.OPTIONAL_HEADER.ImageBase
at, starts, names = {}, set(), {}
for line in open(sys.argv[3], encoding='latin1'):
    m = re.match(r'\s*([0-9a-f]{4}):[0-9a-f]{8}\s+(\S+)\s+([0-9a-f]{8})\s', line)
    if m:
        at[m[2]] = int(m[3], 16)
        if m[1] == '0001': starts.add(int(m[3], 16))
        if m[2].startswith('??_7'): names[int(m[3], 16)] = m[2]
starts = sorted(starts)
vt = {}
for f in ('vtable_map', 'vtable_anon', 'vtable_manual'):
    for l in open('data/recomp/%s.tsv' % f, encoding='utf-8'):
        p = l.rstrip('\n').split('\t')
        if len(p) > 1 and p[1].startswith('0x'): vt.setdefault(p[0], int(p[1], 16))
mapped = set(vt.values())
rel = sorted(e.rva + db for b in dll.DIRECTORY_ENTRY_BASERELOC for e in b.entries if e.type == 3)
size = {int(r['va'], 16): int(r['size']) for r in csv.DictReader(open('data/target/functions.csv', encoding='utf-8'))}
reg = {int(r['va'], 16): r['name'] for r in csv.DictReader(open('symbols/functions.csv', encoding='utf-8'))}
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32); md.detail = True
rows, n = [], 0
for line in open(sys.argv[4]):
    va, sym = line.split()[:2]; va = int(va, 16)
    if va not in size or sym not in at: continue
    a = at[sym]; i = bisect.bisect_right(starts, a); end = starts[i] if i < len(starts) else a + 4096
    ours = set()
    for r in rel[bisect.bisect_left(rel, a):bisect.bisect_left(rel, end)]:
        v = struct.unpack('<I', dll.get_data(r - db, 4))[0]
        if v in names: ours.add(vt.get(names[v], names[v]))
    theirs = set()
    for ins in md.disasm(exe.get_data(va - eb, size[va]), va):
        for o in ins.operands:
            if o.type == capstone.x86.X86_OP_IMM and (o.imm & 0xffffffff) in mapped: theirs.add(o.imm & 0xffffffff)
    n += 1
    ours_known = {x for x in ours if isinstance(x, int)}
    if theirs and ours_known and not (theirs & ours_known): k = 'other'
    elif theirs and not ours: k = 'target-only'
    elif ours_known and not theirs: k = 'ours-only'
    else: continue
    back = {v: s for s, v in vt.items()}
    s = lambda q: ' '.join(sorted(back.get(x, x) if isinstance(x, int) else x for x in q))
    rows.append((k, '0x%08X' % va, reg.get(va, '?'), s(theirs), s(ours)))
with open(sys.argv[5], 'w', encoding='utf-8', newline='\n') as f:
    f.write('verdict\tva\tname\ttarget\tours\n'); f.writelines('\t'.join(r) + '\n' for r in rows)
print('compared', n, dict(collections.Counter(r[0] for r in rows)))
