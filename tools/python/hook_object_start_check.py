"""Find bound objects that do not start where the original's startup code sets an object up.

usage: hook_object_start_check.py <original exe> [binding table ...]

Strings, maps and other objects with a constructor are set up by a small startup function, which
takes the object's address, and are released by another one. A bound address that no startup function
mentions, a few bytes away from one that is mentioned, points into the middle of an object.
"""
import bisect
import csv
import re
import sys

import capstone
import pefile

exe = pefile.PE(sys.argv[1], fast_load=True)
base = exe.OPTIONAL_HEADER.ImageBase
image = exe.get_memory_mapped_image()
tables = sys.argv[2:] or ['data/recomp/global_map.tsv', 'data/recomp/global_manual.tsv']
rows = sorted((int(r['va'], 16), r['name']) for r in csv.DictReader(open('symbols/functions.csv', encoding='utf-8')))
starts = [a for a, _ in rows]
data = [s for s in exe.sections if s.Name.startswith(b'.data')][0]
low, high = base + data.VirtualAddress, base + data.VirtualAddress + data.Misc_VirtualSize
engine = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
engine.detail = True

taken, stored = {}, {}
for i, (a, name) in enumerate(rows):
    if not re.search(r'_static_(init|dtor)', name):
        continue
    end = rows[i + 1][0] if i + 1 < len(rows) else a + 256
    for ins in engine.disasm(bytes(image[a - base:min(end, a + 6000) - base]), a):
        for op in ins.operands:
            if op.type == capstone.x86.X86_OP_IMM and low <= op.imm & 0xFFFFFFFF < high:
                taken.setdefault(op.imm & 0xFFFFFFFF, a)
            elif op.type == capstone.x86.X86_OP_MEM and not op.mem.base and low <= op.mem.disp & 0xFFFFFFFF < high:
                stored.setdefault(op.mem.disp & 0xFFFFFFFF, a)
bound = {}
for table in tables:
    for line in open(table, encoding='utf-8'):
        part = line.rstrip('\n').split('\t')
        if len(part) > 1 and part[1].startswith('0x'):
            bound[part[0]] = int(part[1], 16), part[-1]
known = sorted(taken)
used = {a for a, _ in bound.values()}
checked = found = 0
for symbol, (a, evidence) in sorted(bound.items(), key=lambda x: x[1][0]):
    if not re.search(r'@@?[0-4](V|U)', symbol) or a < low:
        continue
    checked += 1
    if a in taken or a in stored:
        continue
    k = bisect.bisect_right(known, a) - 1
    near = [x for x in known[max(k, 0):k + 2] if abs(x - a) <= 8]
    if near:
        found += 1
        note = 'free' if all(x not in used for x in near) else 'in use'
        print(f'0x{a:08X}\t{",".join("0x%08X" % x for x in near)}\t{note}\t{symbol}\t{evidence[:70]}')
print(checked, 'objects checked,', found, 'start beside a startup address', file=sys.stderr)
