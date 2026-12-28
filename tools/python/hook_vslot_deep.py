#!/usr/bin/env python3
"""Virtual calls that only one side makes, with helpers taken into account.

hook_vslot_check.py compares two function bodies, so a helper that one compiler expands and the
other calls shows up as a difference. Here each side also gets the virtual calls of the helpers that
only that side calls: helpers without a counterpart, and helpers the other side does not call (it has
expanded them). What is still on one side only is a lead for a missing or an extra step.

usage: hook_vslot_deep.py <target.exe> <swgrecomp.dll> <swgrecomp.map> <pairs.txt> <out.tsv>
"""
import bisect, collections, csv, importlib.util, os, re, struct, sys

import capstone
import pefile
from capstone import x86 as X

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location('hv', os.path.join(HERE, 'hook_vslot_check.py'))
hv = importlib.util.module_from_spec(spec); spec.loader.exec_module(hv)
exe, dll = pefile.PE(sys.argv[1], fast_load=True), pefile.PE(sys.argv[2], fast_load=True)
eb, db = exe.OPTIONAL_HEADER.ImageBase, dll.OPTIONAL_HEADER.ImageBase
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32); md.detail = True
addr, first = {}, collections.defaultdict(list)
for line in open(sys.argv[3], encoding='latin1'):
    m = re.match(r'\s*([0-9a-f]{4}):[0-9a-f]{8}\s+(\S+)\s+([0-9a-f]{8})\s', line)
    if m and m[1] == '0001':
        addr[m[2]] = int(m[3], 16); first[int(m[3], 16)].append(m[2])
starts = sorted(first)
size = {int(r['va'], 16): int(r['size']) for r in csv.DictReader(open('data/target/functions.csv', encoding='utf-8'))}
name = {int(r['va'], 16): r['name'] for r in csv.DictReader(open('symbols/functions.csv', encoding='utf-8'))}
to_our, to_org = {}, collections.defaultdict(set)
for line in open(sys.argv[4]):
    va, sym = line.split()[:2]
    if sym in addr:
        to_our[int(va, 16)] = addr[sym]; to_org[addr[sym]].add(int(va, 16))


def spilled(code, va):
    """slots of calls through a stack copy of the method address (mov eax,[eax+10h]; mov [ebp-4],eax; call [ebp-4])"""
    out, reg, mem = [], {}, {}
    for ins in md.disasm(code, va):
        if ins.id == X.X86_INS_INT3:
            break
        o = ins.operands
        if ins.id == X.X86_INS_CALL and o[0].type == X.X86_OP_MEM and o[0].mem.base in (X.X86_REG_EBP, X.X86_REG_ESP):
            k = (o[0].mem.base, o[0].mem.disp)
            # the distance to esp moves with every push, so there any saved address counts
            out += [mem[k]] if k in mem and k[0] == X.X86_REG_EBP else [d for (b, _), d in mem.items() if b == k[0]]
        if ins.id == X.X86_INS_MOV and o[0].type == X.X86_OP_MEM and o[1].type == X.X86_OP_REG and o[1].reg in reg:
            mem[(o[0].mem.base, o[0].mem.disp)] = reg[o[1].reg]
            continue
        load = (ins.id == X.X86_INS_MOV and o[0].type == X.X86_OP_REG and o[1].type == X.X86_OP_MEM
                and o[1].mem.base and not o[1].mem.index)
        for r in ins.regs_access()[1]:
            reg.pop(r, None)
        if load:
            reg[o[0].reg] = o[1].mem.disp
    return out


def body(pe, base, va, n):
    code = pe.get_data(va - base, n)
    calls = []
    for ins in md.disasm(code, va):
        if ins.id == X.X86_INS_INT3 and pe is dll:
            break
        if ins.id in (X.X86_INS_CALL, X.X86_INS_JMP) and ins.operands[0].type == X.X86_OP_IMM:
            t = ins.operands[0].imm & 0xffffffff
            if not va <= t < va + n:
                calls.append(t)
    return [d for d in hv.slot_calls(md, code, va) + (spilled(code, va) if pe is dll else []) if d >= 0], calls


O, T = {}, {}


def ours(a):
    if a not in O:
        i = bisect.bisect_right(starts, a)
        O[a] = body(dll, db, a, min((starts[i] if i < len(starts) else a + 4096) - a, 65536))
    return O[a]


def orig(v):
    if v not in T:
        T[v] = body(exe, eb, v, size[v]) if v in size else ([], [])
    return T[v]


def deep(f, get, skip, depth=4):
    """virtual calls of f and of the helpers skip() does not stop at"""
    out, seen, todo = collections.Counter(), {f}, [(f, 0)]
    while todo:
        x, d = todo.pop()
        s, c = get(x)
        out.update(s)
        if d < depth:
            for y in c:
                if y not in seen and not skip(y):
                    seen.add(y); todo.append((y, d + 1))
    return out


rows = []
for v, a in to_our.items():
    if v not in size:
        continue
    ts, tc = orig(v); os_, oc = ours(a)
    if set(ts) == set(os_):
        continue
    called_t = set(tc)
    called_o = set().union(*[to_org.get(y, set()) for y in oc]) if oc else set()
    dt = deep(v, orig, lambda y: y in called_o)
    do = deep(a, ours, lambda y: bool(to_org.get(y, set()) & called_t))
    t1 = sorted(s for s in set(ts) if s not in do)
    o1 = sorted(s for s in set(os_) if s not in dt)
    # a helper that both sides call may still be expanded once more on one side
    near_t = set().union(*[orig(y)[0] for y in called_t]) if called_t else set()
    near_o = set().union(*[ours(y)[0] for y in oc]) if oc else set()
    for y in oc:
        near_o.update(*[ours(z)[0] for z in ours(y)[1]] or [[]])
    for y in tc:
        near_t.update(*[orig(z)[0] for z in orig(y)[1]] or [[]])
    t1 = [s for s in t1 if s not in near_o]
    o1 = [s for s in o1 if s not in near_t]
    if t1 or o1:
        rows.append((len(t1) + len(o1), v, name.get(v, '?'), t1, o1, ts, os_))
rows.sort(key=lambda r: (not (r[3] and r[4]), r[1]))
h = lambda s: ' '.join('%X' % d for d in s)
with open(sys.argv[5], 'w', encoding='utf-8', newline='\n') as f:
    f.write('va\tname\tonly_target\tonly_ours\ttarget_slots\tour_slots\n')
    for r in rows:
        f.write('0x%08X\t%s\t%s\t%s\t%s\t%s\n' % (r[1], r[2], h(r[3]), h(r[4]), h(r[5]), h(r[6])))
print('compared', len(to_our), 'only in the target', sum(1 for r in rows if r[3]), 'only in ours', sum(1 for r in rows if r[4]))
