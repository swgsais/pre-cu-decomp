#!/usr/bin/env python3
"""Static check: do hook replacements call the same vtable slots as the target?

A reconstructed class header with one virtual too many (or too few) shifts every
later slot. The replacement then calls the wrong method through any object the
original client created. No client run is needed to see that: the slot offset is in
the machine code of both sides.

For each entry of the hook table in swgrecomp.dll this disassembles the original
function and its replacement and compares the displacements of indirect calls.

  same       same slots in the same order
  shifted    same number of slot calls, different displacements: likely layout fault
  different  different number of calls (inlining and compiler differences; a weak lead)
  none       neither side makes a slot call

`shifted` is a lead, not proof: check it against data/rtti/vtable_slots.csv.

usage: hook_vslot_check.py <target.exe> <swgrecomp.dll> <swgrecomp.map>
                           [--allow data/recomp/hook_allow.txt] [--out report.tsv]
"""
import argparse, bisect, collections, csv, hashlib, json, os, re, struct

import capstone
import pefile
from capstone import x86 as X

REPO = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..'))
VOLATILE = (X.X86_REG_EAX, X.X86_REG_ECX, X.X86_REG_EDX)


def slot_calls(md, code, va):
    """Displacements of `call/jmp [reg+disp]`, also when loaded into a register first."""
    out, loaded = [], {}
    for ins in md.disasm(code, va):
        if ins.id == X.X86_INS_INT3:
            break
        ops = ins.operands
        if ins.id in (X.X86_INS_CALL, X.X86_INS_JMP) and ops:
            o = ops[0]
            if o.type == X.X86_OP_MEM and o.mem.base and not o.mem.index:
                if o.mem.base not in (X.X86_REG_EBP, X.X86_REG_ESP):
                    out.append(o.mem.disp)
            elif o.type == X.X86_OP_REG and o.reg in loaded:
                out.append(loaded[o.reg])
            if ins.id == X.X86_INS_CALL:
                for r in VOLATILE:
                    loaded.pop(r, None)
            continue
        if (ins.id == X.X86_INS_MOV and ops[0].type == X.X86_OP_REG and ops[1].type == X.X86_OP_MEM
                and ops[1].mem.base and not ops[1].mem.index
                and ops[1].mem.base not in (X.X86_REG_EBP, X.X86_REG_ESP)):
            loaded[ops[0].reg] = ops[1].mem.disp
            continue
        for r in ins.regs_access()[1]:
            loaded.pop(r, None)
    return out


def run(doc, extract, columns):
    """Compare `extract(md, code, va)` of every hooked function and its replacement."""
    ap = argparse.ArgumentParser(description=doc, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('target'); ap.add_argument('dll'); ap.add_argument('map')
    ap.add_argument('--allow', help='only check the VAs in this file')
    ap.add_argument('--out', help='write every compared row as TSV')
    ap.add_argument('--rev', help='check the pairs "dll-rva original-va" of this file, not the hook table')
    a = ap.parse_args()

    raw = open(a.target, 'rb').read()
    lock = json.load(open(os.path.join(REPO, 'config', 'target.lock.json'), encoding='utf-8'))
    if hashlib.sha256(raw).hexdigest().upper() != lock['sha256'].upper():
        raise SystemExit('target hash does not match config/target.lock.json')
    exe, dll = pefile.PE(data=raw, fast_load=True), pefile.PE(a.dll, fast_load=True)
    ebase, dbase = exe.OPTIONAL_HEADER.ImageBase, dll.OPTIONAL_HEADER.ImageBase

    syms, table = [], None
    for line in open(a.map, encoding='latin1'):
        m = re.match(r'\s*[0-9a-f]{4}:[0-9a-f]{8}\s+(\S+)\s+([0-9a-f]{8})\s', line)
        if m:
            syms.append(int(m.group(2), 16))
            if m.group(1) == '_swg_hook_table':
                table = int(m.group(2), 16)
    if table is None and not a.rev:
        raise SystemExit('_swg_hook_table not found in map')
    syms = sorted(set(syms))
    if a.rev:
        pairs = []
        for l in open(a.rev):
            c = l.split()
            if len(c) >= 2:
                pairs += [int(c[1], 16), dbase + int(c[0], 16)]
    else:
        count = struct.unpack('<I', dll.get_data(table - dbase, 4))[0]
        pairs = struct.unpack('<%dI' % (2 * count), dll.get_data(table - dbase + 4, 8 * count))

    sizes = {int(r['va'], 16): int(r['size']) for r in
             csv.DictReader(open(os.path.join(REPO, 'data/target/functions.csv'), encoding='utf-8'))}
    reg = {int(r['va'], 16): r for r in
           csv.DictReader(open(os.path.join(REPO, 'symbols/functions.csv'), encoding='utf-8'))}
    allow = {int(x, 16) for x in open(a.allow).read().split()} if a.allow else None

    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
    md.detail = True
    tally, rows = collections.Counter(), []
    for va, new in zip(pairs[::2], pairs[1::2]):
        if allow is not None and va not in allow:
            continue
        if va not in sizes:
            tally['no-size'] += 1
            continue
        i = bisect.bisect_right(syms, new)
        end = syms[i] if i < len(syms) else new + sizes[va] * 4
        old_s = extract(md, exe.get_data(va - ebase, sizes[va]), va)
        new_s = extract(md, dll.get_data(new - dbase, min(end - new, 65536)), new)
        verdict = ('none' if not old_s and not new_s else 'same' if old_s == new_s
                   else 'shifted' if len(old_s) == len(new_s) else 'different')
        tally[verdict] += 1
        rows.append((verdict, '0x%08X' % va, reg.get(va, {}).get('name', '?'),
                     ' '.join('%X' % d for d in old_s), ' '.join('%X' % d for d in new_s)))
    print('checked', len(rows), dict(tally))
    for r in rows:
        if r[0] == 'shifted':
            print('\t'.join(r))
    if a.out:
        with open(a.out, 'w', encoding='utf-8', newline='\n') as f:
            f.write('verdict\tva\tname\ttarget_%s\treplacement_%s\n' % (columns, columns))
            f.writelines('\t'.join(r) + '\n' for r in rows)


if __name__ == '__main__':
    run(__doc__, slot_calls, 'slots')
