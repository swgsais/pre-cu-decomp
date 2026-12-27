#!/usr/bin/env python3
"""Static check: does an original caller rely on a register that the hook replacement destroys?

The original was built with whole-program optimisation. Where the compiler could see that a
callee leaves ECX or EDX alone, the caller keeps a live value there across the call, although
the calling convention lets a callee destroy both. A rebuilt replacement follows the plain
convention and may overwrite them. Proven on Unicode::toLowerWide (0x01193020): its caller at
0x011930DE stores through ECX right after the call.

For every hook this looks at each direct call site in the original: is ECX or EDX read after
the call before it is written? If so, and the original callee (with the functions it calls
directly) never writes that register, and the replacement does, the hook is reported.

  shifted  a caller relies on a register the replacement destroys: must not be hooked
  same     no such caller, or the loader wraps the hook so that both registers survive
           (g_keepRegisters in recomp/hooks/hook_main.cpp)

usage: hook_reg_check.py <target.exe> <swgrecomp.dll> <swgrecomp.map> [--out report.tsv]
       (run from the repository root; reads build/hooks/hooks_symbols.txt and data/target/functions.csv)
"""
import sys, re, csv, struct, collections
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32, x86 as X

REGS = {'ecx': {X.X86_REG_ECX, X.X86_REG_CX, X.X86_REG_CL, X.X86_REG_CH},
        'edx': {X.X86_REG_EDX, X.X86_REG_DX, X.X86_REG_DL, X.X86_REG_DH}}
SELF_CLEAR = (X.X86_INS_XOR, X.X86_INS_SUB, X.X86_INS_SBB)


def access(ins):
    """(read, written) register ids of one instruction, with `xor r, r` counted as a write only."""
    rd, wr = ins.regs_access()
    rd, wr = set(rd), set(wr)
    if ins.id in SELF_CLEAR and len(ins.operands) == 2 and all(o.type == X.X86_OP_REG for o in ins.operands) \
            and ins.operands[0].reg == ins.operands[1].reg and ins.id != X.X86_INS_SBB:
        rd.discard(ins.operands[0].reg)
    return rd, wr


def writes_esp_slot(ins):
    """True for an instruction that stores to [esp]: `push ecx` before it only made room."""
    if not ins.operands:
        return False
    o = ins.operands[0]
    return o.type == X.X86_OP_MEM and o.mem.base == X.X86_REG_ESP and o.mem.index == 0 and o.mem.disp == 0 \
        and ins.id in (X.X86_INS_FSTP, X.X86_INS_FST, X.X86_INS_MOV, X.X86_INS_FISTP, X.X86_INS_MOVSS)


def main():
    exe, dll, mp = sys.argv[1:4]
    out = sys.argv[sys.argv.index('--out') + 1] if '--out' in sys.argv else 'build/hooks/reg_stl.tsv'
    pe = pefile.PE(exe, fast_load=True)
    base = pe.OPTIONAL_HEADER.ImageBase
    text = [s for s in pe.sections if s.Characteristics & 0x20]
    sizes = {int(r['va'], 16): int(r['size']) for r in csv.DictReader(open('data/target/functions.csv', encoding='utf-8'))}
    names = {int(r[0], 16): r[1] for r in csv.reader(open('symbols/functions.csv', encoding='utf-8')) if r and r[0].startswith('0x')}
    hooks = {}
    for l in open('build/hooks/hooks_symbols.txt'):
        va, sym = l.split()[:2]
        hooks[int(va, 16)] = sym
    md = Cs(CS_ARCH_X86, CS_MODE_32)
    md.detail = True

    def code(va, n):
        return pe.get_data(va - base, n)

    # 1. call sites of every hook target
    sites = collections.defaultdict(list)
    for s in text:
        d = s.get_data()
        start = base + s.VirtualAddress
        i = d.find(b'\xE8')
        while i != -1 and i + 5 <= len(d):
            t = (start + i + 5 + struct.unpack_from('<i', d, i + 1)[0]) & 0xFFFFFFFF
            if t in hooks:
                sites[t].append(start + i)
            i = d.find(b'\xE8', i + 1)

    # 2. which register does the code after a call site read before writing it?
    def relied(site):
        need = set()
        live = dict(REGS)
        ins_list = list(md.disasm(code(site + 5, 96), site + 5))[:24]
        for k, ins in enumerate(ins_list):
            if ins.id in (X.X86_INS_RET, X.X86_INS_JMP, X.X86_INS_INT3):
                break
            rd, wr = access(ins)
            if ins.id == X.X86_INS_PUSH:
                # `push ecx` that only makes room: a store to [esp] follows before the stack moves again
                for nx in ins_list[k + 1:k + 9]:
                    if writes_esp_slot(nx):
                        rd = set()
                        break
                    if nx.id in (X.X86_INS_PUSH, X.X86_INS_POP, X.X86_INS_CALL, X.X86_INS_RET, X.X86_INS_JMP) \
                            or X.X86_REG_ESP in nx.regs_access()[1]:
                        break
            for name in list(live):
                if rd & live[name]:
                    need.add(name)
                    del live[name]
                elif wr & live[name]:
                    del live[name]
            if ins.id == X.X86_INS_CALL or not live:
                break
        return need

    # 3. does the original callee leave the register alone?
    memo = {}

    def orig_keeps(va, reg, depth=0):
        key = (va, reg)
        if key in memo:
            return memo[key]
        memo[key] = False                    # recursion: assume destroyed
        n = sizes.get(va)
        ok = n is not None and depth < 4
        if ok:
            for ins in md.disasm(code(va, n), va):
                if ins.id == X.X86_INS_INT3:
                    break
                rd, wr = access(ins)
                if wr & REGS[reg]:
                    ok = False
                    break
                if ins.id in (X.X86_INS_CALL, X.X86_INS_JMP) and ins.operands:
                    o = ins.operands[0]
                    if o.type != X.X86_OP_IMM:
                        ok = False
                        break
                    t = o.imm & 0xFFFFFFFF
                    if ins.id == X.X86_INS_CALL or not va <= t < va + n:
                        if not orig_keeps(t, reg, depth + 1):
                            ok = False
                            break
        memo[key] = ok
        return ok

    # 4. does the replacement destroy it? (any call counts as destroying both)
    d = open(dll, 'rb').read()
    peo = struct.unpack_from('<I', d, 0x3c)[0]
    ns = struct.unpack_from('<H', d, peo + 6)[0]
    so = peo + 24 + struct.unpack_from('<H', d, peo + 20)[0]
    secs = [struct.unpack_from('<IIII', d, so + i * 40 + 8) for i in range(ns)]
    dbase = None
    addr = {}
    alla = set()
    for l in open(mp, errors='replace'):
        m = re.match(r' Preferred load address is ([0-9a-f]+)', l)
        if m:
            dbase = int(m[1], 16)
        m = re.match(r' (\d{4}):[0-9a-f]{8}\s+(\S+)\s+([0-9a-f]{8}) ', l)
        if m and m[1] == '0001':
            addr.setdefault(m[2], int(m[3], 16))
            alla.add(int(m[3], 16))
    order = sorted(alla)
    nxt = {a: (order[i + 1] if i + 1 < len(order) else a + 16) for i, a in enumerate(order)}

    def off(a):
        r = a - dbase
        for vs, va, rs, ro in secs:
            if va <= r < va + max(vs, rs):
                return ro + r - va

    def ours_destroys(sym):
        a = addr.get(sym)
        o = off(a) if a is not None else None
        if o is None:
            return {'ecx', 'edx'}
        gone = set()
        for ins in md.disasm(d[o:o + min(nxt[a] - a, 20000)], a):
            if ins.id == X.X86_INS_INT3:
                break
            if ins.id == X.X86_INS_CALL or (ins.id == X.X86_INS_JMP and ins.operands and ins.operands[0].type == X.X86_OP_IMM
                                            and not a <= ins.operands[0].imm < nxt[a]):
                return {'ecx', 'edx'}
            rd, wr = access(ins)
            for name, ids in REGS.items():
                if wr & ids:
                    gone.add(name)
        return gone

    kept = {int(x, 16) for x in re.findall(r'^\t\{ (0x[0-9A-F]{8}),', open('recomp/hooks/hook_main.cpp').read(), re.M)}

    rows = []
    count = collections.Counter()
    for va in sorted(hooks):
        detail = []
        need = collections.defaultdict(list)
        for s in sites.get(va, []):
            for reg in relied(s):
                need[reg].append(s)
        if need and va not in kept:
            gone = ours_destroys(hooks[va])
            for reg, ss in sorted(need.items()):
                if reg in gone and orig_keeps(va, reg):
                    detail.append('%s after 0x%08X (%d sites)' % (reg, ss[0], len(ss)))
        verdict = 'shifted' if detail else 'same'
        count[verdict] += 1
        rows.append((verdict, '0x%08X' % va, names.get(va, ''), '; '.join(detail)))
    with open(out, 'w', newline='\n', encoding='utf-8') as f:
        f.write('verdict\tva\tname\tdetail\n')
        for r in rows:
            f.write('\t'.join(r) + '\n')
    print('reg checked', len(rows), dict(count))


if __name__ == '__main__':
    main()
