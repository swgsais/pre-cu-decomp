#!/usr/bin/env python3
"""Which values does a rebuilt function treat specially, compared with the original?

Runs the start of every function in a small interpreter with one unknown set to 0, 1, 2, ... and notes where
the run stops (first call after a decision, return, or a branch on something unknown). The most common stop is
the default branch; the values that stop elsewhere are the case set. The unknown is argument 1, 2 or 3, every
memory read (`mem`) or the result of every call (`ret`). A case that a later version added, removed or
renumbered shows up as a different set. Both sides must agree on at least one value, or nothing is said.

usage: hook_switch_check.py <target.exe> <swgrecomp.dll> <swgrecomp.map> <pairs.txt> <out.tsv> [max value]
"""
import collections, csv, re, struct, sys
from concurrent.futures import ProcessPoolExecutor
import capstone, pefile
from capstone import x86 as X

MODES = ('arg1', 'arg2', 'arg3', 'mem', 'ret')
M32 = 0xffffffff


def sx(v): return v - (1 << 32) if v & 0x80000000 else v


class Image:
    def __init__(self, path):
        pe = pefile.PE(path, fast_load=True); self.base = pe.OPTIONAL_HEADER.ImageBase
        self.secs = [(s.VirtualAddress + self.base, s.get_data(), bool(s.Characteristics & 0x80000000)) for s in pe.sections]
        self.md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32); self.md.detail = True

    def read(self, a, n):
        for lo, d, w in self.secs:
            if lo <= a < lo + len(d) and not w: return int.from_bytes(d[a - lo:a - lo + n], 'little')

    def code(self, a, n):
        for lo, d, w in self.secs:
            if lo <= a < lo + len(d): return {i.address: i for i in self.md.disasm(d[a - lo:a - lo + n], a)}


R8 = {X.X86_REG_AL: X.X86_REG_EAX, X.X86_REG_CL: X.X86_REG_ECX, X.X86_REG_DL: X.X86_REG_EDX, X.X86_REG_BL: X.X86_REG_EBX}
R16 = {X.X86_REG_AX: X.X86_REG_EAX, X.X86_REG_CX: X.X86_REG_ECX, X.X86_REG_DX: X.X86_REG_EDX, X.X86_REG_BX: X.X86_REG_EBX}


def run(img, code, start, mode, v):
    regs, mem = {X.X86_REG_ESP: 0x7f000000}, {}
    if mode[0] == 'a': mem[0x7f000000 + 4 * int(mode[3])] = v
    pc, fl, decided = start, None, False

    def addr(o):
        a = o.mem.disp
        for r, k in ((o.mem.base, 1), (o.mem.index, o.mem.scale)):
            if r:
                if regs.get(r) is None: return None
                a += regs[r] * k
        return a & M32

    def get(o):
        if o.type == X.X86_OP_IMM: return o.imm & M32
        if o.type == X.X86_OP_REG:
            if o.reg in R8: x = regs.get(R8[o.reg]); return None if x is None else x & 0xff
            if o.reg in R16: x = regs.get(R16[o.reg]); return None if x is None else x & 0xffff
            return regs.get(o.reg)
        a = addr(o)
        if a is not None:
            if 0x7e000000 < a < 0x7f100000: return mem.get(a)
            x = img.read(a, o.size)
            if x is not None: return x
        return v & ((1 << 8 * o.size) - 1) if mode == 'mem' and o.size in (1, 2, 4) else None

    def put(o, x):
        if o.type == X.X86_OP_REG:
            if o.reg in R8 or o.reg in R16:
                r, m = (R8[o.reg], 0xff) if o.reg in R8 else (R16[o.reg], 0xffff); old = regs.get(r)
                regs[r] = None if x is None or old is None else (old & ~m) | (x & m)
            else: regs[o.reg] = None if x is None else x & M32
        elif o.type == X.X86_OP_MEM:
            a = addr(o)
            if a is not None and 0x7e000000 < a < 0x7f100000: mem[a] = x if o.size == 4 else None

    for _ in range(160):
        i = code.get(pc)
        if i is None: return pc
        m, o, nxt = i.mnemonic, i.operands, pc + i.size
        if m == 'ret': return 'ret'
        if m == 'call':
            if decided: return pc
            regs[X.X86_REG_EAX] = v if mode == 'ret' else None; regs[X.X86_REG_ECX] = regs[X.X86_REG_EDX] = None; fl = None
        elif m == 'jmp':
            t = get(o[0])
            if t is None: return pc
            if o[0].type == X.X86_OP_MEM: decided = True
            pc = t; continue
        elif m[0] == 'j':
            if fl is None: return pc
            a, b, k = fl; c = m[1:]
            r = (a - b) & M32 if k == 'cmp' else a
            t = {'e': r == 0, 'ne': r != 0, 'a': a > b, 'ae': a >= b, 'b': a < b, 'be': a <= b, 'g': sx(a) > sx(b), 'ge': sx(a) >= sx(b),
                 'l': sx(a) < sx(b), 'le': sx(a) <= sx(b), 's': bool(r >> 31), 'ns': not r >> 31}.get(c)
            if t is None: return pc
            decided = True
            if t: pc = o[0].imm & M32; continue
        elif m in ('mov', 'movzx'): put(o[0], get(o[1]))
        elif m == 'movsx':
            x = get(o[1]); put(o[0], None if x is None else (x ^ (1 << 8 * o[1].size - 1)) - (1 << 8 * o[1].size - 1))
        elif m == 'lea': put(o[0], addr(o[1]))
        elif m == 'push':
            x = get(o[0]); s = regs.get(X.X86_REG_ESP)
            if s is not None: regs[X.X86_REG_ESP] = s - 4; mem[s - 4] = x
        elif m == 'pop':
            s = regs.get(X.X86_REG_ESP)
            if s is not None: put(o[0], mem.get(s)); regs[X.X86_REG_ESP] = s + 4
        elif m in ('add', 'sub', 'and', 'or', 'xor', 'cmp', 'test', 'inc', 'dec'):
            same = len(o) == 2 and o[0].type == o[1].type == X.X86_OP_REG and o[0].reg == o[1].reg
            a = get(o[0]); b = 1 if len(o) == 1 else get(o[1])
            if same and m in ('xor', 'sub'): a = b = 0
            if a is None or b is None:
                fl = None
                if m not in ('cmp', 'test'): put(o[0], None)
            else:
                if m == 'cmp': fl = (a, b, 'cmp')
                elif m == 'test': fl = (a & b, 0, 't')
                else:
                    x = {'add': a + b, 'sub': a - b, 'and': a & b, 'or': a | b, 'xor': a ^ b, 'inc': a + 1, 'dec': a - 1}[m] & M32
                    put(o[0], x); fl = (a, b, 'cmp') if m in ('sub', 'dec') else (x, 0, 't')
        elif m in ('nop', 'leave', 'cld'): pass
        else:
            for r in i.regs_access()[1]:
                if r == X.X86_REG_EFLAGS: fl = None
                elif r != X.X86_REG_ESP: regs[R8.get(r, R16.get(r, r))] = None
        pc = nxt
    return pc


def cases(job):
    path, items, top = job; img = Image(path); out = {}
    for a, n in items:
        code = img.code(a, n)
        if not code or sum(i.mnemonic in ('cmp', 'sub', 'dec', 'add') for i in code.values()) < 2: out[a] = {}; continue
        res = {}
        for mode in MODES:
            first = {run(img, code, a, mode, v) for v in (0, 1, 2, 3, 5, 8, 13, 21, 34, 0x123, 0x1e7, top - 1)}
            if len(first) == 1 and not any(i.mnemonic == 'jmp' and i.operands[0].type == X.X86_OP_MEM for i in code.values()): continue
            lab = [run(img, code, a, mode, v) for v in range(top)]
            c = collections.Counter(lab).most_common(1)[0]
            if c[1] < top * 0.6: continue
            s = {v for v, l in enumerate(lab) if l != c[0]}
            if s: res[mode] = s
        out[a] = res
    return out


def scan(path, items, top, jobs=12):
    r = {}
    with ProcessPoolExecutor(jobs) as ex:
        for x in ex.map(cases, [(path, items[i::jobs * 4], top) for i in range(jobs * 4)]): r.update(x)
    return r


def main():
    exe, dll, mapf, pairs, out = sys.argv[1:6]; top = int(sys.argv[6], 0) if len(sys.argv) > 6 else 0x480
    at, st = {}, set()
    for l in open(mapf, encoding='latin1'):
        m = re.match(r'\s*0001:[0-9a-f]{8}\s+(\S+)\s+([0-9a-f]{8})\s', l)
        if m: at[m[1]] = int(m[2], 16); st.add(int(m[2], 16))
    st = sorted(st); osize = dict((a, b - a) for a, b in zip(st, st[1:]))
    tsize = {int(r['va'], 16): int(r['size']) for r in csv.DictReader(open('data/target/functions.csv', encoding='utf-8'))}
    name = {int(r['va'], 16): r['name'] for r in csv.DictReader(open('symbols/functions.csv', encoding='utf-8'))}
    P = {}
    for l in open(pairs):
        v, s = l.split()[:2]
        if s in at and int(v, 16) in tsize and '_STL' not in name.get(int(v, 16), '_STL') and tsize[int(v, 16)] > 40: P.setdefault(int(v, 16), at[s])
    t = scan(exe, [(v, tsize[v]) for v in P], top); o = scan(dll, [(a, osize[a]) for a in set(P.values()) if a in osize], top)
    n = collections.Counter()
    with open(out, 'w', encoding='utf-8', newline='\n') as f:
        f.write('verdict\tva\tname\tunknown\tonly_original\tonly_ours\tshared\n')
        for v, a in sorted(P.items()):
            for mode in MODES:
                x, y = t.get(v, {}).get(mode), o.get(a, {}).get(mode)
                if not x or not y: continue
                k = 'same' if x == y else 'different' if x & y else 'apart'; n[k] += 1
                h = lambda s: ' '.join('%X' % q for q in sorted(s)[:24]) + (' ...' if len(s) > 24 else '')
                if k != 'same': f.write('\t'.join((k, '0x%08X' % v, name[v], mode, h(x - y), h(y - x), str(len(x & y)))) + '\n')
    print(dict(n))


if __name__ == '__main__': main()
