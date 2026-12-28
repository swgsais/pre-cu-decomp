"""Compare the integer thresholds that the original and the rebuilt function branch on.

usage: hook_threshold_check.py <target.exe> <swgrecomp.dll> <swgrecomp.map> <pairs.txt> <sizes.csv> <out.tsv>

`cmp x, 5 / jle` and `cmp x, 6 / jl` are the same test. Each compare with a constant and the branch
(or setcc/cmovcc) that uses it is reduced to `eq n` or `lt n` (signed) or `ult n` (unsigned), so that
only a real difference such as `<` against `<=` is left. Callees are followed two levels, because one
compiler expands what the other calls. sizes.csv has the columns va,size of the original functions.
A row is a lead, not proof: loops may count down on one side only.
"""
import collections, csv, re, sys
from multiprocessing import Pool
import capstone, pefile

LT = {'jl': 0, 'jge': 0, 'jle': 1, 'jg': 1}
UL = {'jb': 0, 'jae': 0, 'jbe': 1, 'ja': 1}

IM = {}


def norm(m):
    if m.startswith('set'):
        return 'j' + m[3:]
    if m.startswith('cmov'):
        return 'j' + m[4:]
    return m


def image(path):
    if path not in IM:
        pe = pefile.PE(path, fast_load=True)
        IM[path] = pe.OPTIONAL_HEADER.ImageBase, pe.get_memory_mapped_image()
    return IM[path]


def one(job):
    path, va, size = job
    base, mem = image(path)
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
    out, calls, last, flip, reg = set(), set(), None, 0, {}
    for ad, sz, mn, op in md.disasm_lite(mem[va - base:va - base + size], va):
        j = norm(mn)
        d = op.split(', ')[0]
        if mn == 'mov' and re.match(r'e\w\w, (0x[0-9a-f]+|\d+)$', op):
            reg[d] = int(op.split(', ')[1], 0)
        elif mn == 'xor' and op == d + ', ' + d:
            reg[d] = 0
        elif mn == 'call':
            for q in ('eax', 'ecx', 'edx'):
                reg.pop(q, None)
        elif mn not in ('cmp', 'test', 'push'):
            reg.pop(d, None)
        if mn == 'cmp' and ', ' in op:
            a, r = op.rsplit(', ', 1)
            last, flip = int(r, 0) if r[0] in '-0123456789' else reg.get(r), 0
            if last is None:
                last, flip = reg.get(a), 1
            if last is not None and last > 0x7fffffff:
                last -= 1 << 32
        elif mn == 'test' and len(set(op.split(', '))) == 1:
            last, flip = 0, 0
        elif last is not None and j in ('je', 'jne'):
            out.add(('eq', last))
        elif last is not None and j in LT:
            out.add(('lt', last + (LT[j] if not flip else 1 - LT[j])))
        elif last is not None and j in UL:
            n = last + (UL[j] if not flip else 1 - UL[j])
            out.add(('eq', 0) if n == 1 else ('ult', n))
        elif mn in ('js', 'jns'):
            out.add(('lt', 0))
        elif mn in ('call', 'jmp') and op.startswith('0x'):
            t = int(op, 16)
            if not va <= t < va + size:
                calls.add(t)
            last = None
        elif mn in ('mov', 'lea', 'push', 'movzx', 'movsx', 'pop', 'nop') or mn.startswith(('set', 'cmov', 'j')):
            pass
        else:
            last = None
    return path, va, out, calls


def clean(z, other):
    # an address or a strlen loop; a signed pair `0 <= x < n` is one unsigned test; signedness may differ
    ns = {n for k, n in other if k != 'eq'} | {n + 1 for k, n in other if k == 'eq'} | {n for k, n in other if k == 'eq'}
    return {(k, n) for k, n in z if -5 >= n or 0 < n < 0x300000 or n == 0 and k == 'eq' if n not in ns}


def main():
    exe, dll, mp, pairs, sizes, dst = sys.argv[1:7]
    at = {}
    for l in open(mp, encoding='latin1'):
        m = re.match(r'\s*0001:[0-9a-f]{8}\s+(\S+)\s+([0-9a-f]{8})\s', l)
        if m:
            at[m[1]] = int(m[2], 16)
    st = sorted(set(at.values()))
    osz = {a: b - a for a, b in zip(st, st[1:])}
    tsz = {int(r['va'], 16): int(r['size']) for r in csv.DictReader(open(sizes, encoding='utf-8'))}
    names = {int(r['va'], 16): r['name'] for r in csv.DictReader(open('symbols/functions.csv', encoding='utf-8'))}
    P = {}
    for l in open(pairs):
        v, s = l.split()[:2]
        if s in at:
            P.setdefault(int(v, 16), at[s])
    jobs = [(exe, v, n) for v, n in tsz.items() if n < 20000] + [(dll, v, n) for v, n in osz.items() if n < 20000]
    R = {exe: {}, dll: {}}
    with Pool(16) as p:
        for path, v, o, c in p.imap_unordered(one, jobs, 400):
            R[path][v] = o, c

    def deep(path, v, d, seen):
        if v in seen or v not in R[path]:
            return set()
        seen.add(v)
        o, c = R[path][v]
        r = set(o)
        if d:
            for t in c:
                r |= deep(path, t, d - 1, seen)
        return r
    n = collections.Counter()
    with open(dst, 'w', encoding='utf-8') as f:
        f.write('verdict\tva\tname\tonly_target\tonly_ours\n')
        for v, a in sorted(P.items()):
            if v not in R[exe] or a not in R[dll]:
                continue
            x = clean(R[exe][v][0], deep(dll, a, 2, set()))
            y = clean(R[dll][a][0], deep(exe, v, 2, set()))
            k = 'both' if x and y else 'target' if x else 'ours' if y else 'same'
            n[k] += 1
            if k != 'same':
                s = lambda z: ' '.join('%s:%d' % t for t in sorted(z))
                f.write('%s\t0x%08X\t%s\t%s\t%s\n' % (k, v, names.get(v, '?'), s(x), s(y)))
    print(dict(n))


if __name__ == '__main__':
    main()
