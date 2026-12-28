#!/usr/bin/env python3
"""Which rebuilt functions use a text, a floating-point constant, a number or a variable that the original
never uses, or the other way round?

A use counts as present when the function itself or a callee up to three levels down has it, because either
compiler may inline a level that the other one keeps. `missed`/`uses` tell how often the other side lacks
this item in all functions that use it: near 1 means a compiler effect, near 0 a real difference.

usage: hook_data_deep.py <target.exe> <swgrecomp.dll> <swgrecomp.map> <pairs.txt> <global_map.tsv> <out.tsv>
"""
import collections, csv, re, struct, sys
from concurrent.futures import ProcessPoolExecutor
import capstone, pefile

ABS = re.compile(r'\b(byte|word|dword|qword|xmmword) ptr (?:[a-z]s:)?\[(?:e\w\w(?:\*\d)? \+ )?(0x[0-9a-f]{6,8})\]')
IMM = re.compile(r'(?:^|, )(-?(?:0x[0-9a-f]+|\d+))$')


def nice(x): return x == x and 1e-6 <= abs(x) <= 1e9


def scan(job):
    path, base, items, glob = job
    pe = pefile.PE(path, fast_load=True)
    secs = [(s.VirtualAddress + base, s.get_data(), bool(s.Characteristics & 0x80000000), s.Name[:5] == b'.text',
             s.VirtualAddress + base + max(s.Misc_VirtualSize, s.SizeOfRawData)) for s in pe.sections]
    text = next(s for s in secs if s[3]); lo, data = text[0], text[1]; hi = lo + len(data)

    def look(a):
        for s in secs:
            if s[0] <= a < s[4]: return s
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
    out = {}
    for a, n in items:
        calls, use = set(), set()
        for _, _, mn, op in md.disasm_lite(data[a - lo:a - lo + n], a):
            if mn == 'call' or mn[0] == 'j':
                if op.startswith('0x'):
                    t = int(op, 16)
                    if lo <= t < hi and not a <= t < a + n: calls.add(t)
                continue
            m = ABS.search(op)
            if m:
                v = int(m[2], 16); s = look(v)
                if v in glob: use.add(('var', glob[v]))
                elif s and not s[2] and not s[3] and (mn[0] == 'f' or mn.endswith(('ss', 'sd'))):
                    z = 8 if m[1] == 'qword' else 4; b = s[1][v - s[0]:v - s[0] + z]
                    if len(b) == z:
                        x = struct.unpack('<d' if z == 8 else '<f', b)[0]
                        if nice(x): use.add(('float', '%.5g' % abs(x)))
            m = IMM.search(op)
            if not m or mn in ('shl', 'shr', 'sar', 'ret', 'enter', 'lea') or re.match(r'e[sb]p,', op): continue
            v = int(m[1], 0) & 0xffffffff
            if v in glob: use.add(('var', glob[v])); continue
            s = look(v) if v > 0x10000 else None
            if s:
                if s[3]: continue
                b = s[1][v - s[0]:v - s[0] + 80].split(b'\0')[0]
                if len(b) >= 3 and all(32 <= c < 127 or c in (9, 10, 13) for c in b): use.add(('text', b.decode('latin1').replace('\n', ' ').replace('\t', ' ').replace('\r', ' ')))
                continue
            f = struct.unpack('<f', struct.pack('<I', v))[0]
            if 0x30000000 < (v & 0x7fffffff) < 0x4f000000 and v & 0xff == v & 0xf and nice(f): use.add(('float', '%.5g' % abs(f))); continue
            if mn in ('and', 'or', 'xor', 'cmp', 'test', 'push', 'mov', 'add', 'sub', 'imul') and 3 <= v < 0xfffffff0:
                use.add(('number', '%X' % v))
        out[a] = (calls, use)
    return out


def run(path, base, items, glob, jobs=4):
    res = {}
    with ProcessPoolExecutor(jobs) as ex:
        for r in ex.map(scan, [(path, base, items[i::jobs], glob) for i in range(jobs)]): res.update(r)
    return res


def reach(info, a, depth=3):
    seen, front, use = {a}, {a}, set(info[a][1])
    for _ in range(depth):
        front = {c for f in front for c in info[f][0] if c in info} - seen
        if not front or len(seen) > 4000: break
        seen |= front
        for f in front: use |= info[f][1]
    return use


def main():
    exe, dll, mapf, pairs, gmap, out = sys.argv[1:7]
    db = pefile.PE(dll, fast_load=True).OPTIONAL_HEADER.ImageBase
    at, starts, where = {}, set(), {}
    for line in open(mapf, encoding='latin1'):
        m = re.match(r'\s*([0-9a-f]{4}):[0-9a-f]{8}\s+(\S+)\s+([0-9a-f]{8})\s', line)
        if m:
            where[m[2]] = int(m[3], 16)
            if m[1] == '0001': at[m[2]] = int(m[3], 16); starts.add(int(m[3], 16))
    tg, og = {}, {}
    for line in open(gmap, encoding='utf-8'):
        p = line.rstrip('\n').split('\t')
        va = next((int(x, 16) for x in p if re.fullmatch(r'0x[0-9A-Fa-f]{8}', x)), None)
        sym = next((x for x in p if x in where), None)
        if va and sym and sym not in at: tg[va] = '%08X' % va; og[where[sym]] = '%08X' % va
    starts = sorted(starts)
    osize = {a: b - a for a, b in zip(starts, starts[1:])}
    tsize = {int(r['va'], 16): int(r['size']) for r in csv.DictReader(open('data/target/functions.csv', encoding='utf-8'))}
    name = {int(r['va'], 16): r['name'] for r in csv.DictReader(open('symbols/functions.csv', encoding='utf-8'))}
    P = collections.defaultdict(set)
    for line in open(pairs):
        va, sym = line.split()[:2]
        if sym in at: P[int(va, 16)].add(at[sym])
    ti = run(exe, 0x400000, sorted(tsize.items()), tg)
    oi = run(dll, db, sorted(osize.items()), og)
    rows, uses, missed = [], collections.Counter(), collections.Counter()
    for va in sorted(P):
        if va not in ti: continue
        for o in P[va]:
            if o not in oi: continue
            for side, mine, other in (('target-only', ti[va][1], reach(oi, o)), ('ours-only', oi[o][1], reach(ti, va))):
                for u in mine:
                    uses[side, u] += 1
                    if u not in other: missed[side, u] += 1; rows.append((side, u, va))
    with open(out, 'w', encoding='utf-8', newline='\n') as f:
        f.write('side\tkind\tva\tname\titem\tmissed\tuses\n')
        for s, u, va in rows: f.write('%s\t%s\t0x%08X\t%s\t%s\t%d\t%d\n' % (s, u[0], va, name.get(va, '?'), u[1], missed[s, u], uses[s, u]))
    print(collections.Counter((r[0], r[1][0]) for r in rows), len(tg), 'variables')


if __name__ == '__main__': main()
