#!/usr/bin/env python3
"""Which rebuilt functions reach a named function that the original never reaches, or the other way round?

Only direct calls and jumps are read. A callee counts as present when it is called directly or through at
most three levels of other callees, because either compiler may inline a level that the other one keeps.
A missing callee that is small, and so may simply be inlined, gets the verdict "small"; "strong" is a
callee of at least MIN bytes on both sides whose own callees are not reached either (so it was not inlined).

usage: hook_callee_deep.py <target.exe> <swgrecomp.dll> <swgrecomp.map> <pairs.txt> <out.tsv>
"""
import bisect, collections, csv, re, sys
from concurrent.futures import ProcessPoolExecutor
import capstone, pefile

MIN = 160


def scan(job):
    path, base, items = job
    pe = pefile.PE(path, fast_load=True)
    text = next(s for s in pe.sections if s.Name.startswith(b'.text'))
    data, lo = text.get_data(), text.VirtualAddress + base
    hi = lo + len(data)
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
    out = {}
    for a, n in items:
        got = set()
        for _, _, mn, op in md.disasm_lite(data[a - lo:a - lo + n], a):
            if (mn == 'call' or mn[0] == 'j') and op.startswith('0x'):
                t = int(op, 16)
                if lo <= t < hi and not a <= t < a + n: got.add(t)
        out[a] = got
    return out


def run(path, base, items, jobs=4):
    parts = [(path, base, items[i::jobs]) for i in range(jobs)]
    res = {}
    with ProcessPoolExecutor(jobs) as ex:
        for r in ex.map(scan, parts): res.update(r)
    return res


def closure(calls, a, depth=3):
    seen, front = set(calls.get(a, ())), set(calls.get(a, ()))
    for _ in range(depth):
        front = {c for f in front for c in calls.get(f, ())} - seen
        if not front or len(seen) > 4000: break
        seen |= front
    return seen


def main():
    exe, dll, mapf, pairs, out = sys.argv[1:6]
    db = pefile.PE(dll, fast_load=True).OPTIONAL_HEADER.ImageBase
    at, starts = {}, set()
    for line in open(mapf, encoding='latin1'):
        m = re.match(r'\s*([0-9a-f]{4}):[0-9a-f]{8}\s+(\S+)\s+([0-9a-f]{8})\s', line)
        if m and m[1] == '0001': at[m[2]] = int(m[3], 16); starts.add(int(m[3], 16))
    starts = sorted(starts)
    osize = {a: b - a for a, b in zip(starts, starts[1:])}
    tsize = {int(r['va'], 16): int(r['size']) for r in csv.DictReader(open('data/target/functions.csv', encoding='utf-8'))}
    name = {int(r['va'], 16): r['name'] for r in csv.DictReader(open('symbols/functions.csv', encoding='utf-8'))}
    t2o, o2t = collections.defaultdict(set), collections.defaultdict(set)
    for line in open(pairs):
        va, sym = line.split()[:2]
        if sym in at: t2o[int(va, 16)].add(at[sym]); o2t[at[sym]].add(int(va, 16))
    tc = run(exe, 0x400000, sorted(tsize.items()))
    oc = run(dll, db, sorted(osize.items()))
    rows, uses, missed = [], collections.Counter(), collections.Counter()
    for va in sorted(t2o):
        if va not in tsize: continue
        for ours in t2o[va]:
            otree, ttree = closure(oc, ours), closure(tc, va)
            oset = {v for c in otree for v in o2t.get(c, ())}
            for side, direct in (('target-only', {c for c in tc[va] if c in t2o}),
                                 ('ours-only', {min(o2t[c]) for c in oc[ours] if c in o2t})):
                for c in direct:
                    uses[side, c] += 1
                    if side == 'target-only' and (c in oset or c == va): continue
                    if side == 'ours-only':
                        same = {v for o in t2o[c] for v in o2t[o]}
                        if same & ttree or va in same: continue
                    big = min(tsize.get(c, 0), max(osize.get(o, 0) for o in t2o[c])) >= MIN
                    missed[side, c] += 1
                    # inlined on the other side: most of what the callee itself calls is reached there
                    if side == 'target-only':
                        inner = [i for i in tc.get(c, ()) if i in t2o and i != c]; hit = sum(i in oset for i in inner)
                    else:
                        inner = [i for i in oc.get(min(t2o[c]), ()) if i in o2t]; hit = sum(bool(o2t[i] & ttree) for i in inner)
                    if inner and hit * 2 >= len(inner): continue
                    big = big and bool(inner)
                    rows.append((side, 'strong' if big else 'small', '0x%08X' % va, name.get(va, '?'), '0x%08X' % c, name.get(c, '?'), c))
    with open(out, 'w', encoding='utf-8', newline='\n') as f:
        # missed/uses: how often the other side lacks this callee; near 1 means it is simply inlined there
        f.write('side\tweight\tva\tname\tcallee\tcallee_name\tmissed\tuses\n')
        f.writelines('\t'.join(r[:6]) + '\t%d\t%d\n' % (missed[r[0], r[6]], uses[r[0], r[6]]) for r in rows)
    print(collections.Counter(r[:2] for r in rows))


if __name__ == '__main__': main()
