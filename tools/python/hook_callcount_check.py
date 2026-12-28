#!/usr/bin/env python3
"""Does a rebuilt function call the same helpers the same number of times as the original?

The callee comparison only sees that a helper is used at all. A message reader that reads five fields where
the original reads six uses the same helpers. Here every direct call is counted, and helpers that a compiler
may inline are replaced by the calls they make themselves, so inlining does not change the count. A compiler
may still copy or merge a tail, so read a row before believing it; `differs/uses` near 1 means the helper is
simply inlined on one side.

usage: hook_callcount_check.py <target.exe> <swgrecomp.dll> <swgrecomp.map> <pairs.txt> <out.tsv> [min callee size] [only these helpers: regex] [sum]
With a regex only the matching helpers are counted, everything else is followed to its own calls, and a function
is listed only when none of the helpers it calls differs already. `sum` counts all matching helpers as one.
"""
import collections, csv, re, sys
from concurrent.futures import ProcessPoolExecutor
import capstone, pefile


def scan(job):
    path, base, items = job
    pe = pefile.PE(path, fast_load=True); text = next(s for s in pe.sections if s.Name.startswith(b'.text'))
    data, lo = text.get_data(), text.VirtualAddress + base; hi = lo + len(data)
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32); out = {}
    for a, n in items:
        got = collections.Counter()
        for _, _, mn, op in md.disasm_lite(data[a - lo:a - lo + n], a):
            if (mn == 'call' or mn == 'jmp') and op.startswith('0x'):
                t = int(op, 16)
                if lo <= t < hi and not a <= t < a + n: got[t] += 1
        out[a] = got
    return out


def run(path, base, items, jobs=8):
    res = {}
    with ProcessPoolExecutor(jobs) as ex:
        for r in ex.map(scan, [(path, base, items[i::jobs]) for i in range(jobs)]): res.update(r)
    return res


def expand(calls, solid):
    """calls to solid helpers made by a function, helpers in between replaced by their own calls; a cycle is cut where it closes"""
    memo, busy = {}, set()

    def go(a):
        if a in memo: return memo[a]
        busy.add(a); c = collections.Counter()
        for t, n in sorted(calls.get(a, {}).items()):
            if t in solid: c[solid[t]] += n
            elif t not in busy:
                for k, m in go(t).items(): c[k] += n * m
        busy.discard(a); memo[a] = c
        return c
    return go


def main():
    sys.setrecursionlimit(100000)
    exe, dll, mapf, pairs, out = sys.argv[1:6]; least = int(sys.argv[6]) if len(sys.argv) > 6 else 48; only = re.compile(sys.argv[7]) if len(sys.argv) > 7 else None
    db = pefile.PE(dll, fast_load=True).OPTIONAL_HEADER.ImageBase; at, st = {}, set()
    for l in open(mapf, encoding='latin1'):
        m = re.match(r'\s*0001:[0-9a-f]{8}\s+(\S+)\s+([0-9a-f]{8})\s', l)
        if m: at[m[1]] = int(m[2], 16); st.add(int(m[2], 16))
    st = sorted(st); osize = {a: b - a for a, b in zip(st, st[1:])}
    tsize = {int(r['va'], 16): int(r['size']) for r in csv.DictReader(open('data/target/functions.csv', encoding='utf-8'))}
    name = {int(r['va'], 16): r['name'] for r in csv.DictReader(open('symbols/functions.csv', encoding='utf-8'))}
    P = {}; owner = {}
    for l in open(pairs):
        v, s = l.split()[:2]; v = int(v, 16)
        if s in at and v in tsize: P.setdefault(v, at[s]); owner.setdefault(at[s], v)
    tc, oc = run(exe, 0x400000, sorted(tsize.items())), run(dll, db, sorted(osize.items()))
    # helpers folded together on either side share one key; the C++ library is left out
    ok = lambda v: '_STL' not in name.get(v, '_STL') and not name.get(v, '').startswith('pc_') and tsize[v] >= least and osize.get(P[v], 0) >= least
    if only: ok = lambda v: bool(only.search(name.get(v, '')))
    ts = {v: owner[o] for v, o in P.items() if ok(v)}; os_ = {o: owner[o] for v, o in P.items() if ok(v)}
    if len(sys.argv) > 8:
        k = min(ts); ts = {v: k for v in ts}; os_ = {o: k for o in os_}
    te, oe = expand(tc, ts), expand(oc, os_); rows, bad, use, dif = [], set(), collections.Counter(), collections.Counter()
    for v, o in sorted(P.items()):
        if '_STL' in name.get(v, '_STL'): continue
        a, b = te(v), oe(o)
        if only and a != b: bad.add(v)
        for k in set(a) | set(b):
            use[k] += 1
            if a[k] != b[k]: dif[k] += 1; rows.append((v, k, a[k], b[k]))
    if only:
        rows = [r for r in rows if not any(t in bad for t in tc[r[0]] if t != r[0]) and not any(owner.get(t) in bad for t in oc.get(P[r[0]], ()) if owner.get(t) != r[0])]
    with open(out, 'w', encoding='utf-8', newline='\n') as f:
        f.write('va\tname\tcallee\tcallee_name\toriginal\tours\tdiffers\tuses\n')
        for v, k, x, y in rows: f.write('0x%08X\t%s\t0x%08X\t%s\t%d\t%d\t%d\t%d\n' % (v, name[v], k, name[k], x, y, dif[k], use[k]))
    print('functions', len(P), 'rows', len(rows))


if __name__ == '__main__': main()
