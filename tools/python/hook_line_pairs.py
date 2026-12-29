#!/usr/bin/env python3
"""Pair functions with their originals by source order.

usage: hook_line_pairs.py <libsyms.txt> <lines.tsv> <out.tsv> [--test | --suspects FILE]
       (run from the repository root; lines.tsv is symbol, source file, line)

MSVC 6.0 wrote the functions of a .cpp file to the original in source order, so address order
and line order agree inside one file. For each file the paired functions are anchors: the
longest run of them whose lines rise with their addresses. An unpaired row that lies between
two anchors must come from the lines between them. When the rows and the symbols of one name
inside such a gap are equal in number, they are paired in order.

--test      match the known pairs of overloaded names again and count right and wrong
--suspects  write the paired functions that stand outside the order of their file
"""
import bisect, collections, csv, os, re, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from gen_hooks import undecorate, nkey, plain_ctor

SYMS, LINES, OUT = sys.argv[1:4]
TEST = '--test' in sys.argv
line = {}
for l in open(LINES):
    n, f, k = l.rstrip('\n').split('\t')
    if f.endswith('.cpp'):
        line[n] = (f, int(k))
rows = collections.defaultdict(list)
unit = {}
for r in csv.DictReader(open('symbols/functions.csv', encoding='utf-8')):
    if r['status'] == 'reconstructed':
        rows[nkey(r['name'])].append(int(r['va'], 16))
        unit[int(r['va'], 16)] = r['unit'].lower()
libsyms = {l.split()[1] for l in open(SYMS) if re.match(r'\s+[0-9A-F]{5,8} \?', l)}
name = {}
by = collections.defaultdict(list)
for s in libsyms:
    if s in line:
        n = undecorate(s)
        if n:
            name[s] = nkey(plain_ctor(n))
            by[name[s]].append(s)
pair = {}
for l in open('build/hooks/pairs.txt'):
    a, n = l.split()[:2]
    pair.setdefault(n, int(a, 16))
# our own earlier rows are not evidence, and source order outranks what these tools guess
for g in (OUT, 'data/recomp/overload_match.tsv', 'data/recomp/const_pairs.tsv', 'data/recomp/body_pairs.tsv'):
    for l in open(g, encoding='utf-8').read().splitlines()[1:] if os.path.exists(g) else ():
        c = l.split('\t')
        if pair.get(c[1]) == int(c[0], 16):
            del pair[c[1]]


def rising(points):
    """longest subsequence of (address, line) with rising lines"""
    tail, idx, prev = [], [], {}
    for i, (a, k) in enumerate(points):
        j = bisect.bisect_left(tail, k)
        tail[j:j + 1] = [k]
        idx[j:j + 1] = [i]
        prev[i] = idx[j - 1] if j else None
    out, i = [], idx[-1] if idx else None
    while i is not None:
        out.append(points[i])
        i = prev[i]
    return out[::-1]


def anchors(known):
    files = collections.defaultdict(list)
    for s, a in known.items():
        if s in line:
            files[line[s][0]].append((a, line[s][1]))
    return {f: rising(sorted(set(v))) for f, v in files.items()}


if '--suspects' in sys.argv:
    out = sys.argv[sys.argv.index('--suspects') + 1]
    A = {f: (set(v), [x[0] for x in v], v) for f, v in anchors(pair).items()}
    bad = []
    for s, a in pair.items():
        if s in line:
            f, k = line[s]
            on, ad, v = A[f]
            if (a, k) not in on and len(v) > 3:
                i = bisect.bisect(ad, a)
                bad.append((f, a, k, v[i - 1][1] if i else 0, v[i][1] if i < len(v) else 0, len(v), s))
    with open(out, 'w', encoding='utf-8', newline='\n') as o:
        o.write('file\tva\tline\tline_before\tline_after\tanchors\tsymbol\n')
        for b in sorted(bad):
            o.write('%s\t0x%08X\t%d\t%d\t%d\t%d\t%s\n' % b)
    print('paired functions out of order', len(bad), 'of', sum(s in line for s in pair))
    sys.exit()

known = dict(pair)
if TEST:
    for s in list(known):
        if s in name and (len(rows[name[s]]) > 1 or len(by[name[s]]) > 1):
            del known[s]
used = set(known.values())
A = anchors(known)
gaps = collections.defaultdict(lambda: ([], []))
for n, vas in rows.items():
    files = {line[s][0] for s in by.get(n, ())}
    for f in files:
        v = A.get(f)
        if not v or len(v) < 2:
            continue
        ad, ln = [x[0] for x in v], [x[1] for x in v]
        for a in vas:
            i = bisect.bisect(ad, a)
            # outside the anchors a row may belong to another file: allow a short distance only
            if unit[a].endswith('.cpp') and unit[a] != f:
                continue
            if a not in used and (0 < i < len(ad) or 0 <= ad[0] - a < 0x4000 or 0 <= a - ad[-1] < 0x4000):
                gaps[n, f, i][0].append(a)
        for s in by[n]:
            if s not in known and line[s][0] == f:
                gaps[n, f, bisect.bisect(ln, line[s][1])][1].append(s)
out, right, wrong = [], 0, 0
count = collections.Counter()
for (n, f, i), (vas, ss) in sorted(gaps.items()):
    if not vas or not ss:
        continue
    if len(vas) != len(ss) or len({line[s][1] for s in ss}) < len(ss):
        count['unequal'] += len(vas)
        continue
    for a, s in zip(sorted(vas), sorted(ss, key=lambda s: line[s][1])):
        if TEST:
            if s in pair:
                right, wrong = right + (pair[s] == a), wrong + (pair[s] != a)
                if pair[s] != a:
                    print('wrong %08X (known %08X) %s:%d %s' % (a, pair[s], f.split('/')[-1], line[s][1], s[:90]))
        else:
            out.append((a, s, f.split('/')[-1], line[s][1]))
if TEST:
    print('right', right, 'wrong', wrong, dict(count))
else:
    with open(OUT, 'w', encoding='utf-8', newline='\n') as o:
        o.write('va\tsymbol\tevidence\n')
        for a, s, f, k in sorted(out):
            o.write('0x%08X\t%s\tsource order in %s\n' % (a, s, f))
    print('line pairs', len(out), dict(count))
