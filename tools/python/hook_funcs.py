#!/usr/bin/env python3
"""Function-level bisect inside rejected libraries.

Base set = hooks of the accepted libraries (build/hooks/allow.txt from hook_libs.py).
For each library in data/recomp/hook_libs_rejected.txt (or --only), find the hooks that
make the client fail the UI-load gate: test base + library; on failure bisect on the
library's hook list (prefix search), exclude the culprit, repeat. Hooks that pass are
added to the base. Culprits are written to build/hooks/func_culprits.csv; --max bounds
culprits per library (a library past --max is reported as hopeless).

usage: hook_funcs.py --exe <exe> --cwd <game dir> [--only lib,lib] [--max 25] [--wait 15]
"""
import argparse, csv, os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import hook_libs as HL

REPO = HL.REPO
OUT = HL.OUT


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--exe', required=True)
    ap.add_argument('--cwd', required=True)
    ap.add_argument('--wait', type=float, default=15)
    ap.add_argument('--max', type=int, default=25)
    ap.add_argument('--only', default='')
    ap.add_argument('--all', action='store_true', help='all libraries, empty base set')
    ap.add_argument('--from-allow', default='', help='treat this allow file as one group (empty base)')
    ap.add_argument('--settle', type=float, default=0, help='seconds to keep running after UI load')
    a = ap.parse_args()

    unit = {}
    with open(os.path.join(REPO, 'symbols', 'functions.csv'), encoding='utf-8') as f:
        for r in csv.DictReader(f):
            if r['status'] == 'reconstructed':
                unit[int(r['va'], 16)] = r['unit']
    names, bylib = {}, {}
    for line in open(os.path.join(OUT, 'hooks_report.txt')):
        if line.startswith('0x'):
            va = int(line.split()[0], 16)
            names[va] = line.split(None, 1)[1].strip()
            lib = HL.lib_of(unit.get(va))
            if lib:
                bylib.setdefault(lib, []).append(va)
    rej = [l.strip() for l in open(os.path.join(REPO, 'data', 'recomp', 'hook_libs_rejected.txt'))
           if l.strip() and not l.startswith('#')]
    if a.only:
        rej = a.only.split(',')
    if a.settle:
        HL.SETTLE = a.settle
    if a.from_allow:
        bylib = {'allow': [int(x, 16) for x in open(a.from_allow).read().split()]}
        rej = ['allow']
        a.all = True
    elif a.all:
        rej = list(bylib)
    rej.sort(key=lambda k: len(bylib.get(k, [])))
    base = [] if a.all else [int(x, 16) for x in open(os.path.join(OUT, 'allow_base.txt')).read().split()]
    if base and not HL.alive(a.exe, a.cwd, base, a.wait):
        print('base set fails the gate; run hook_libs.py first')
        return 2
    culprits = []
    for lib in rej:
        vas = list(bylib.get(lib, []))
        bad = []
        while True:
            cand = [v for v in vas if v not in bad]
            if HL.alive(a.exe, a.cwd, base + cand, a.wait):
                base += cand
                print('%-26s ok: %d hooks kept, %d culprits' % (lib, len(cand), len(bad)))
                break
            if len(bad) >= a.max:
                print('%-26s HOPELESS: >%d culprits' % (lib, a.max))
                break
            lo, hi = 0, len(cand)      # prefix lo good, prefix hi bad
            while hi - lo > 1:
                mid = (lo + hi) // 2
                if HL.alive(a.exe, a.cwd, base + cand[:mid], a.wait):
                    lo = mid
                else:
                    hi = mid
            v = cand[hi - 1]
            bad.append(v)
            culprits.append((v, names[v], lib))
            print('  %s culprit 0x%08X %s' % (lib, v, names[v]))
            sys.stdout.flush()
    with open(os.path.join(OUT, 'func_culprits.csv'), 'w', newline='') as f:
        w = csv.writer(f)
        w.writerow(['va', 'name', 'lib'])
        for v, n, l in culprits:
            w.writerow(['0x%08X' % v, n, l])
    open(os.path.join(OUT, 'allow_extended.txt'), 'w').write('\n'.join('%08X' % v for v in base) + '\n')
    print('extended allow set: %d hooks; %d culprits' % (len(base), len(culprits)))
    return 0


if __name__ == '__main__':
    sys.exit(main())
