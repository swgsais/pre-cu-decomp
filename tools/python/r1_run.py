#!/usr/bin/env python3
"""R1 differential run: original vs recompiled functions inside the live client process.

For every hook-table entry whose registry unit path contains --unit, the DLL (SWGRECOMP_R1=1)
calls the original and the recompiled function with identical state and compares results
(see recomp/hooks/hook_main.cpp). Output: build/r1_report.txt and a summary.

usage: r1_run.py --exe <exe> --cwd <game dir> --unit sharedMath [--allow data/recomp/hook_allow.txt]
Evidence only: a MATCH means identical results on 6 synthetic argument patterns; it does not by itself
promote a row to `verified` (docs/methodology.md R1 needs real inputs for the unit).
"""
import argparse, csv, os, subprocess, sys, time, collections

REPO = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..'))
LAUNCHER = os.path.join(REPO, 'build', 'recomp', 'Release', 'swgrecomp_launcher.exe')


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--exe', required=True)
    ap.add_argument('--cwd', required=True)
    ap.add_argument('--unit', required=True)
    ap.add_argument('--allow', default=os.path.join(REPO, 'data', 'recomp', 'hook_allow.txt'))
    ap.add_argument('--timeout', type=float, default=120)
    a = ap.parse_args()
    allow = {int(x, 16) for x in open(a.allow).read().split()}
    names, sel = {}, []
    for r in csv.DictReader(open(os.path.join(REPO, 'symbols', 'functions.csv'), encoding='utf-8')):
        va = int(r['va'], 16)
        if r['status'] == 'reconstructed' and va in allow and a.unit in r['unit']:
            sel.append(va); names[va] = r['name']
    sf = os.path.join(REPO, 'build', 'hooks', 'allow_r1.txt')
    log = os.path.join(os.path.dirname(a.exe), 'swgrecomp.log')
    rows, cnt, crashed = {}, collections.Counter(), []
    remaining = list(sel)
    for _ in range(400):                          # resume past entries that kill the client
        if not remaining:
            break
        open(sf, 'w').write('\n'.join('%08X' % v for v in remaining) + '\n')
        if os.path.exists(log): os.remove(log)
        env = dict(os.environ, SWGRECOMP_CWD=a.cwd, SWGRECOMP_R1='1', SWGRECOMP_ALLOW=sf)
        env.pop('SWGRECOMP_RANGE', None)
        p = subprocess.Popen([LAUNCHER, a.exe, '--', '-s', 'ClientGame', 'skipSplash=1', 'skipIntro=1'], env=env,
                             stdout=subprocess.DEVNULL)
        t0 = time.time()
        while p.poll() is None and time.time() - t0 < a.timeout:
            time.sleep(0.5)
        if p.poll() is None:
            subprocess.run(['taskkill', '/F', '/PID', str(p.pid), '/T'], stdout=subprocess.DEVNULL)
        text = open(log, errors='replace').read() if os.path.exists(log) else ''
        seen = []
        for l in text.splitlines():
            if l.startswith('R1 ') and 'match=' in l:
                f = l.split(); va = int(f[1], 16)
                m, x, fa, ro = (int(t.split('=')[1]) for t in f[2:6])
                v = 'MISMATCH' if x else ('RETONLY' if ro and not m else ('MATCH' if m or ro else 'INCONCLUSIVE'))
                rows[va] = (names.get(va, '?'), v, m, x, fa, ro); seen.append(va)
        if 'R1 done' in text:
            break
        # first remaining entry without a report is the one that killed the client
        todo = [v for v in remaining if v not in rows]
        if not todo:
            break
        crashed.append(todo[0]); rows[todo[0]] = (names.get(todo[0], '?'), 'CRASHED', 0, 0, 0, 0)
        remaining = todo[1:]
    for va, r in rows.items(): cnt[r[1]] += 1
    rows = [(va,) + r for va, r in rows.items()]
    out = os.path.join(REPO, 'build', 'r1_report.txt')
    with open(out, 'w') as f:
        for va, n, v, m, x, fa, ro in sorted(rows):
            f.write('%08X %-12s match=%d mismatch=%d fault=%d retonly=%d %s\n' % (va, v, m, x, fa, ro, n))
    print('selected %d, reported %d, crashed %d' % (len(sel), len(rows), len(crashed)), dict(cnt))
    return 0


if __name__ == '__main__':
    sys.exit(main())
