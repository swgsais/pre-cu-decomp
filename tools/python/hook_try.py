#!/usr/bin/env python3
"""Run the hybrid client once with an allow list minus --exclude VAs and report the outcome.

usage: hook_try.py --exe <exe> --cwd <game dir> [--allow build/hooks/allow_extended.txt]
                   [--exclude 00B228C0,...] [--wait 40]
exit 0 = alive after --wait with no fatal/AV; prints the first CRASH line otherwise.
"""
import argparse, os, subprocess, sys, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import hook_libs as HL


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--exe', required=True)
    ap.add_argument('--cwd', required=True)
    ap.add_argument('--allow', default=os.path.join(HL.OUT, 'allow_extended.txt'))
    ap.add_argument('--exclude', default='')
    ap.add_argument('--wait', type=float, default=40)
    a = ap.parse_args()
    vas = [int(x, 16) for x in open(a.allow).read().split()]
    ex = {int(x, 16) for x in a.exclude.split(',') if x}
    vas = [v for v in vas if v not in ex]
    HL.SETTLE = a.wait
    ok = HL.alive(a.exe, a.cwd, vas, 120)
    log = os.path.join(os.path.dirname(a.exe), 'swgrecomp.log')
    text = open(log, errors='replace').read() if os.path.exists(log) else ''
    print('%s: %d hooks, excluded %d' % ('PASS' if ok else 'FAIL', len(vas), len(ex)))
    for l in text.splitlines():
        if 'CRASH' in l:
            print(l[:200]); break
    return 0 if ok else 1


if __name__ == '__main__':
    sys.exit(main())
