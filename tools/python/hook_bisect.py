#!/usr/bin/env python3
"""Find hooks that crash the hybrid client, by bisecting the hook table.

Runs swgrecomp_launcher with SWGRECOMP_RANGE=0-k and a skip file, and treats the run
as good when the client is still alive after --wait seconds. Each crash is attributed
to the last entry of the smallest crashing prefix, added to the skip list, and the
search resumes from there. Output: a skip list (one VA per line) that the client
survives, plus per-VA notes.

usage: hook_bisect.py --exe <SwgClient_r.exe> --cwd <game dir> [--wait 8] [--max 50]
                      [--skip build/hooks/skip.txt] [--report build/hooks/hooks_report.txt]
"""
import argparse, os, subprocess, sys, time

REPO = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..'))
LAUNCHER = os.path.join(REPO, 'build', 'recomp', 'Release', 'swgrecomp_launcher.exe')


def alive_after(exe, cwd, hi, skip, wait):
    env = dict(os.environ, SWGRECOMP_CWD=cwd, SWGRECOMP_RANGE='0-%d' % hi, SWGRECOMP_SKIP=skip)
    p = subprocess.Popen([LAUNCHER, exe], env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    t0 = time.time()
    while time.time() - t0 < wait:
        if p.poll() is not None:
            return False, p.returncode
        time.sleep(0.25)
    subprocess.run(['taskkill', '/F', '/IM', os.path.basename(exe), '/T'],
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    p.wait()
    return True, 0


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--exe', required=True)
    ap.add_argument('--cwd', required=True)
    ap.add_argument('--wait', type=float, default=8)
    ap.add_argument('--max', type=int, default=50)
    ap.add_argument('--skip', default=os.path.join(REPO, 'build', 'hooks', 'skip.txt'))
    ap.add_argument('--report', default=os.path.join(REPO, 'build', 'hooks', 'hooks_report.txt'))
    a = ap.parse_args()

    vas = []
    for line in open(a.report):
        if line.startswith('0x'):
            vas.append(int(line.split()[0], 16))
    names = {int(l.split()[0], 16): l.split(None, 1)[1].strip() for l in open(a.report) if l.startswith('0x')}
    skip = []
    if os.path.exists(a.skip):
        skip = [int(x, 16) for x in open(a.skip).read().split()]
    low = 0
    for found in range(a.max):
        with open(a.skip, 'w') as f:
            f.write('\n'.join('%08X' % v for v in skip) + '\n')
        ok, rc = alive_after(a.exe, a.cwd, len(vas), a.skip, a.wait)
        if ok:
            print('client survives all %d hooks (skipping %d)' % (len(vas), len(skip)))
            return 0
        lo, hi = low, len(vas)            # prefix lo is good, prefix hi crashes
        while hi - lo > 1:
            mid = (lo + hi) // 2
            ok, _ = alive_after(a.exe, a.cwd, mid, a.skip, a.wait)
            if ok:
                lo = mid
            else:
                hi = mid
        culprit = vas[hi - 1]
        print('crash culprit #%d: index %d 0x%08X %s (exit 0x%X)' % (len(skip) + 1, hi - 1, culprit, names[culprit], rc & 0xFFFFFFFF))
        sys.stdout.flush()
        skip.append(culprit)
        low = hi - 1
    with open(a.skip, 'w') as f:
        f.write('\n'.join('%08X' % v for v in skip) + '\n')
    print('stopped after --max culprits; skip list has %d' % len(skip))
    return 1


if __name__ == '__main__':
    sys.exit(main())
