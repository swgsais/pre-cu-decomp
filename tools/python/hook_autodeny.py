#!/usr/bin/env python3
"""Iteratively deny hooks that crash the hybrid client, using the crash log.

Each round runs the client with the current skip list. The hook DLL logs every
access violation with the faulting address and an ebp return chain. The first
address inside the DLL that resolves (through the linker map) to a hooked function
is added to the skip list. Stops when the client survives --wait seconds, when a
crash has no DLL frame, or after --rounds.

usage: hook_autodeny.py --exe <SwgClient_r.exe> --cwd <game dir>
                        [--rounds 60] [--wait 12] [--skip build/hooks/skip.txt]
"""
import argparse, bisect, ctypes, os, re, subprocess, sys, time

REPO = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..'))
LAUNCHER = os.path.join(REPO, 'build', 'recomp', 'Release', 'swgrecomp_launcher.exe')
MAP = os.path.join(REPO, 'build', 'recomp', 'Release', 'swgrecomp.map')
REPORT = os.path.join(REPO, 'build', 'hooks', 'hooks_report.txt')
PREFERRED_BASE = 0x10000000
_dh = ctypes.WinDLL('dbghelp')


def undecorate(s):
    b = ctypes.create_string_buffer(4096)
    return b.value.decode('latin1') if _dh.UnDecorateSymbolName(s.encode(), b, 4096, 0x1000) else s


def load_map():
    ent = []
    pat = re.compile(r'\s+[0-9a-f]{4}:[0-9a-f]{8}\s+(\S+)\s+([0-9a-f]{8})\s')
    for line in open(MAP, errors='replace'):
        m = pat.match(line)
        if m:
            ent.append((int(m[2], 16), m[1]))
    ent.sort()
    return [e[0] for e in ent], [e[1] for e in ent]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--exe', required=True)
    ap.add_argument('--cwd', required=True)
    ap.add_argument('--rounds', type=int, default=60)
    ap.add_argument('--wait', type=float, default=12)
    ap.add_argument('--skip', default=os.path.join(REPO, 'build', 'hooks', 'skip.txt'))
    a = ap.parse_args()

    name_to_va = {}
    for line in open(REPORT):
        if line.startswith('0x'):
            va, nm = line.split(None, 1)
            name_to_va[nm.strip()] = int(va, 16)
    keys, syms = load_map()
    # start address (preferred base) of every hook target; the function containing a frame
    # is the nearest hook target at or below it
    sym_addr = dict(zip(syms, keys))
    hook_starts = []
    for line in open(os.path.join(REPO, 'build', 'hooks', 'hooks_symbols.txt')):
        va, sym = line.split()
        if sym in sym_addr:
            hook_starts.append((sym_addr[sym], int(va, 16), sym))
    hook_starts.sort()
    hook_keys = [h[0] for h in hook_starts]
    skip = []
    if os.path.exists(a.skip):
        skip = [int(x, 16) for x in open(a.skip).read().split()]
    log = os.path.join(os.path.dirname(a.exe), 'swgrecomp.log')

    for rnd in range(a.rounds):
        with open(a.skip, 'w') as f:
            f.write(chr(10).join('%08X' % v for v in skip) + chr(10))
        if os.path.exists(log):
            os.remove(log)
        env = dict(os.environ, SWGRECOMP_CWD=a.cwd, SWGRECOMP_RANGE='all', SWGRECOMP_SKIP=a.skip)
        p = subprocess.Popen([LAUNCHER, a.exe], env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        t0 = time.time()
        while time.time() - t0 < a.wait and p.poll() is None:
            time.sleep(0.25)
        survived = p.poll() is None
        if survived:
            subprocess.run(['taskkill', '/F', '/IM', os.path.basename(a.exe), '/T'],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            p.wait()
        text = open(log, errors='replace').read() if os.path.exists(log) else ''
        crashes = [l for l in text.splitlines() if l.startswith('CRASH')]
        if survived and not crashes:
            print('round %d: client survived %.0fs, no access violations (skipping %d)' % (rnd, a.wait, len(skip)))
            return 0
        culprit = None
        for line in crashes:
            m = re.search(r'dll base ([0-9A-F]+)', line)
            if not m:
                continue
            base = int(m[1], 16)
            addrs = [int(x, 16) for x in re.findall(r'eip=([0-9A-F]+)', line)]
            addrs += [int(x, 16) for x in re.findall(r'(?:ret|st)=([0-9A-F]+)', line)]
            for ad in addrs:
                if base <= ad < base + 0x1800000:
                    rel = PREFERRED_BASE + ad - base
                    j = bisect.bisect_right(hook_keys, rel) - 1
                    i = bisect.bisect_right(keys, rel) - 1
                    # same function only if no other public symbol starts between them
                    if j >= 0 and keys[i] == hook_keys[j] and hook_starts[j][1] not in skip:
                        culprit = (hook_starts[j][1], undecorate(hook_starts[j][2]))
                        break
            if culprit:
                break
        if not culprit and survived:
            print('round %d: client survived; %d first-chance exceptions, none in hooked code (skipping %d)' % (rnd, len(crashes), len(skip)))
            return 0
        if not culprit:
            print('round %d: crash without a new hooked frame; stopping' % rnd)
            print('\n'.join(crashes[:2]))
            return 1
        skip.append(culprit[0])
        print('round %d: deny 0x%08X %s (%d crash lines, survived=%s)' % (rnd, culprit[0], culprit[1], len(crashes), survived))
        sys.stdout.flush()
    with open(a.skip, 'w') as f:
        f.write(chr(10).join('%08X' % v for v in skip) + chr(10))
    return 1


if __name__ == '__main__':
    sys.exit(main())
