#!/usr/bin/env python3
"""Grow the hook set one library at a time.

Starts from no hooks. For each library (registry unit path .../library/<lib>/...) that has
hook candidates, runs the client with the accepted libraries plus this one. If the client
is still alive with no fatal and the UI has loaded (<cwd>/ui.log reaches MIN_UI_LINES within
--wait seconds; a healthy unhooked client writes 184 lines in about 2 s), the library is accepted. Prints and
writes the accepted and rejected lists.

usage: hook_libs.py --exe <SwgClient_r.exe> --cwd <game dir> [--wait 9] [--only lib,lib]
output: build/hooks/accepted_libs.txt, build/hooks/rejected_libs.txt
"""
import argparse, collections, csv, os, subprocess, sys, time

REPO = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..'))
LAUNCHER = os.path.join(REPO, 'build', 'recomp', 'Release', 'swgrecomp_launcher.exe')
OUT = os.path.join(REPO, 'build', 'hooks')


def lib_of(unit):
    parts = (unit or '').split('/')
    return parts[parts.index('library') + 1] if 'library' in parts else None


MIN_UI_LINES = 150
CLIENT_ARGS = ['--', '-s', 'SwgClient', 'allowMultipleInstances=1', '-s', 'ClientGame', 'skipSplash=1', 'skipIntro=1']   # straight to the login dialog
VISUAL_AT = 26      # seconds after launch at which the login dialog is compared
VISUAL = True       # compare the login dialog against <cwd>/../login_baseline.png when it exists
SETTLE = 8          # seconds the client must keep running after the UI has loaded


def ui_lines(cwd):
    try:
        return sum(1 for _ in open(os.path.join(cwd, 'ui.log'), errors='replace'))
    except OSError:
        return 0


def visual_ok(exe, cwd):
    """True when the login dialog matches the unhooked baseline (or no baseline exists)."""
    base = os.path.join(os.path.dirname(os.path.abspath(cwd)), 'login_baseline.png')
    if not os.path.exists(base):
        return True
    import hook_visual as HV
    from PIL import Image
    pid = HV.client_pid(os.path.basename(exe))
    img = HV.grab(pid) if pid else None
    if img is None:
        return False
    return HV.score(img, Image.open(base).convert('RGB')) < HV.THRESHOLD


def alive(exe, cwd, allow_vas, wait):
    allow = os.path.join(OUT, 'allow.txt')
    with open(allow, 'w') as f:
        f.write(chr(10).join('%08X' % v for v in allow_vas) + chr(10))
    log = os.path.join(os.path.dirname(exe), 'swgrecomp.log')
    if os.path.exists(log):
        os.remove(log)
    env = dict(os.environ, SWGRECOMP_CWD=cwd, SWGRECOMP_RANGE='all', SWGRECOMP_ALLOW=allow)
    env.pop('SWGRECOMP_SKIP', None)
    uilog = os.path.join(cwd, 'ui.log')
    if os.path.exists(uilog):
        os.remove(uilog)
    p = subprocess.Popen([LAUNCHER, exe] + CLIENT_ARGS, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    t0 = time.time()
    loaded = False
    while time.time() - t0 < wait and p.poll() is None:
        if ui_lines(cwd) >= MIN_UI_LINES:
            loaded = True
            break
        time.sleep(0.25)
    if loaded:
        t1 = time.time()
        while time.time() - t1 < SETTLE and p.poll() is None:
            time.sleep(0.25)
    ok = loaded and p.poll() is None
    if ok and VISUAL:
        while time.time() - t0 < VISUAL_AT and p.poll() is None:
            time.sleep(0.25)
        ok = p.poll() is None and visual_ok(exe, cwd)
    if p.poll() is None:
        subprocess.run(['taskkill', '/F', '/IM', os.path.basename(exe), '/T'],
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        p.wait()
    text = open(log, errors='replace').read() if os.path.exists(log) else ''
    return ok and 'FATAL-MSG' not in text and 'C0000005' not in text


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--exe', required=True)
    ap.add_argument('--cwd', required=True)
    ap.add_argument('--wait', type=float, default=20)
    ap.add_argument('--only', default='')
    a = ap.parse_args()

    unit = {}
    with open(os.path.join(REPO, 'symbols', 'functions.csv'), encoding='utf-8') as f:
        for r in csv.DictReader(f):
            if r['status'] == 'reconstructed':
                unit[int(r['va'], 16)] = r['unit']
    bylib = collections.defaultdict(list)
    for line in open(os.path.join(OUT, 'hooks_report.txt')):
        if line.startswith('0x'):
            va = int(line.split()[0], 16)
            lib = lib_of(unit.get(va))
            if lib:
                bylib[lib].append(va)
    order = sorted(bylib, key=lambda k: -len(bylib[k]))
    if a.only:
        order = [x for x in a.only.split(',') if x in bylib]

    acc, rej, allow = [], [], []
    for lib in order:
        if alive(a.exe, a.cwd, allow + bylib[lib], a.wait):
            acc.append(lib)
            allow += bylib[lib]
            print('ACCEPT %-32s %5d hooks (total %d)' % (lib, len(bylib[lib]), len(allow)))
        else:
            rej.append(lib)
            print('reject %-32s %5d hooks' % (lib, len(bylib[lib])))
        sys.stdout.flush()
    open(os.path.join(OUT, 'accepted_libs.txt'), 'w').write(chr(10).join(acc) + chr(10))
    open(os.path.join(OUT, 'rejected_libs.txt'), 'w').write(chr(10).join(rej) + chr(10))
    print('accepted %d libs / %d hooks; rejected %d libs' % (len(acc), len(allow), len(rej)))
    return 0


if __name__ == '__main__':
    sys.exit(main())
