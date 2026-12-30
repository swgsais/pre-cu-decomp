#!/usr/bin/env python3
"""Login-flow gate against a running local server: does the hooked client reach the galaxy list?

usage: hook_login_gate.py --exe <exe> --cwd <dir> --pw-file <file> [--user <test-user>] [--exclude-areas a,b] [--exclude-file f] [--wait 70]
Builds an allow list from data/recomp/hook_allow.txt minus the registry areas / VAs given, launches the client with a
scripted login, and judges by the mean brightness of the screen centre: the galaxy list (teal panel) is bright, the
login dialog is dark. Prints PASS/FAIL and the brightness. Only the client window region is captured.
--no-focus runs the client off screen and feeds it keys through the hook DLL (nofocus.py), so the machine stays usable.
"""
import argparse, csv, os, subprocess, sys, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import hook_visual as hv
import nofocus
from PIL import ImageGrab, ImageStat

REPO = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..'))
LAUNCHER = os.path.join(REPO, 'build', 'recomp', 'Release', 'swgrecomp_launcher.exe')


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--exe', required=True); ap.add_argument('--cwd', required=True)
    ap.add_argument('--pw-file', required=True); ap.add_argument('--user', default='<test-user>')
    ap.add_argument('--exclude-areas', default=''); ap.add_argument('--exclude-file', default='')
    ap.add_argument('--wait', type=float, default=70); ap.add_argument('--no-hooks', action='store_true'); ap.add_argument('--crash-oracle', action='store_true'); ap.add_argument('--advance', action='store_true', help='press Enter on the galaxy list, then wait 15 s')
    ap.add_argument('--no-focus', action='store_true', help='do not touch the keyboard, mouse or foreground window')
    ap.add_argument('--launcher', default=LAUNCHER, help='launcher built next to the DLL to test')
    ap.add_argument('--allow-file', default=os.path.join(REPO, 'data', 'recomp', 'hook_allow.txt'), help='hooks to enable (default: the committed allow list)')
    ap.add_argument('--shots', default='', help='with --no-focus: folder that receives a capture at each step')
    ap.add_argument('--extra-frames', type=int, default=0, help='with --shots: keep capturing once a second, to compare idle gestures with a --no-hooks run')
    ap.add_argument('--control', default='', help='capture of an unhooked run at the same step; the figure on the creation screen must look alike')
    ap.add_argument('--control-max', type=float, default=15, help='largest mean grey-level difference that passes (idle pose about 9, missing figure about 36)')
    a = ap.parse_args()
    if a.no_focus and hv.client_pid('SWGEmu.exe'):
        raise SystemExit('SWGEmu.exe is already running; not touching it')
    allow = [x for x in open(a.allow_file).read().split() if not x.startswith('#')]
    areas = {x for x in a.exclude_areas.split(',') if x}
    ex = {x.strip().upper().removeprefix('0X') for x in open(a.exclude_file).read().split()} if a.exclude_file else set()
    area = {}
    for r in csv.DictReader(open(os.path.join(REPO, 'symbols', 'functions.csv'), encoding='utf-8')):
        area[int(r['va'], 16)] = r['area']
    keep = [x for x in allow if area.get(int(x, 16)) not in areas and x.upper() not in ex]
    pid = None
    def stop():
        if a.no_focus: nofocus.stop(pid)
        else: subprocess.run(['powershell', '-NoProfile', '-Command', 'Stop-Process -Name SWGEmu -Force -ErrorAction SilentlyContinue'])
    sf = os.path.join(REPO, 'build', 'hooks', 'allow_login.txt')
    open(sf, 'w').write('\n'.join(keep) + '\n')
    stop()
    lp = os.path.join(os.path.dirname(a.exe), 'swgrecomp.log')
    if os.path.exists(lp): os.remove(lp)        # stale CRASH lines would poison the oracle
    env = dict(os.environ, SWGRECOMP_CWD=a.cwd)
    env.pop('SWGRECOMP_RANGE', None); env.pop('SWGRECOMP_ALLOW', None)
    if not a.no_hooks and keep:
        env['SWGRECOMP_RANGE'] = 'all'; env['SWGRECOMP_ALLOW'] = sf
    # an empty set launches with no hook environment: an empty allow file means ALL hooks and range 0-0 is not 'none'
    keys = None
    if a.no_focus:
        env['SWGRECOMP_NOFOCUS'] = '1'
        keys = nofocus.Keys()
        env.setdefault('SWGRECOMP_RANGE', '0-0')      # --no-hooks still needs the DLL's input
    guard = nofocus.WindowGuard(a.exe) if a.no_focus else None
    if guard: guard.start()
    advanced = False
    pw = open(a.pw_file).read().strip()
    p = subprocess.Popen([os.path.abspath(a.launcher), a.exe, '--', '-s', 'SwgClient', 'allowMultipleInstances=1', '-s', 'ClientGame', 'skipSplash=1', 'skipIntro=1',
                          'autoConnectToLoginServer=1', 'loginClientID=' + a.user, 'loginClientPassword=' + pw],
                         env=env, stdout=subprocess.DEVNULL)
    end = time.time() + a.wait
    while time.time() < end and not (guard and guard.seen): time.sleep(0.2)
    pid = hv.client_pid('SWGEmu.exe')
    if guard and guard.seen: raise SystemExit('STOP window on screen: ' + guard.seen)
    if a.advance and pid and hv._find_window(pid):
        import ctypes
        if not a.no_focus: hv.grab(pid)
        import ctypes.wintypes as wt
        class KI(ctypes.Structure): _fields_ = [('wVk', wt.WORD), ('wScan', wt.WORD), ('dwFlags', wt.DWORD), ('time', wt.DWORD), ('dwExtraInfo', ctypes.c_size_t)]
        class MI(ctypes.Structure): _fields_ = [('dx', wt.LONG), ('dy', wt.LONG), ('mouseData', wt.DWORD), ('dwFlags', wt.DWORD), ('time', wt.DWORD), ('dwExtraInfo', ctypes.c_size_t)]
        class IU(ctypes.Union): _fields_ = [('ki', KI), ('mi', MI)]
        class INP(ctypes.Structure): _fields_ = [('type', wt.DWORD), ('u', IU)]
        u = ctypes.windll.user32; sc = u.MapVirtualKeyW(0x0D, 0)
        from PIL import ImageChops
        def snap():
            im = nofocus.capture(hv._find_window(pid)) if a.no_focus else ImageGrab.grab(bbox=(0, 0, 1920, 1080))
            if a.shots and a.no_focus: im.save(os.path.join(a.shots, '%d.png' % time.time()))
            return im.convert('L').resize((240, 135))
        def enter():
            if a.no_focus: keys.press(nofocus.RETURN); return
            for fl in (0x8, 0x8 | 0x2):     # SendInput scan codes reach DirectInput; keybd_event does not
                u.SendInput(1, ctypes.byref(INP(1, IU(ki=KI(0, sc, fl, 0, 0)))), ctypes.sizeof(INP)); time.sleep(0.15)
        base = snap(); advanced = False
        # the client swallows early Enters (the first only focuses the list): press until the screen changes
        for _ in range(6):
            if not a.no_focus: hv.grab(pid)
            enter(); time.sleep(8)
            if not hv.client_pid('SWGEmu.exe'): break
            # a slow Enter looks like a swallowed one: a second press then skips a page and fails the picture check
            for _ in range(3):
                advanced = ImageStat.Stat(ImageChops.difference(base, snap())).mean[0] > 8
                if advanced: break
                time.sleep(4)
            if advanced: break
            if guard and guard.seen: break
        pid = hv.client_pid('SWGEmu.exe')
    if guard and guard.seen: raise SystemExit('STOP window on screen: ' + guard.seen)
    figure = None
    if a.control and pid and hv._find_window(pid):
        from PIL import Image, ImageChops
        im = nofocus.capture(hv._find_window(pid)) if a.no_focus else ImageGrab.grab(bbox=(0, 0, 1920, 1080))
        part = lambda i: i.convert('L').resize((480, 270)).crop((110, 20, 200, 250))
        figure = ImageStat.Stat(ImageChops.difference(part(im), part(Image.open(a.control)))).mean[0]
    for n in range(a.extra_frames if a.no_focus and a.shots else 0):
        time.sleep(1)
        if guard and guard.seen: raise SystemExit('STOP window on screen: ' + guard.seen)
        w = hv._find_window(pid) if pid else None
        if not w: break
        nofocus.capture(w).convert('RGB').resize((960, 540)).save(os.path.join(a.shots, 'long_%03d.png' % n))
    verdict = 'FAIL(no client)'
    if not a.advance: advanced = True
    logp = os.path.join(os.path.dirname(a.exe), 'swgrecomp.log')
    crashed = os.path.exists(logp) and 'CRASH code' in open(logp, errors='replace').read()
    if a.crash_oracle:
        alive = bool(pid)
        verdict = 'PASS' if (alive and not crashed and (advanced if a.advance else True)) else 'FAIL'
        if a.control and (figure is None or figure > a.control_max): verdict = 'FAIL'
        stop()
        print('%s alive=%s crashed=%s advanced=%s hooks=%d%s' % (verdict, alive, crashed, advanced, len(keep), '' if figure is None else ' figure_diff=%.1f' % figure)); return
    if pid and hv._find_window(pid):
        if a.no_focus: im = nofocus.capture(hv._find_window(pid)).crop((300, 120, 1620, 860)).convert('L')
        else:
            hv.grab(pid)
            im = ImageGrab.grab(bbox=(300, 120, 1620, 860)).convert('L')
        m = ImageStat.Stat(im).mean[0]
        verdict = ('PASS' if m > 60 else 'FAIL') + ' brightness=%.1f' % m
    stop()
    print('%s hooks=%d excluded_areas=%s' % (verdict, 0 if a.no_hooks else len(keep), sorted(areas)))


if __name__ == '__main__':
    main()
