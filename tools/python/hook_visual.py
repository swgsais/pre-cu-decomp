#!/usr/bin/env python3
"""Pixel oracle for the hybrid client's login dialog.

`grab(pid)` brings the client window to the front and returns the login-dialog crop.
`score(img, baseline)` is the fraction of pixels differing by more than 40/255 in any channel.
A healthy hooked client scores below THRESHOLD against an unhooked baseline; the failure
that motivated this (strings shown as "[UI]:CPT_LOGIN" etc.) scores well above it.

usage: hook_visual.py baseline --exe <exe> --cwd <dir> [--out <png>]   record the unhooked baseline
       hook_visual.py score <png> <png>                                compare two captures
The baseline lives outside the repo (default: <cwd>/../login_baseline.png).
"""
import argparse, ctypes, ctypes.wintypes as wt, os, subprocess, sys, time
from PIL import Image, ImageChops, ImageGrab

BOX = (780, 360, 1140, 580)      # login dialog at 1920x1080, window at 0,0
THRESHOLD = 0.002   # good captures score 0.0000, string-lookup failures about 0.0066
user32 = ctypes.windll.user32


def _find_window(pid):
    found = []
    cb = ctypes.WINFUNCTYPE(wt.BOOL, wt.HWND, wt.LPARAM)(
        lambda h, _: (found.append(h) if _owner(h) == pid and user32.IsWindowVisible(h) else None) or True)
    user32.EnumWindows(cb, 0)
    return found[0] if found else None


def _owner(h):
    p = wt.DWORD()
    user32.GetWindowThreadProcessId(h, ctypes.byref(p))
    return p.value


def client_pid(image_name):
    out = subprocess.run(['tasklist', '/FI', 'IMAGENAME eq ' + image_name, '/FO', 'CSV', '/NH'],
                         capture_output=True, text=True).stdout
    for line in out.splitlines():
        parts = line.replace('"', '').split(',')
        if len(parts) > 1 and parts[0].lower() == image_name.lower():
            return int(parts[1])
    return None


def grab(pid):
    h = _find_window(pid)
    if not h:
        return None
    user32.SetWindowPos(h, wt.HWND(-1), 0, 0, 0, 0, 3)     # HWND_TOPMOST, NOMOVE|NOSIZE
    user32.SetForegroundWindow(h)
    time.sleep(1.5)
    return ImageGrab.grab(bbox=BOX).convert('RGB')


def score(a, b):
    d = ImageChops.difference(a, b).convert('L').point(lambda v: 255 if v > 40 else 0)
    return d.histogram()[255] / float(a.size[0] * a.size[1])


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest='cmd', required=True)
    b = sub.add_parser('baseline')
    b.add_argument('--exe', required=True)
    b.add_argument('--cwd', required=True)
    b.add_argument('--out')
    s = sub.add_parser('score')
    s.add_argument('a')
    s.add_argument('b')
    a = ap.parse_args()
    if a.cmd == 'score':
        print('%.4f' % score(Image.open(a.a).convert('RGB'), Image.open(a.b).convert('RGB')))
        return 0
    here = os.path.dirname(os.path.abspath(__file__))
    sys.path.insert(0, here)
    import hook_libs as HL
    out = a.out or os.path.join(os.path.dirname(os.path.abspath(a.cwd)), 'login_baseline.png')
    env = dict(os.environ, SWGRECOMP_CWD=a.cwd)
    env.pop('SWGRECOMP_RANGE', None); env.pop('SWGRECOMP_ALLOW', None)
    p = subprocess.Popen([HL.LAUNCHER, a.exe] + HL.CLIENT_ARGS, env=env, stdout=subprocess.DEVNULL)
    time.sleep(28)
    pid = client_pid(os.path.basename(a.exe))
    img = grab(pid) if pid else None
    subprocess.run(['taskkill', '/F', '/IM', os.path.basename(a.exe), '/T'], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    if img is None:
        print('no client window'); return 1
    img.save(out)
    print('baseline saved to', out)
    return 0


if __name__ == '__main__':
    sys.exit(main())
