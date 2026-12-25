"""Drive the client without the keyboard, mouse or foreground window (Windows only).

The hook DLL's no-focus mode (SWGRECOMP_NOFOCUS=1, recomp/hooks/hook_main.cpp) keeps the
window off screen and inactive and reads key events from the shared section
Local\\swgrecomp_keys. This module writes those events, captures the window with PrintWindow
and stops only the client it was given.
"""
import ctypes, ctypes.wintypes as wt, mmap, struct, subprocess, time
from PIL import Image

RETURN, ESCAPE, TAB, SPACE, UP, DOWN = 0x1C, 0x01, 0x0F, 0x39, 0xC8, 0xD0     # DIK codes
_SLOTS = 256


class Keys:
    """Create before starting the client, so that both sides share the section."""

    def __init__(self):
        self.m = mmap.mmap(-1, 4 + 4 * _SLOTS, tagname='Local\\swgrecomp_keys')

    def _put(self, ev):
        head = struct.unpack_from('<i', self.m, 0)[0]
        struct.pack_into('<I', self.m, 4 + 4 * (head & (_SLOTS - 1)), ev)
        struct.pack_into('<i', self.m, 0, head + 1)          # publish after the event is written

    def press(self, code, hold=0.08):
        self._put(code | 0x80000000)
        time.sleep(hold)
        self._put(code)


def capture(hwnd):
    """The window's own pixels as an RGB image, wherever the window is."""
    u, g = ctypes.WinDLL('user32'), ctypes.WinDLL('gdi32')
    for f in (u.GetDC, g.CreateCompatibleDC, g.CreateCompatibleBitmap, g.SelectObject):
        f.restype = ctypes.c_void_p
    r = wt.RECT()
    u.GetWindowRect(wt.HWND(hwnd), ctypes.byref(r))
    w, h = r.right - r.left, r.bottom - r.top
    screen = ctypes.c_void_p(u.GetDC(None))
    dc = ctypes.c_void_p(g.CreateCompatibleDC(screen))
    bmp = ctypes.c_void_p(g.CreateCompatibleBitmap(screen, w, h))
    old = ctypes.c_void_p(g.SelectObject(dc, bmp))
    ok = u.PrintWindow(wt.HWND(hwnd), dc, 2)                 # PW_RENDERFULLCONTENT
    g.SelectObject(dc, old)
    info = ctypes.create_string_buffer(struct.pack('<IiiHHIIiiII', 40, w, -h, 1, 32, 0, 0, 0, 0, 0, 0))
    buf = ctypes.create_string_buffer(w * h * 4)
    g.GetDIBits(dc, bmp, 0, h, buf, info, 0)
    g.DeleteObject(bmp)
    g.DeleteDC(dc)
    u.ReleaseDC(None, screen)
    return Image.frombuffer('RGB', (w, h), buf, 'raw', 'BGRX', 0, 1) if ok else None


def stop(pid):
    if pid:
        subprocess.run(['taskkill', '/F', '/PID', str(pid)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
