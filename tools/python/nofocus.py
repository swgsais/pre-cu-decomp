"""Drive the client without the keyboard, mouse or foreground window (Windows only).

The hook DLL's no-focus mode (SWGRECOMP_NOFOCUS=1, recomp/hooks/hook_main.cpp) keeps the
window off screen and inactive and reads key events from the shared section
Local\\swgrecomp_keys. This module writes those events, reads the picture from the client's back buffer
and stops only the client it was given.
"""
import ctypes, ctypes.wintypes as wt, mmap, os, struct, subprocess, threading, time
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


_FRAME_HEAD = 32
_frame = None


def client_frame(wait=6.0):
    """The client's own back buffer, copied by the hook DLL before it is presented. None if it does not answer."""
    global _frame
    if _frame is None: _frame = mmap.mmap(-1, _FRAME_HEAD + 1920 * 1200 * 4, tagname='Local\\swgrecomp_frame')
    want = (struct.unpack_from('<i', _frame, 0)[0] + 1) & 0x3FFFFFFF
    struct.pack_into('<i', _frame, 0, want)
    end = time.time() + wait
    while time.time() < end:
        done, w, h, result = struct.unpack_from('<4i', _frame, 4)
        if done == want:
            if result < 0 or not w: return None
            return Image.frombuffer('RGB', (w, h), _frame[_FRAME_HEAD:_FRAME_HEAD + w * h * 4], 'raw', 'BGRX', 0, 1)
        time.sleep(0.05)
    return None


def capture(hwnd):
    """The client's picture: its back buffer, or what Windows has drawn of the window if that is not available."""
    im = client_frame()
    return im if im is not None else window_picture(hwnd)


def window_picture(hwnd):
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


class WindowGuard(threading.Thread):
    """Stops the client the moment one of its windows can be seen or is in front.

    The no-focus mode works by patches inside the client, and a change in the hook DLL can break it. This
    check runs outside the client, so a broken build costs one test run and nothing on screen. Only a
    process that runs exactly `exe` is looked at.
    """

    def __init__(self, exe, limit=240):
        super().__init__(daemon=True)
        self.limit = limit          # seconds; a client that hangs also blocks PrintWindow, so it is stopped then
        self.exe, self.seen, self.done = os.path.normcase(os.path.abspath(exe)), '', threading.Event()

    def _runs_exe(self, pid):
        k = ctypes.WinDLL('kernel32')
        k.OpenProcess.restype = ctypes.c_void_p
        h = k.OpenProcess(0x1000, False, pid)                # PROCESS_QUERY_LIMITED_INFORMATION
        if not h: return False
        buf, n = ctypes.create_unicode_buffer(1024), wt.DWORD(1024)
        ok = k.QueryFullProcessImageNameW(ctypes.c_void_p(h), 0, buf, ctypes.byref(n))
        k.CloseHandle(ctypes.c_void_p(h))
        return bool(ok) and os.path.normcase(buf.value) == self.exe

    def run(self):
        u = ctypes.WinDLL('user32')
        u.GetForegroundWindow.restype = ctypes.c_void_p
        known = {}
        proc = ctypes.WINFUNCTYPE(wt.BOOL, ctypes.c_void_p, wt.LPARAM)
        def look(h, _):
            if not u.IsWindowVisible(ctypes.c_void_p(h)): return True
            pid = wt.DWORD(); u.GetWindowThreadProcessId(ctypes.c_void_p(h), ctypes.byref(pid))
            if pid.value not in known: known[pid.value] = self._runs_exe(pid.value)
            if not known[pid.value]: return True
            r = wt.RECT(); u.GetWindowRect(ctypes.c_void_p(h), ctypes.byref(r))
            x, y, w, t = (u.GetSystemMetrics(i) for i in (76, 77, 78, 79))      # the whole desktop
            shown = r.left < x + w and r.right > x and r.top < y + t and r.bottom > y and r.right > r.left and r.bottom > r.top
            if shown or u.GetForegroundWindow() == h:
                stop(pid.value)
                self.seen = 'window at %d,%d,%d,%d%s' % (r.left, r.top, r.right, r.bottom, '' if shown else ' in front')
                return False
            return True
        cb = proc(look)
        end = time.time() + self.limit
        while not self.done.is_set() and not self.seen:
            u.EnumWindows(cb, 0)
            if time.time() > end:
                for p in [p for p, ours in known.items() if ours]: stop(p)
                return
            self.done.wait(0.03)
