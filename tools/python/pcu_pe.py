"""Shared PE helpers for the SWG client decomp tooling.

Only reads the target. Never writes to it. Requires `pefile`.
"""

from __future__ import annotations

import ctypes
import hashlib
import json
import re
import shutil
import struct
import subprocess
from dataclasses import dataclass
from pathlib import Path

import pefile

REPO_ROOT = Path(__file__).resolve().parents[2]
TARGET_LOCK = REPO_ROOT / "config" / "target.lock.json"


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest().upper()


def load_lock() -> dict:
    return json.loads(TARGET_LOCK.read_text(encoding="utf-8"))


def verify_target(path: Path) -> str:
    """Abort unless `path` is the hash-locked target."""
    lock = load_lock()
    digest = sha256_file(path)
    if digest != lock["sha256"].upper():
        raise SystemExit(
            f"target hash mismatch: {digest} != locked {lock['sha256']}; "
            "addresses in this repo are only valid for the locked binary"
        )
    return digest


@dataclass(frozen=True)
class Section:
    name: str
    va: int
    vsize: int
    raw: int
    rsize: int

    def contains(self, va: int) -> bool:
        return self.va <= va < self.va + self.vsize


class Image:
    def __init__(self, path: Path):
        self.path = path
        self.pe = pefile.PE(str(path), fast_load=True)
        self.data = self.pe.__data__
        self.base = self.pe.OPTIONAL_HEADER.ImageBase
        self.sections = [
            Section(
                s.Name.rstrip(b"\0").decode("ascii", "replace"),
                self.base + s.VirtualAddress,
                s.Misc_VirtualSize,
                s.PointerToRawData,
                s.SizeOfRawData,
            )
            for s in self.pe.sections
        ]

    def section(self, name: str) -> Section:
        return next(s for s in self.sections if s.name == name)

    def section_of(self, va: int) -> Section | None:
        return next((s for s in self.sections if s.contains(va)), None)

    def off(self, va: int) -> int | None:
        s = self.section_of(va)
        if s is None or va - s.va >= s.rsize:
            return None
        return s.raw + (va - s.va)

    def va_of(self, off: int) -> int | None:
        for s in self.sections:
            if s.raw <= off < s.raw + s.rsize:
                return s.va + (off - s.raw)
        return None

    def u32(self, va: int) -> int | None:
        o = self.off(va)
        if o is None or o + 4 > len(self.data):
            return None
        return struct.unpack_from("<I", self.data, o)[0]

    def cstr(self, va: int, limit: int = 512) -> str | None:
        o = self.off(va)
        if o is None:
            return None
        end = self.data.find(b"\0", o, o + limit)
        if end < 0:
            return None
        return self.data[o:end].decode("latin-1")

    def is_code(self, va: int) -> bool:
        return self.section(".text").contains(va)


_UNDNAME = None
_LLVM_UNDNAME = None
_LLVM_CACHE: dict[tuple[str, int], str] = {}


def _llvm_undname_tool() -> str | None:
    """Locate llvm-undname (non-Windows fallback for dbghelp)."""
    for cand in ["llvm-undname"] + [f"llvm-undname-{v}" for v in range(25, 13, -1)]:
        path = shutil.which(cand)
        if path:
            return path
    return None


def _dbghelp_style(s: str) -> str:
    """Rewrite llvm-undname spelling into dbghelp's (`a,b`, `> >`, `)const `)."""
    s = s.replace(", ", ",")
    while ">>" in s:
        s = s.replace(">>", "> >")
    s = re.sub(r"\) (const|volatile)\b", r")\1", s)
    s = s.replace("*const", "* const").replace("const,", "const ,")
    s = re.sub(r"\((__\w+) \*\)", r"(\1*)", s)
    if re.search(r"\)(const|volatile)$", s):
        s += " "
    return s


def _name_only(s: str) -> str:
    """Qualified name of a demangled function: drop specifiers, return type, parameters."""
    depth = 0
    cut = len(s)
    for i in range(len(s) - 1, -1, -1):
        c = s[i]
        if c == ")":
            depth += 1
        elif c == "(":
            depth -= 1
            if depth == 0:
                cut = i
                break
    head = s[:cut]
    if head.endswith("operator"):  # operator()
        head = s[: s.index("(", cut + 1)] if "(" in s[cut + 1:] else head + "()"
    m = re.search(r"((?:[\w~]+(?:<.*>)?::)*(?:operator.*|[\w~]+(?:<.*>)?))$", head)
    return m.group(1) if m else head


def _undecorate_llvm(name: str, flags: int) -> str:
    global _LLVM_UNDNAME
    if _LLVM_UNDNAME is None:
        _LLVM_UNDNAME = _llvm_undname_tool() or False
    if not _LLVM_UNDNAME:
        raise RuntimeError(
            "No MSVC demangler available: needs Windows dbghelp or llvm-undname on PATH"
        )
    key = (name, flags)
    if key in _LLVM_CACHE:
        return _LLVM_CACHE[key]
    type_only = bool(flags & 0x2000)
    arg = "." + name if type_only else name
    lines = subprocess.run(
        [_LLVM_UNDNAME, arg], capture_output=True, text=True, encoding="latin-1"
    ).stdout.splitlines()
    out = lines[1].strip() if len(lines) > 1 and lines[0].strip() == arg else ""
    if not out or out.startswith("error:"):
        res = name
    else:
        if type_only:
            out = out.replace(" `RTTI Type Descriptor Name'", "")
        res = _dbghelp_style(out)
        if flags & 0x1000:
            res = _name_only(res)
    _LLVM_CACHE[key] = res
    return res


def undecorate(name: str, flags: int = 0) -> str:
    """Demangle an MSVC name with the system dbghelp. Returns input on failure.

    Off Windows there is no dbghelp, so llvm-undname is used and its output
    is rewritten to dbghelp spelling; committed data must regenerate
    byte-identically either way.
    """
    global _UNDNAME
    if _UNDNAME is None:
        try:
            dbghelp = ctypes.WinDLL("dbghelp")
            fn = dbghelp.UnDecorateSymbolName
            fn.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_uint32, ctypes.c_uint32]
            fn.restype = ctypes.c_uint32
            _UNDNAME = fn
        except (OSError, AttributeError):
            _UNDNAME = False
    if not _UNDNAME:
        return _undecorate_llvm(name, flags)
    buf = ctypes.create_string_buffer(4096)
    n = _UNDNAME(name.encode("latin-1"), buf, len(buf), flags)
    return buf.value[:n].decode("latin-1") if n else name


UNDNAME_NAME_ONLY = 0x1000
UNDNAME_TYPE_DESCRIPTOR = 0x2800  # 32_BIT_DECODE | TYPE_ONLY


def demangle_type_descriptor(raw: str) -> str:
    """`.?AVFoo@Bar@@` -> `Bar::Foo`; templates handled by dbghelp."""
    s = undecorate(raw[1:], UNDNAME_TYPE_DESCRIPTOR)
    for prefix in ("class ", "struct ", "union "):
        if s.startswith(prefix):
            return s[len(prefix):]
    return s


def fmt_va(va: int | None) -> str:
    return "" if va is None else f"0x{va:08X}"
