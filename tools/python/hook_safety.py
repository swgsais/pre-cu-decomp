#!/usr/bin/env python3
"""Classify recompiled functions as safe to hook into the ORIGINAL process.

A hooked function runs in the DLL but shares the process with the original code.
Every global the recompiled code touches is a different copy from the original's,
so a function is unsafe when it (or any recompiled function it can reach) uses
writable data defined in the recompiled library. Calls to symbols the library does
not define go to the original image (stubs) and end the walk.

Reads the static library directly (needs /Gy: one COMDAT section per function).

A rebuilt function that has a known original (a "pair", gen_hooks.py --pairs-only) is a
boundary too: when it is not hooked itself, the DLL makes the rebuilt copy jump to the
original (SWGRECOMP_REV), so a caller's walk ends there. Pairs listed in the optional
bad file (different argument bytes) are not boundaries.

Data symbols listed in the optional bound file are the original's own copy at run time
(SWGRECOMP_BIND), so using them is safe.

usage: hook_safety.py <lib> <out.txt> [pairs.txt [bad-pairs.txt [bound-data.txt]]]
  out.txt: one decorated symbol per line, `safe` functions only
"""
import ctypes, struct, sys, collections

_dh = ctypes.WinDLL('dbghelp')


def is_undefined_data(name):
    """An undefined decorated C++ name that is a variable, not a function."""
    if not name.startswith('?') or name.startswith(('??_C@', '??_7', '??_R')):
        return False
    buf = ctypes.create_string_buffer(4096)
    return bool(_dh.UnDecorateSymbolName(name.encode(), buf, 4096, 0)) and b'(' not in buf.value


STD_MARK = '@std@@'
IMAGE_SCN_MEM_WRITE = 0x80000000
IMAGE_SCN_CNT_CODE = 0x20
IMAGE_SCN_LNK_COMDAT = 0x1000


def members(path):
    data = open(path, 'rb').read()
    assert data[:8] == b'!<arch>\n'
    pos = 8
    longnames = b''
    while pos + 60 <= len(data):
        name = data[pos:pos + 16].decode('latin1').strip()
        size = int(data[pos + 48:pos + 58])
        body = pos + 60
        if name == '//':
            longnames = data[body:body + size]
        elif name not in ('/', ''):
            yield name, data[body:body + size]
        pos = body + size + (size & 1)


def parse_obj(b):
    machine, nsec, _, symoff, nsym, optsz, _ = struct.unpack_from('<HHIIIHH', b, 0)
    if machine != 0x14C or nsec == 0 or nsec == 0xFFFF:
        return None
    strtab = symoff + nsym * 18
    strsize = struct.unpack_from('<I', b, strtab)[0]

    def sname(raw):
        if raw[:4] == bytes(4):
            off = struct.unpack_from('<I', raw, 4)[0]
            e = b.index(b'\0', strtab + off)
            return b[strtab + off:e].decode('latin1')
        return raw.rstrip(b'\0').decode('latin1')

    secs = []
    for i in range(nsec):
        o = 20 + optsz + i * 40
        nm, vs, va, rawsz, rawptr, relptr, lnptr, nrel, nln, ch = struct.unpack_from('<8sIIIIIIHHI', b, o)
        secs.append((sname(nm), ch, relptr, nrel))
    syms = []
    i = 0
    while i < nsym:
        o = symoff + i * 18
        raw = b[o:o + 8]
        value, sect, typ, cls, naux = struct.unpack_from('<IhHBB', b, o + 8)
        syms.append((sname(raw), value, sect, typ, cls))
        for _ in range(naux):
            syms.append(None)
        i += 1 + naux
    return secs, syms


def main():
    lib, out = sys.argv[1], sys.argv[2]
    boundary = set()
    if len(sys.argv) > 3:
        boundary = {l.split()[1] for l in open(sys.argv[3]) if len(l.split()) > 1}
        if len(sys.argv) > 4:
            boundary -= set(open(sys.argv[4]).read().split())
    bound = set(open(sys.argv[5]).read().split()) if len(sys.argv) > 5 else set()
    defsec = {}           # decorated name -> (obj id, section index)  (functions)
    sec_relocs = {}       # (obj id, section idx) -> list of target decorated names / section refs
    sec_info = {}         # (obj id, section idx) -> (name, characteristics)
    data_defined = set()  # decorated names defined in writable data sections
    ro_defined = set()    # decorated names defined in read-only data sections
    allobj = 0
    for mname, body in members(lib):
        parsed = parse_obj(body)
        if not parsed:
            continue
        secs, syms = parsed
        oid = allobj
        allobj += 1
        for si, (nm, ch, relptr, nrel) in enumerate(secs):
            sec_info[(oid, si + 1)] = (nm, ch)
            rl = []
            for r in range(nrel):
                vaddr, symidx, typ = struct.unpack_from('<IIH', body, relptr + r * 10)
                rl.append(symidx)
            sec_relocs[(oid, si + 1)] = rl
        # resolve relocation symbol indexes to (kind, key)
        for key, rl in list(sec_relocs.items()):
            if key[0] != oid:
                continue
            res = []
            for symidx in rl:
                s = syms[symidx]
                if s is None:
                    continue
                name, value, sect, typ, cls = s
                if sect > 0:
                    res.append(('sec', (oid, sect), name))
                else:
                    res.append(('ext', name, name))
            sec_relocs[key] = res
        for s in syms:
            if not s:
                continue
            name, value, sect, typ, cls = s
            if sect > 0 and cls == 2:
                nm, ch = sec_info[(oid, sect)]
                if ch & IMAGE_SCN_CNT_CODE:
                    defsec[name] = (oid, sect)
                elif ch & IMAGE_SCN_MEM_WRITE:
                    data_defined.add(name)
                else:
                    ro_defined.add(name)   # a constant in read-only data: its value is fixed at link time

    def writable(key):
        nm, ch = sec_info[key]
        return (not ch & IMAGE_SCN_CNT_CODE) and bool(ch & IMAGE_SCN_MEM_WRITE)

    # direct-unsafe sections: reference writable data (defined or comdat) or undefined data
    memo = {}

    def unsafe(key, stack):
        if key in memo:
            return memo[key]
        if key in stack:
            return False
        stack.add(key)
        bad = False
        for kind, tgt, name in sec_relocs.get(key, []):
            if name.startswith('??_7') and name not in bound:
                bad = True          # plants a recompiled vtable into objects the original code uses
                break
            if STD_MARK in name and not name.startswith('??_C'):
                bad = True
                break
            if name in boundary or name in bound:
                continue            # runs the original when not hooked itself / the original's data
            if (name.startswith('??_R0') or '__local_stdio_printf_options' in name
                    or '__local_stdio_scanf_options' in name or '__type_info_root_node' in name):
                continue            # type descriptors compare by name; printf and scanf options are CRT-local,
                                    # and so is the list of names that type_info::name() has allocated
            if kind == 'sec':
                if sec_info[tgt][1] & IMAGE_SCN_CNT_CODE:
                    if unsafe(tgt, stack):
                        bad = True
                        break
                elif writable(tgt):
                    bad = True
                    break
            else:
                if STD_MARK in name:
                    bad = True      # MSVC std:: layout differs from the target's STLport
                    break
                if name in data_defined:
                    bad = True
                    break
                d = defsec.get(name)
                if d is not None:
                    if unsafe(d, stack):
                        bad = True
                        break
                elif name not in ro_defined and is_undefined_data(name):
                    bad = True      # a variable nobody defines: the forced link leaves it at address 0
                    break
                # other undefined externals are original-image stubs or imports: boundary
        stack.discard(key)
        memo[key] = bad
        return bad

    sys.setrecursionlimit(1000000)
    safe = []
    for name, key in defsec.items():
        if not unsafe(key, set()):
            safe.append(name)
    with open(out, 'w') as f:
        for n in sorted(safe):
            f.write(n + chr(10))
    print('functions %d safe %d unsafe %d' % (len(defsec), len(safe), len(defsec) - len(safe)))


_LIB_SCOPE = {}


def own_scope(name):
    """True when the function itself lives in the standard library, not only its arguments."""
    if name not in _LIB_SCOPE:
        import ctypes
        b = ctypes.create_string_buffer(4096)
        n = b.value.decode('latin1') if ctypes.WinDLL('dbghelp').UnDecorateSymbolName(
            name.encode(), b, 4096, 0x1000) else name
        _LIB_SCOPE[name] = n.startswith(('_STL::', 'std::', 'stlp_std::'))
    return _LIB_SCOPE[name]


if __name__ == '__main__':
    main()
