#!/usr/bin/env python3
"""Give symbols of unnamed namespaces external linkage in object files and static libraries.

The current compiler makes every function that is a member of an unnamed namespace, or a template
instance with a type of one, a static symbol. Tools that look at external symbols never see them:
all members of a map whose value type is private to one source file were missing that way. The
decorated names hold a hash of the source file (?A0x........), so they stay unique in the program.
Only the storage class byte changes. Run it on the library and on the objects without inlining.

usage: export_anonymous.py <file.obj|file.lib>...
"""
import glob, struct, sys
from concurrent.futures import ProcessPoolExecutor


def patch(b, o):
    """Patch the object that starts at offset o; the number of symbols changed."""
    mach, ns, _, so, n, op, _ = struct.unpack_from('<HHIIIHH', b, o)
    if mach != 0x14C or ns in (0, 0xFFFF):
        return 0
    st = o + so + 18 * n
    i = k = 0
    while i < n:
        p = o + so + 18 * i
        val, sc, ty, cl, na = struct.unpack_from('<IhHBB', b, p + 8)
        if cl == 3 and (sc > 0) and b[p:p + 4] == b'\0\0\0\0':
            q = st + struct.unpack_from('<I', b, p + 4)[0]
            nm = bytes(b[q:b.index(b'\0', q)])
            if nm[:1] == b'?' and b'?A0x' in nm and not nm.startswith(b'??_C') and not nm.startswith(b'??__'):
                b[p + 16] = 2
                k += 1
        i += 1 + na
    return k


def one(f):
    b = bytearray(open(f, 'rb').read())
    k = 0
    if b[:8] == b'!<arch>\n':
        p = 8
        while p + 60 <= len(b):
            name, size = bytes(b[p:p + 16]).rstrip(), int(b[p + 48:p + 58])
            if name not in (b'/', b'//'):
                k += patch(b, p + 60)
            p += 60 + size + (size & 1)
    else:
        k = patch(b, 0)
    if k:
        open(f, 'wb').write(b)
    return k


if __name__ == '__main__':
    files = [f for a in sys.argv[1:] for f in (glob.glob(a) if '*' in a else [a])]
    with ProcessPoolExecutor(12) as pool:
        r = list(pool.map(one, files, chunksize=16))
    print('files', len(files), 'changed', sum(1 for x in r if x), 'symbols', sum(r))
