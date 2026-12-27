#!/usr/bin/env python3
"""Make the file-private functions of a static library linkable by name.

usage: lib_open_statics.py <library.lib>          (the library is changed in place)

The hook table refers to rebuilt functions by their decorated name, and the linker finds a name
only when the symbol is external. A `static` function, or one in an unnamed namespace, is not:
its symbol has storage class 3. This changes the class to 2 (external) in every object file, one
byte per symbol, and writes the two index members of the archive again. No code byte changes.

Left alone: names that more than one object file defines (two different functions may share a name
when both are file-private), start-up and exit code of static variables (`??__E`, `??__F`), and
everything without a C++ name.
"""
import collections, struct, sys


def symbols(data):
    """(file offset of the storage class byte, name, class, offset of the member) of every defined code symbol"""
    o = 8
    while o < len(data):
        name = data[o:o + 16].decode('latin1').strip()
        size = int(data[o + 48:o + 58])
        b = o + 60
        o = b + size + (size & 1)
        if name in ('/', '//', '/<ECSYMBOLS>/', '/<XFGHASHMAP>/'):
            continue
        member = b - 60
        big = data[b:b + 4] == b'\0\0\xff\xff'
        if big:
            if struct.unpack_from('<H', data, b + 4)[0] < 2: continue     # an import member
            nsec, symoff, nsym = struct.unpack_from('<III', data, b + 44)
            sect0, step = b + 56, 20
        else:
            machine, nsec, _, symoff, nsym, opt, _ = struct.unpack_from('<HHIIIHH', data, b)
            if machine != 0x14C: continue
            sect0, step = b + 20 + opt, 18
        flags = [struct.unpack_from('<I', data, sect0 + 40 * i + 36)[0] for i in range(nsec)]
        strtab = b + symoff + nsym * step
        i = 0
        while i < nsym:
            p = b + symoff + i * step
            sect = struct.unpack_from('<i' if big else '<h', data, p + 12)[0]
            cls, aux = data[p + step - 2], data[p + step - 1]
            if sect > 0 and cls in (2, 3) and flags[sect - 1] & 0x20:
                if data[p:p + 4] == b'\0\0\0\0':
                    q = strtab + struct.unpack_from('<I', data, p + 4)[0]
                    n = data[q:data.index(b'\0', q)]
                else:
                    n = data[p:p + 8].rstrip(b'\0')
                yield p + step - 2, bytes(n), cls, member
            i += 1 + aux


def write(lib, data, opened):
    """write the archive with both index members made new; `opened`: (name, offset of its member)"""
    o, heads, body = 8, [], None
    while o < len(data):
        size = int(data[o + 48:o + 58]); n = data[o:o + 16].decode('latin1').strip()
        if n == '/': heads.append((o, size))
        elif body is None: body = o              # the long names member, or the first object
        o += 60 + size + (size & 1)
    a, _ = heads[0]; a += 60
    count = struct.unpack_from('>I', data, a)[0]
    offs = struct.unpack_from('>%dI' % count, data, a + 4)
    names = bytes(data[a + 4 + 4 * count:a - 60 + 60 + heads[0][1]]).split(b'\0')[:count]
    rows = sorted(list(zip(offs, names)) + [(m, n) for n, m in opened])
    text = sum(len(n) + 1 for _, n in rows)
    objs = sorted({m for m, _ in rows})
    s1, s2 = 4 + 4 * len(rows) + text, 4 + 4 * len(objs) + 4 + 2 * len(rows) + text
    assert len(objs) < 0x10000
    shift = 8 + 60 + s1 + (s1 & 1) + 60 + s2 + (s2 & 1) - body
    def head(at, size): return bytes(data[at:at + 48]) + b'%-10d' % size + bytes(data[at + 58:at + 60])
    one = struct.pack('>I', len(rows)) + struct.pack('>%dI' % len(rows), *(m + shift for m, _ in rows)) + b''.join(n + b'\0' for _, n in rows)
    index = {m: i + 1 for i, m in enumerate(objs)}
    by = sorted((n, m) for m, n in rows)
    two = (struct.pack('<I', len(objs)) + struct.pack('<%dI' % len(objs), *(m + shift for m in objs)) + struct.pack('<I', len(by))
           + struct.pack('<%dH' % len(by), *(index[m] for _, m in by)) + b''.join(n + b'\0' for n, _ in by))
    with open(lib, 'wb') as f:
        f.write(b'!<arch>\n')
        for (at, _), x in zip(heads, (one, two)): f.write(head(at, len(x)) + x + b'\n' * (len(x) & 1))
        f.write(data[body:])


def main():
    lib = sys.argv[1]
    data = bytearray(open(lib, 'rb').read())
    rows = list(symbols(data))
    owners = collections.defaultdict(set)
    for _, n, _, m in rows: owners[n].add(m)
    k = twice = 0; opened = []
    for at, n, cls, m in rows:
        if cls != 3 or not n.startswith(b'?') or n.startswith((b'??__E', b'??__F')): continue
        if len(owners[n]) > 1:
            twice += 1; continue
        data[at] = 2; k += 1; opened.append((n, m))
    print('file-private functions opened', k, 'left alone, name used twice', twice)
    if k: write(lib, data, opened)


if __name__ == '__main__':
    main()
