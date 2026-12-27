#!/usr/bin/env python3
"""Map vtables of classes in unnamed namespaces between the library and the original.

usage: hook_vtable_anon.py <original.exe> <library.lib> <out.tsv>   (run from the repository root)

Compiler 7.1 spells an unnamed namespace `?%<source path><number>@` inside a type descriptor, the
present compiler `?A0x<hash>@`. With both spellings replaced by one placeholder the rest of the
name is equal. Names that occur in several files (Listener, MyCallback) are told apart by the file
name in the original's spelling and the object that holds our symbol. The vtable follows from the
type descriptor: the complete object locator points at it, and the word before the vtable points
at the locator. Only the vtable at offset 0 is written, for `??_7X@@6B@` symbols.

The output has three columns: symbol, address, evidence. No source path of the original is written.
"""
import sys, re, os, struct, collections
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import hook_safety as H

BASE = 0x400000


def key(s):
    s = re.sub(r'\?%[^@]*@', '?A@', s)
    s = re.sub(r'\?A0x[0-9a-f]{8}@', '?A@', s)
    return s.replace('_S', 'G').replace('GTL@', '_STL@')


def long_names(lib):
    d, pos = open(lib, 'rb').read(), 8
    while pos + 60 <= len(d):
        size = int(d[pos + 48:pos + 58])
        if d[pos:pos + 16].strip() == b'//':
            return d[pos + 60:pos + 60 + size]
        pos += 60 + size + (size & 1)
    return b''


def main():
    exe, lib, out = sys.argv[1:4]
    d = open(exe, 'rb').read()
    where = collections.defaultdict(list)
    for m in re.finditer(rb'\.\?A[UV][ -~]*?\?%[ -~]*?@@\x00', d):
        s = m[0][:-1].decode('latin1')
        files = {os.path.basename(p.replace('\\', '/')).lower() for p in re.findall(r'\?%([^@]*?)\.cpp\d+@', s)}
        td = m.start() - 8 + BASE
        vt = []
        at = d.find(struct.pack('<I', td))
        while at >= 0:
            sig, off, cd = struct.unpack_from('<III', d, at - 12)
            if at % 4 == 0 and sig == 0 and off == 0 and cd == 0:
                col = struct.pack('<I', at - 12 + BASE)
                p = d.find(col)
                while p >= 0:
                    if p % 4 == 0:
                        vt.append(p + 4 + BASE)
                    p = d.find(col, p + 1)
            at = d.find(struct.pack('<I', td), at + 1)
        if len(vt) == 1:
            where[key(s[4:])].append((files, vt[0]))
    ours = collections.defaultdict(set)
    names = long_names(lib)
    for name, b in H.members(lib):
        if re.match(r'/\d+$', name):
            i = int(name[1:])
            name = re.split(rb'[\x00\n]', names[i:i + 1000])[0].decode('latin1')
        unit = re.split(r'[\\/]', name)[-1].lower()
        unit = re.sub(r'\.obj/?$', '', unit)
        for m in re.finditer(rb'\?\?_7[!-~]*?@\?A0x[0-9a-f]{8}@[!-~]*?@6B@(?=\x00)', b):
            ours[m[0].decode('latin1')].add(unit)
    rows, why = [], collections.Counter()
    for s, units in sorted(ours.items()):
        c = where.get(key(s[4:-3]), [])
        if len(c) > 1:
            c = [x for x in c if x[0] & units]
        elif c and c[0][0] and not c[0][0] & units:
            why['only candidate is of another file'] += 1
            continue
        if len(c) != 1:
            why['no original' if not c else 'several originals'] += 1
            continue
        rows.append((s, c[0][1], 'type descriptor of the same class in an unnamed namespace'))
    used = collections.Counter(a for _, a, _ in rows)
    with open(out, 'w', newline='\n') as f:
        f.write('symbol\tva\tevidence\n')
        for s, a, e in rows:
            if used[a] == 1:
                f.write('%s\t0x%08X\t%s\n' % (s, a, e))
            else:
                why['address claimed twice'] += 1
    print('unnamed-namespace vtables', len(ours), 'mapped', sum(1 for _, a, _ in rows if used[a] == 1), dict(why))


if __name__ == '__main__':
    main()
