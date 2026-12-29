#!/usr/bin/env python3
"""Copy selected COMDAT functions out of object files into small object files.

The optimised build inlines most template members, so their instances have no symbol of
their own and cannot be compared or hooked. A second build of the same sources without
inlining (/Ob0) has every instance. This tool copies the instances that are asked for,
with everything they need that the main library does not define, and leaves the rest of
each object behind. All symbols that are not copied become undefined externals, so the
main library's versions are used.

A function that refers to a file static outside its own sections cannot be moved and is
left out.

usage: coff_subset.py <main.lib> <wanted.txt> <out-dir> <object>...
  wanted.txt: one decorated symbol per line
  <out-dir>/symbols.txt lists what the objects define and the main library does not
"""
import collections, glob, os, struct, sys
from concurrent.futures import ProcessPoolExecutor
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import hook_safety as H


class Obj:
    def __init__(self, path):
        b = self.b = open(path, 'rb').read()
        self.path = path
        mach, ns, _, so, n, op, _ = struct.unpack_from('<HHIIIHH', b, 0)
        assert mach == 0x14C and ns not in (0, 0xFFFF), path
        st = so + 18 * n
        self.sec = [struct.unpack_from('<8sIIIIIIHHI', b, 20 + op + 40 * i) for i in range(ns)]
        self.sym = []                                   # name, value, section, type, class, aux
        i = 0
        while i < n:
            nm, val, sc, ty, cl, na = struct.unpack_from('<8sIhHBB', b, so + 18 * i)
            if nm[:4] == b'\0\0\0\0':
                o = st + struct.unpack('<I', nm[4:])[0]
                nm = b[o:b.index(b'\0', o)]
            else:
                nm = nm.rstrip(b'\0')
            self.sym.append((nm.decode('latin1'), val, sc, ty, cl, b[so + 18 * (i + 1):so + 18 * (i + 1 + na)]))
            self.sym += [None] * na
            i += 1 + na
        self.sel = {}                                   # section -> (selection, associated section)
        self.define = {}                                # external name -> section
        self.children = collections.defaultdict(list)
        for s in self.sym:
            if not s or s[2] <= 0:
                continue
            name, val, sc, ty, cl, aux = s
            if cl == 3 and val == 0 and len(aux) >= 18 and sc not in self.sel and self.sec[sc - 1][9] & 0x1000:
                num, sel = struct.unpack_from('<HB', aux, 12)
                self.sel[sc] = (sel, num)
                if sel == 5:
                    self.children[num].append(sc)
            elif cl == 2 and self.sec[sc - 1][9] & 0x1000:
                self.define.setdefault(name, sc)

    def relocs(self, sc):
        s = self.sec[sc - 1]
        n, p = s[7], s[5]
        if s[9] & 0x01000000 and n == 0xFFFF:
            n = struct.unpack_from('<I', self.b, p)[0] - 1
            p += 10
        return [struct.unpack_from('<IIH', self.b, p + 10 * i) for i in range(n)]

    def skip(self, sc):
        return self.sec[sc - 1][0].startswith(b'.debug')

    def group(self, sc):
        """The section and the sections that go with it (exception tables, funclets)."""
        out, st = [], [sc]
        while st:
            c = st.pop()
            if c in out or self.skip(c):
                continue
            out.append(c)
            st += self.children[c]
        return out

    def need(self, name, have):
        """Sections for one symbol, or the name of the static that keeps it from moving."""
        if name not in self.define:
            return 'not a COMDAT here'
        secs, st = [], [self.define[name]]
        while st:
            top = st.pop()
            for c in self.group(top):
                if c in secs:
                    continue
                secs.append(c)
                for _, sx, _ in self.relocs(c):
                    n, val, d, ty, cl, aux = self.sym[sx]
                    if d <= 0 or d in secs:
                        continue
                    if cl == 2:
                        if n not in have:
                            if d not in self.sel:
                                return n
                            st.append(d)
                    elif d in self.sel and self.sel[d][0] == 5 and self.sel[d][1] in secs:
                        st.append(d)
                    elif d not in self.group(top):
                        return n
        return secs

    def write(self, secs, path):
        secs = sorted(secs)
        num = {s: i + 1 for i, s in enumerate(secs)}
        idx, recs, strs = {}, [], bytearray()

        def put(name, val, sc, ty, cl, aux=b''):
            e = name.encode('latin1')
            if len(e) > 8:
                f = struct.pack('<II', 0, 4 + len(strs))
                strs.extend(e + b'\0')
            else:
                f = e.ljust(8, b'\0')
            at = len(recs)
            recs.append(f + struct.pack('<IhHBB', val, sc, ty, cl, len(aux) // 18))
            recs.extend(aux[i:i + 18] for i in range(0, len(aux), 18))
            return at

        def ref(sx):
            if sx not in idx:
                name, val, sc, ty, cl, aux = self.sym[sx]
                if cl == 105:                           # weak external: keep the symbol it falls back to
                    tag, how = struct.unpack_from('<II', aux)
                    aux = struct.pack('<II', ref(tag), how) + aux[8:]
                    idx[sx] = put(name, 0, 0, ty, 105, aux)
                else:
                    idx[sx] = put(name, 0 if sc > 0 else val, 0 if sc > 0 else sc, ty, 2)
            return idx[sx]
        for i, s in enumerate(self.sym):                # keep the order: section symbol before the COMDAT symbol
            if s and s[2] in num:
                name, val, sc, ty, cl, aux = s
                if cl == 3 and val == 0 and sc in self.sel and name == self.sym_section_name(sc):
                    sel, a = self.sel[sc]
                    aux = aux[:12] + struct.pack('<HB', num[a] if sel == 5 else 0, sel) + aux[15:]
                idx[i] = put(name, val, num[sc], ty, cl, aux)
        body, heads = bytearray(), []
        base = 20 + 40 * len(secs)
        for sc in secs:
            nm, vs, va, rs, rp, _, _, _, _, ch = self.sec[sc - 1]
            assert not nm.startswith(b'/'), nm
            rel = self.relocs(sc)
            for off, sx, t in rel:
                ref(sx)
            data = self.b[rp:rp + rs] if rp else b''
            p = base + len(body) if rp else 0
            body += data
            rl = base + len(body) if rel else 0
            assert len(rel) < 0xFFFF
            body += b''.join(struct.pack('<IIH', off, idx[sx], t) for off, sx, t in rel)
            heads.append(struct.pack('<8sIIIIIIHHI', nm, vs, va, rs, p, rl, 0, len(rel), 0, ch & ~0x01000000))
        with open(path, 'wb') as f:
            f.write(struct.pack('<HHIIIHH', 0x14C, len(secs), 0, base + len(body), len(recs), 0, 0))
            f.write(b''.join(heads) + body + b''.join(recs) + struct.pack('<I', 4 + len(strs)) + strs)

    def sym_section_name(self, sc):
        return self.sec[sc - 1][0].rstrip(b'\0').decode('latin1')


def job(a):
    path, names, have, out = a
    o = Obj(path)
    secs, bad, ok = set(), [], []
    for n in names:
        r = o.need(n, have)
        if isinstance(r, str):
            bad.append((n, r))
        else:
            secs |= set(r)
            ok.append(n)
    if secs:
        o.write(secs, os.path.join(out, 'inst_' + os.path.basename(path)))
    return ok, bad, [n for n, c in o.define.items() if c in secs]


def defines(path):
    return path, [n for n in Obj(path).define]


def library_symbols(lib):
    b = open(lib, 'rb').read(200000000)
    n = struct.unpack_from('>I', b, 68)[0]              # first linker member
    size = int(b[8 + 48:8 + 58])
    return set(b[68 + 4 + 4 * n:68 + size].decode('latin1').split('\0'))


def main():
    lib, wanted, out, objs = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4:]
    objs = sorted(x for p in objs for x in (glob.glob(p) if '*' in p else [p]))
    os.makedirs(out, exist_ok=True)
    for f in glob.glob(os.path.join(out, 'inst_*.obj')):
        os.remove(f)
    have = library_symbols(lib)
    want = set(open(wanted).read().split()) - have
    todo, seen = collections.defaultdict(list), set()
    with ProcessPoolExecutor(12) as ex:
        for path, names in ex.map(defines, objs, chunksize=8):
            for n in names:
                if n in want and n not in seen:
                    seen.add(n)
                    todo[path].append(n)
        ok, bad, made = [], [], set()
        for a, b, c in ex.map(job, [(p, v, have, out) for p, v in todo.items()], chunksize=4):
            ok += a
            bad += b
            made |= set(c)
    with open(os.path.join(out, 'symbols.txt'), 'w', newline='\n') as f:
        f.write(''.join(n + '\n' for n in sorted(made - have)))
    print('wanted', len(want), 'copied', len(ok), 'left out', len(bad), 'not found', len(want - seen), 'objects', len(todo))
    for n, r in bad[:12]:
        print('  ', n[:90], '<-', r[:90])


if __name__ == '__main__':
    main()
