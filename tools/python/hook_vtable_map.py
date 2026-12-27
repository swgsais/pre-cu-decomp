#!/usr/bin/env python3
"""Map the vtable symbols of the hook DLL to the original's vtables through RTTI.

usage: hook_vtable_map.py <symbol-list>... <out.tsv>   (run from the repository root)

A symbol list is any text file that names the vtable symbols: the DLL's map file, or the
library's symbol list. Use the library's: a function that needs a vtable is only linked into the
DLL once the vtable is known to be mapped, so the map file alone never shows the missing ones.

Reads data/rtti/classes.csv, vtables.csv and bases.csv (observed in the original executable).
A symbol `X::vftable` is mapped when the original has exactly one vtable for class X. A symbol
`X::vftable{for B}` is mapped when B is listed once as a non-virtual base of X and exactly one
vtable of X sits at that base's offset. Everything else is left out.

Rows of data/recomp/vtable_anon.tsv (written by hook_vtable_anon.py: classes in unnamed namespaces)
and data/recomp/vtable_manual.tsv (read by hand, with the evidence) are added at the end and win.
"""
import os, sys, re, csv, ctypes, collections

_dh = ctypes.WinDLL('dbghelp')


def und(sym):
    buf = ctypes.create_string_buffer(4096)
    return buf.value.decode('latin1') if _dh.UnDecorateSymbolName(sym.encode(), buf, 4096, 0) else None


def norm(s):
    # the original's RTTI spells the wide character type `unsigned short`
    return re.sub(r'\s+', ' ', s.replace('char16_t', 'unsigned short').replace(' >', '>').replace(', ', ',')).strip()


def main():
    *lists, out = sys.argv[1:]
    vt = collections.defaultdict(list)
    for r in csv.DictReader(open('data/rtti/vtables.csv', encoding='utf-8')):
        vt[norm(r['class'])].append((int(r['subobject_offset']), int(r['vtable'], 16)))
    bases = collections.defaultdict(list)
    for r in csv.DictReader(open('data/rtti/bases.csv', encoding='utf-8')):
        bases[(norm(r['class']), norm(r['base']))].append((int(r['mdisp']), r['virtual'] == 'True'))
    syms = set()
    for mp in lists:
        for l in open(mp, errors='replace'):
            syms.update(re.findall(r'(?<!\S)\?\?_7\S+', l))
    rows, why = [], collections.Counter()
    for s in sorted(syms):
        u = und(s)
        m = re.match(r"const (.*)::`vftable'(?:\{for `(.*)'\})?$", u or '')
        if not m:
            why['not parsed'] += 1
            continue
        cls, base = norm(m[1]), m[2]
        cls = re.sub(r'^(class|struct) ', '', cls)
        v = vt.get(cls)
        if not v:
            why['class has no vtable in the original'] += 1
            continue
        if base is None:
            if len(v) != 1:
                why['one symbol, several original vtables'] += 1
                continue
            rows.append((s, v[0][1], 'only vtable of ' + cls))
            continue
        if "'s `" in base:
            why['base path'] += 1
            continue
        b = bases.get((cls, norm(base)), [])
        if len(b) != 1 or b[0][1]:
            why['base missing, repeated or virtual'] += 1
            continue
        at = [a for o, a in v if o == b[0][0]]
        if len(at) != 1:
            why['no single vtable at the base offset'] += 1
            continue
        rows.append((s, at[0], 'vtable of %s at offset 0x%X (base %s)' % (cls, b[0][0], norm(base))))
    extra = []
    for f in ('data/recomp/vtable_anon.tsv', 'data/recomp/vtable_manual.tsv'):
        if os.path.exists(f):
            extra += [(s, int(a, 16), e) for s, a, e in csv.reader(open(f, encoding='utf-8'), delimiter='\t') if s != 'symbol']
    known = {s for s, _, _ in extra}
    rows = sorted([r for r in rows if r[0] not in known] + extra)
    # `basic_string<char16_t>` and `basic_string<unsigned short>` are one class of the original: two
    # symbols that read the same after norm() may share an address, two different names may not
    claims = collections.defaultdict(set)
    for s, a, _ in rows:
        claims[a].add(norm(und(s)))
    dup = {a: len(c) for a, c in claims.items()}
    with open(out, 'w', newline='\n') as f:
        f.write('symbol\tva\tevidence\n')
        for s, a, e in rows:
            if dup[a] == 1:
                f.write('%s\t0x%08X\t%s\n' % (s, a, e))
            else:
                why['address claimed twice'] += 1
    print('vtable symbols', len(syms), 'mapped', sum(1 for _, a, _ in rows if dup[a] == 1), dict(why))


if __name__ == '__main__':
    main()
