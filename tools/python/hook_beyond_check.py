#!/usr/bin/env python3
"""Static check: does a replacement use a field of `this` past everything the original class uses?

hook_field_check.py calls a row `different` when both sides use a different number of offsets,
which is usually inlining. One kind of `different` is a real fault: ours reads or writes an offset
larger than any offset that any original function of the class uses. That is a member the original
class does not have, and it lies past the end of the original object, so the hook reads whatever
the heap holds there and crashes only now and then (0x0069B510, member at 0x10C of a class that
ends at 0x109, 2026-12-26). A login test can pass such a hook by luck.

  shifted    ours uses an offset past the original allocation size (hook_size_check.py), or, when
             that is unknown, past the largest offset of the original class (fail)
  same       it does not, or the class has fewer than three original functions with offsets

usage: hook_beyond_check.py <target.exe> <functions.csv sizes> <field_stl.tsv> <out.tsv> [sizes.tsv]
"""
import collections
import csv
import os
import sys

import capstone
import pefile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from hook_field_check import field_offsets


def main():
    exe, sizes_csv, field_tsv, out = sys.argv[1:5]
    pe = pefile.PE(exe, fast_load=True)
    base = pe.OPTIONAL_HEADER.ImageBase
    img = pe.get_memory_mapped_image()
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
    md.detail = True
    sizes = {int(r['va'], 16): int(r['size']) for r in csv.DictReader(open(sizes_csv, encoding='utf-8'))}
    rows = [l.rstrip('\n').split('\t') for l in open(field_tsv, encoding='utf-8')][1:]
    cls = lambda n: n.rsplit('::', 1)[0] if '::' in n else ''
    todo = [r for r in rows if len(r) > 4 and r[4] and cls(r[2])]
    want = {cls(r[2]) for r in todo}
    top, count = collections.Counter(), collections.Counter()
    with open('symbols/functions.csv', encoding='utf-8') as f:
        for r in csv.DictReader(f):
            c, va = cls(r['name']), int(r['va'], 16)
            if c not in want or va not in sizes:
                continue
            offs = field_offsets(md, img[va - base:va - base + sizes[va]], va)
            if offs:
                top[c] = max(top[c], offs[-1])
                count[c] += 1
    limit = {}                       # class -> original allocation size, from hook_size_check.py
    if len(sys.argv) > 5:
        for l in open(sys.argv[5], encoding='utf-8').read().splitlines()[1:]:
            c, a = l.split('\t')[:2]
            limit[c] = max(int(x, 16) for x in a.split())
    n = 0
    with open(out, 'w', encoding='utf-8', newline='\n') as f:
        f.write('verdict\tva\tname\tclass_max\tbeyond\n')
        for r in todo:
            c = cls(r[2])
            size = limit.get(c.replace(' ', ''))
            used = (top[c] & ~3) + 4
            if size is not None and used > size + 4 and count[c] >= 3:
                size = None          # the allocation read for this name is not this class
            # a class with an 8-byte aligned member can end in four bytes of padding that the
            # original never uses: 0x0069B510 read a later-era pointer from there
            end = used if size is None or (size - used == 4 and count[c] >= 3) else size
            far = [o for o in r[4].split() if int(o, 16) >= end]
            bad = bool(far) and (size is not None or count[c] >= 3)
            n += bad
            f.write('%s\t%s\t%s\t%X\t%s\n' % ('shifted' if bad else 'same', r[1], r[2], top[c], ' '.join(far)))
    print('beyond: checked', len(todo), 'shifted', n)


if __name__ == '__main__':
    main()
