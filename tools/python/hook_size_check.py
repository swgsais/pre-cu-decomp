#!/usr/bin/env python3
"""Class sizes from allocation sites: the constant pushed for `operator new` before a constructor call.

Reads the original exe and the rebuilt DLL the same way and compares the sizes per class. A size
is an observed fact, so a class whose sizes differ has a layout fault even when no single function
shows it. The original sizes also give hook_beyond_check.py its limit.

usage: hook_size_check.py <target.exe> <swgrecomp.dll> <swgrecomp.map> <out.tsv>
out:   class, original sizes, our sizes, verdict (same | larger | smaller | unclear | only-original)
"""
import bisect
import collections
import csv
import os
import re
import struct
import sys

import capstone
import pefile
from capstone import x86 as X

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from gen_hooks import undecorate


def ctor_class(n):
    if '::' not in n:
        return None
    c, m = n.rsplit('::', 1)
    return c if re.sub(r'<.*', '', c).split('::')[-1] == m else None


def sites(img, base, lo, hi, starts, ctors, news):
    """class -> Counter of the sizes allocated right before its constructor is called"""
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
    md.detail = True
    funcs = collections.defaultdict(list)
    i = img.find(b'\xe8', lo)
    while 0 <= i < hi - 5:
        t = (base + i + 5 + struct.unpack_from('<i', img, i + 1)[0]) & 0xffffffff
        if t in ctors:
            k = bisect.bisect_right(starts, base + i) - 1
            funcs[starts[k], starts[k + 1] if k + 1 < len(starts) else base + hi].append((base + i, t))
        i = img.find(b'\xe8', i + 1)
    out = collections.defaultdict(collections.Counter)
    for (f, e), cs in funcs.items():
        ins = list(md.disasm(img[f - base:e - base], f))
        at = {x.address: k for k, x in enumerate(ins)}
        for a, t in cs:
            for k in range(at.get(a, 0) - 1, max(-1, at.get(a, 0) - 30), -1):
                x = ins[k]
                if x.id != X.X86_INS_CALL:
                    continue
                if x.operands[0].type == X.X86_OP_IMM and x.operands[0].imm in news:
                    for j in range(k - 1, max(-1, k - 8), -1):
                        if ins[j].id == X.X86_INS_PUSH and ins[j].operands[0].type == X.X86_OP_IMM:
                            out[ctors[t]][ins[j].operands[0].imm] += 1
                            break
                break
    return out


def original(exe):
    pe = pefile.PE(exe, fast_load=True)
    base, img, s = pe.OPTIONAL_HEADER.ImageBase, pe.get_memory_mapped_image(), pe.sections[0]
    ctors, news = {}, set()
    starts = sorted(int(r['va'], 16) for r in csv.DictReader(open('data/target/functions.csv', encoding='utf-8')))
    for r in csv.DictReader(open('symbols/functions.csv', encoding='utf-8')):
        c = ctor_class(r['name'])
        if c:
            ctors[int(r['va'], 16)] = c.replace(' ', '')
        elif r['name'].split('(')[0].split('::')[-1] in ('operator new', 'operator new[]'):
            news.add(int(r['va'], 16))
    return sites(img, base, s.VirtualAddress, s.VirtualAddress + s.Misc_VirtualSize, starts, ctors, news)


def rebuilt(dll, mapf):
    pe = pefile.PE(dll, fast_load=True)
    base, img, s = pe.OPTIONAL_HEADER.ImageBase, pe.get_memory_mapped_image(), pe.sections[0]
    pref, ctors, news, starts = None, {}, set(), set()
    for l in open(mapf, errors='replace'):
        m = re.match(r'\s*Preferred load address is ([0-9a-fA-F]+)', l)
        if m:
            pref = int(m.group(1), 16)
        m = re.match(r'\s+0001:[0-9a-f]{8}\s+(\S+)\s+([0-9a-f]{8})\s', l)
        if not m:
            continue
        va = int(m.group(2), 16) - pref + base
        starts.add(va)
        if m.group(1).startswith('??0'):
            c = ctor_class(undecorate(m.group(1)) or '')
            if c:
                ctors[va] = c.replace(' ', '')
        elif m.group(1).startswith(('??2', '??_U')):
            news.add(va)
    return sites(img, base, s.VirtualAddress, s.VirtualAddress + s.Misc_VirtualSize, sorted(starts), ctors, news)


if __name__ == '__main__':
    exe, dll, mapf, out = sys.argv[1:5]
    o, r = original(exe), rebuilt(dll, mapf)
    tally = collections.Counter()
    with open(out, 'w', encoding='utf-8', newline='\n') as f:
        f.write('class\toriginal\tours\tverdict\n')
        for c in sorted(o):
            a, b = set(o[c]), set(r.get(c, ()))
            v = ('only-original' if not b else 'same' if a == b else 'unclear' if len(a) > 1 or len(b) > 1
                 else 'larger' if min(b) > min(a) else 'smaller')
            tally[v] += 1
            f.write('%s\t%s\t%s\t%s\n' % (c, ' '.join('%X' % x for x in sorted(a)), ' '.join('%X' % x for x in sorted(b)), v))
    print('class sizes', dict(tally))
