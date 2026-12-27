#!/usr/bin/env python3
"""Compare the bytes of hooks whose original is shorter than the 5-byte jump.

usage: hook_tiny_check.py <target.exe> <swgclient_recomp.lib> <function-inventory.tsv> <out.tsv> [--pairs]
  (run from the repository root; reads build/hooks/hooks_symbols.txt, or pairs.txt with --pairs)

A function of one to four bytes (`ret`, `mov al, 1 / ret`, `mov eax, [ecx+8] / ret`, `ret 4`) is
hooked by a jump that also covers the filler bytes behind it (gen_hooks.py). The other checks see
little of such a function: a body that returns a constant has no field, slot or call to compare.
So for these the rebuilt body must be the same instructions. A frame the rebuilt copy sets up and
never uses (`push ebp / mov ebp, esp ... pop ebp`) is left out of the comparison.

verdict `same`: equal bytes. verdict `shifted` (fail): different bytes.
"""
import sys, struct, csv, os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import hook_safety as H
import pefile

exe, lib, inv, out = sys.argv[1:5]
src = 'build/hooks/pairs.txt' if '--pairs' in sys.argv else 'build/hooks/hooks_symbols.txt'
sizes = {}
for r in csv.DictReader(open(inv, encoding='utf-8'), delimiter='\t'):
    sizes[int(r['entry'], 16)] = int(r['size'])
for r in csv.DictReader(open('data/target/functions.csv', encoding='utf-8')):
    sizes.setdefault(int(r['va'], 16), int(r['size']))
want = {}
for l in open(src):
    c = l.split()
    if len(c) > 1 and sizes.get(int(c[0], 16), 99) < 5:
        want[c[1]] = int(c[0], 16)

pe = pefile.PE(exe, fast_load=True)
base = pe.OPTIONAL_HEADER.ImageBase
text = pe.sections[0]
tdata = text.get_data()
tva = base + text.VirtualAddress

code = {}
for mname, body in H.members(lib):
    p = H.parse_obj(body)
    if not p:
        continue
    secs, syms = p
    optsz = struct.unpack_from('<H', body, 16)[0]
    for s in syms:
        if not s:
            continue
        name, value, sect, typ, cls = s
        if name in want and sect > 0 and cls == 2 and secs[sect - 1][1] & H.IMAGE_SCN_CNT_CODE:
            rawsz, rawptr = struct.unpack_from('<II', body, 20 + optsz + (sect - 1) * 40 + 16)
            code[name] = body[rawptr + value:rawptr + rawsz]


def strip(b):
    b = bytes(b).rstrip(b'\xcc\x90')
    if b.endswith(b'\xc2\x00\x00'):       # `ret 0`, which the current compiler writes for an empty function
        b = b[:-3] + b'\xc3'
    # an unused frame: push ebp / mov ebp, esp / <body without ebp> / pop ebp / ret
    if b[:3] == b'\x55\x8b\xec' and len(b) > 4:
        for tail in (b'\x5d\xc3', ):
            if b.endswith(tail):
                return b[3:-2] + b'\xc3'
        if len(b) > 6 and b[-4:-2] == b'\x5d\xc2':
            return b[3:-4] + b[-3:]
    return b


n = {'same': 0, 'shifted': 0, 'no body': 0}
with open(out, 'w') as f:
    f.write('verdict\tva\tsymbol\ttarget_bytes\treplacement_bytes\n')
    for name, va in sorted(want.items(), key=lambda x: x[1]):
        o = tdata[va - tva:va - tva + sizes[va]]
        if name not in code:
            n['no body'] += 1
            continue
        r = strip(code[name])
        v = 'same' if bytes(o) == r else 'shifted'
        n[v] += 1
        f.write('%s\t0x%08X\t%s\t%s\t%s\n' % (v, va, name, bytes(o).hex(), r.hex()[:40]))
print('tiny checked', sum(n.values()), n)
