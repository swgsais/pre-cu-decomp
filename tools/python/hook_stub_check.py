#!/usr/bin/env python3
"""Find pairs whose original is a small leaf while the rebuilt copy is a real function.

usage: hook_stub_check.py <original-exe> <swgclient_recomp.lib> <out.tsv>   (run from the repository root)

Two overloads that remove the same argument bytes can be mixed up: `vector(const allocator&)`, which
only clears three members, and the copy constructor. Inlining cannot explain an original of at
most 10 instructions without a call or a jump out while ours has four times as many and a call.
The same goes for a tree `erase(iterator)`, which rebalances directly, paired with `erase(key)`.
"""
import sys, os, re, struct, csv, pefile, capstone
from capstone import x86 as X
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import hook_safety as H
EXE, LIB, OUT = sys.argv[1:4]
pe = pefile.PE(EXE, fast_load=True); base = pe.OPTIONAL_HEADER.ImageBase
sizes = {int(r['va'], 16): int(r['size']) for r in csv.DictReader(open('data/target/functions.csv', encoding='utf-8'))}
names = {int(r['va'], 16): r['name'] for r in csv.DictReader(open('symbols/functions.csv', encoding='utf-8'))}
P = {l.split()[1]: int(l.split()[0], 16) for l in open('build/hooks/pairs.txt')}
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32); md.detail = True
REBALANCE = next((v for v, n in names.items() if n.endswith('::_Rebalance_for_erase')), 0)
def shape(code, va, size):
    n = c = out = 0; reb = False; last = None
    for ins in md.disasm(code, va):
        if ins.id == X.X86_INS_INT3: break
        n += 1; o = ins.operands; last = ins.id
        if ins.id == X.X86_INS_CALL: c += 1; reb |= bool(o[0].type == X.X86_OP_IMM and o[0].imm == REBALANCE)
        elif ins.id == X.X86_INS_JMP and not (o[0].type == X.X86_OP_IMM and va <= o[0].imm < va + size): out += 1
    return n, c, out + (last != X.X86_INS_RET), reb        # no ret at the end: the size in the list is too small
CODE = {}
for m, body in H.members(LIB):
    p = H.parse_obj(body)
    if not p: continue
    secs, syms = p; optsz = struct.unpack_from('<H', body, 16)[0]
    for s in syms:
        if not s or s[0] in CODE or s[0] not in P or not (s[2] > 0 and s[4] == 2): continue
        r = struct.unpack_from('<8sIIIIIIHHI', body, 20 + optsz + (s[2] - 1) * 40)
        if r[9] & 0x20: CODE[s[0]] = body[r[4] + s[1]:r[4] + r[3]]
rows = []
for s, code in CODE.items():
    v = P[s]
    if v not in sizes: continue
    n, c, out, reb = shape(pe.get_data(v - base, sizes[v]), v, sizes[v])
    if reb and n < 40 and re.match(r'\?erase@\?\$_Rb_tree@', s) and '_Rb_tree_iterator' not in s.rsplit('@@QAE', 1)[-1]: rows.append(('shifted', v, s, n, 'erase(iterator)')); continue
    if n <= 10 and not c and not out:
        m, d, _, _ = shape(code, 0, len(code))
        rows.append(('shifted' if m >= 4 * n and d else 'same', v, s, n, m))
with open(OUT, 'w', newline='\n', encoding='utf-8') as f:
    f.write('verdict\tva\tname\tsymbol\toriginal\tours\n')
    for k, v, s, a, b in sorted(rows): f.write('%s\t0x%08X\t%s\t%s\t%s\t%s\n' % (k, v, names.get(v, ''), s, a, b))
print('leaves checked', len(rows), 'shifted', sum(r[0] == 'shifted' for r in rows))
