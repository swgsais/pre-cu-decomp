#!/usr/bin/env python3
"""Pair the overloads the other tools leave over by what their bodies read, write and compare.

usage: hook_body_pairs.py <original-exe> <swgclient_recomp.lib> <libsyms.txt> <out.tsv> [--test]
       (run from the repository root, after hook_const_pairs.py)

Features of a function: the argument slots it reads with their width and whether they are used
as floats, the object offsets it uses with their width, the numbers it compares or stores, and
the paired functions it calls. Both compilers keep ebp frames, so argument slots line up.
A pair is taken when each side is the other's best match, the similarity is at least MIN_SIM
and the next best choice on either side is at least MARGIN lower. A row and a symbol that
remove different argument bytes are never paired.

--test: ignore the known pairs of overloads, match them again and print how many come out
right (nothing is written).
"""
import collections, csv, os, re, struct, sys
import capstone, pefile
from capstone import x86 as X
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import hook_safety as H
from gen_hooks import undecorate, nkey, plain_ctor

MIN_SIM, MARGIN = 0.55, 0.15
EXE, LIB, SYMS, OUT = sys.argv[1:5]
TEST = '--test' in sys.argv
pe = pefile.PE(EXE, fast_load=True)
base = pe.OPTIONAL_HEADER.ImageBase
sizes = {int(r['va'], 16): int(r['size']) for r in csv.DictReader(open('data/target/functions.csv', encoding='utf-8'))}
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
md.detail = True
FLOAT = re.compile(r'^(f[a-z]|movs[sd]$|movap|movup|adds[sd]|subs[sd]|muls[sd]|divs[sd]|u?comis|cvt|unpck|sqrts)')
FRAME = (X.X86_REG_EBP, X.X86_REG_ESP)

reg = collections.defaultdict(list)
for r in csv.DictReader(open('symbols/functions.csv', encoding='utf-8')):
    if r['status'] == 'reconstructed' and int(r['va'], 16) in sizes:
        reg[nkey(r['name'])].append(int(r['va'], 16))
by = collections.defaultdict(set)
for s in {l.split()[1] for l in open(SYMS) if re.match(r'\s+[0-9A-F]{5,8} \?', l)}:
    n = undecorate(s)
    if n:
        by[nkey(plain_ctor(n))].add(s)
P = {}
for l in open('build/hooks/pairs.txt'):
    a, n = l.split()[:2]
    P.setdefault(n, int(a, 16))
if os.path.exists(OUT):                       # our own earlier rows are not evidence
    for l in open(OUT, encoding='utf-8').read().splitlines()[1:]:
        c = l.split('\t')
        if P.get(c[1]) == int(c[0], 16):
            del P[c[1]]
amb = [n for n in reg if n in by and (len(reg[n]) > 1 or len(by[n]) > 1)]
want = {s for n in amb for s in by[n]}
INV = collections.defaultdict(set)
for s, a in P.items():
    INV[a].add(s)


def features(code, addr, target):
    """target(ins, imm) names the function a call goes to, or None"""
    f, rets = collections.Counter(), set()
    for ins in md.disasm(code, addr):
        if ins.id == X.X86_INS_INT3:
            break
        if ins.id == X.X86_INS_RET:
            rets.add(ins.operands[0].imm if ins.operands else 0)
            continue
        fl = bool(FLOAT.match(ins.mnemonic))
        if ins.id in (X.X86_INS_CALL, X.X86_INS_JMP):
            t = target(ins)
            if t is not None:
                f['call', t] += 2
                continue
        if ins.mnemonic.startswith(('j', 'nop', 'push', 'pop', 'lea')) and ins.mnemonic not in ('push', 'lea'):
            continue
        for op in ins.operands:
            if op.type == X.X86_OP_MEM and op.mem.segment == 0:
                if op.mem.base == X.X86_REG_EBP and op.mem.disp >= 8:
                    f['arg', op.mem.disp, op.size, fl] = 1
                elif op.mem.base and op.mem.base not in FRAME and 0 <= op.mem.disp < 0x4000:
                    f['mem', op.mem.disp, op.size] += 1
            elif op.type == X.X86_OP_IMM and ins.id not in (X.X86_INS_CALL, X.X86_INS_JMP):
                v = op.imm & 0xffffffff
                r = ins.operands[0]
                if not (r.type == X.X86_OP_REG and r.reg in FRAME) and v < 0x400000 and v:
                    f['imm', v] += 1
    return f, rets


def original(va):
    ids = {}

    def target(ins):
        t = ins.operands[0]
        if t.type != X.X86_OP_IMM:
            return None
        a = t.imm & 0xffffffff
        return None if va <= a < va + sizes[va] else (a if a in INV else None)
    return features(pe.get_data(va - base, sizes[va]), va, target)


L = {}
for mname, body in H.members(LIB):
    p = H.parse_obj(body)
    if not p:
        continue
    sy = p[1]
    nsec, optsz = struct.unpack_from('<H', body, 2)[0], struct.unpack_from('<H', body, 16)[0]
    raw = [struct.unpack_from('<8sIIIIIIHHI', body, 20 + optsz + i * 40) for i in range(nsec)]
    for s in sy:
        if not s:
            continue
        name, value, sect, typ, cls = s
        if not (sect > 0 and cls == 2 and name in want and raw[sect - 1][9] & 0x20) or name in L:
            continue
        rawsz, rawptr, relptr, nrel = raw[sect - 1][3], raw[sect - 1][4], raw[sect - 1][5], raw[sect - 1][7]
        rel = {}
        for k in range(nrel):
            off, sx, t = struct.unpack_from('<IIH', body, relptr + k * 10)
            if sy[sx]:
                rel[off] = sy[sx][0]
        code = bytearray(body[rawptr:rawptr + rawsz])
        for off in rel:                       # addresses are not numbers: move them out of range
            code[off:off + 4] = b'\0\0\0\x7f'

        def target(ins):
            n = rel.get(ins.address + 1)
            return P.get(n) if n and n != name else None
        L[name] = features(bytes(code[value:]), value, target)


def sim(a, b):
    if len(a[1]) == 1 and len(b[1]) == 1 and a[1] != b[1]:
        return -1.0
    keys = set(a[0]) | set(b[0])
    lo = sum(min(a[0][k], b[0][k]) for k in keys)
    hi = sum(max(a[0][k], b[0][k]) for k in keys)
    return lo / hi if hi else 0.0


def match(rows, symbols):
    m = {(v, s): sim(O[v], L[s]) for v in rows for s in symbols}
    got = []
    for v in rows:
        r = sorted(((m[v, s], s) for s in symbols), reverse=True)
        s = r[0][1]
        c = sorted(((m[w, s], w) for w in rows), reverse=True)
        if c[0][1] != v or r[0][0] < MIN_SIM or sum(L[s][0].values()) < 2:
            continue
        if (len(r) > 1 and r[0][0] - r[1][0] < MARGIN) or (len(c) > 1 and c[0][0] - c[1][0] < MARGIN):
            continue
        got.append((v, s, r[0][0]))
    return got


used_va = {a for n, a in P.items() if n in want}
O, out, good, wrong, seen = {}, [], 0, 0, 0
for n in sorted(amb):
    if TEST:
        S = [s for s in by[n] if s in P and s in L and P[s] in reg[n]]
        R = [P[s] for s in S]
        if len(set(R)) < 2:
            continue
    else:
        R = [v for v in reg[n] if v not in used_va]
        S = [s for s in by[n] if s not in P and s in L]
    if not R or not S:
        continue
    for v in R:
        O[v] = original(v)
    seen += len(R)
    for v, s, q in match(R, S):
        if TEST:
            good, wrong = good + (P[s] == v), wrong + (P[s] != v)
            if P[s] != v:
                print('wrong %08X %s %.2f' % (v, s, q))
        else:
            out.append((v, s, q))
if TEST:
    print('known overloads', seen, 'matched right', good, 'wrong', wrong)
else:
    with open(OUT, 'w', encoding='utf-8', newline='\n') as f:
        f.write('va\tsymbol\tevidence\n')
        for v, s, q in sorted(out):
            f.write('0x%08X\t%s\tbody features %.2f\n' % (v, s, q))
    print('body pairs', len(out), 'of', seen)
