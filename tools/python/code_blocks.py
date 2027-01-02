# The basic blocks and the branches of every live function of the original, for the coverage search of difftest (DT_COVER).
#
#   python tools/python/code_blocks.py EXE OUT.bin [LIST]
#
# Follows the jumps from the first instruction and stays inside the size in data/target/functions.csv. Jump tables are
# followed too. Data between the code and catch blocks is never reached, so no breakpoint lands there.
#
# For every conditional jump the table says what is compared and where the two values came from: a load earlier in the
# same straight piece of code, or the result of a call. With that difftest can change the value and take the other way.
# Layout (32-bit numbers): function, number of blocks, number of branches, block addresses, then 32 numbers per branch.
import concurrent.futures, csv, os, struct, sys
import capstone, pefile
from capstone import x86 as X

NONE = 0xFFFFFFFF
REG = {}
for k, names in enumerate(('EAX AX AL', 'ECX CX CL', 'EDX DX DL', 'EBX BX BL', 'ESP', 'EBP', 'ESI SI', 'EDI DI')):
    for n in names.split():
        REG[getattr(X, 'X86_REG_' + n)] = k
FLOAT_COMPARE = ('fcom', 'fcomp', 'fcompp', 'fucom', 'fucomp', 'fucompp', 'ficom', 'ficomp')
LOADS = ('mov', 'movzx', 'movsx')
FLAGS = ('cmp', 'test', 'dec', 'inc', 'sub', 'add', 'and', 'or', 'neg', 'shr', 'sar', 'shl')


def table(at, low, high):
    """targets of `jmp dword ptr [reg*4 + table]`"""
    found = []
    at -= BASE
    while 0 < at < len(IMAGE) - 4:
        to = struct.unpack_from('<I', IMAGE, at)[0]
        if not low <= to < high or len(found) > 1000:
            break
        found.append(to)
        at += 4
    return found


def operand(o):
    """type (1 register, 2 memory, 3 number), base, index, scale, displacement, size"""
    if o.type == X.X86_OP_IMM:
        return [3, NONE, NONE, 0, o.imm & NONE, o.size]
    if o.type == X.X86_OP_REG:
        return [1, REG[o.reg], NONE, 0, 0, o.size] if o.reg in REG else [0, NONE, NONE, 0, 0, 0]
    if o.type == X.X86_OP_MEM and not o.mem.segment and (not o.mem.base or o.mem.base in REG) and (not o.mem.index or o.mem.index in REG):
        return [2, REG.get(o.mem.base, NONE), REG.get(o.mem.index, NONE), o.mem.scale, o.mem.disp & NONE, o.size]
    return [0, NONE, NONE, 0, 0, 0]


NOTHING = [0, NONE, NONE, 0, 0, 0]


STEPS = ('add', 'sub', 'sar', 'shr', 'shl', 'and', 'or', 'inc', 'dec', 'neg', 'imul')


def source(o, code):
    """where a compared value came from: address of the instruction, then its memory operand (type 2, or 5 when the value
    was calculated from it) or type 4 for a call's result"""
    if o[0] == 2:
        return None                                    # the compare reads it itself
    reg, kind = o[1], 2
    for i in reversed(code if o[0] == 1 else ()):
        if i.mnemonic == 'call':
            if reg == 0:
                return [i.address + i.size, 4, NONE, NONE, 0, 0, o[5]]
            if reg in (1, 2):
                break
            continue
        if not any(REG.get(r) == reg for r in i.regs_access()[1]):
            continue
        if not i.operands or i.operands[0].type != X.X86_OP_REG or REG.get(i.operands[0].reg) != reg:
            break
        if i.mnemonic in LOADS and i.operands[1].type == X.X86_OP_MEM:
            m = operand(i.operands[1])
            return [i.address] + ([kind] + m[1:] if m[0] else m)
        if i.mnemonic in LOADS and i.operands[1].type == X.X86_OP_REG and i.operands[1].reg in REG:
            reg = REG[i.operands[1].reg]
        elif i.mnemonic == 'lea' and i.operands[1].mem.base in REG:
            reg, kind = REG[i.operands[1].mem.base], 5
        elif i.mnemonic in STEPS:
            kind = 5
        else:
            break
    return [0] + NOTHING


def float_source(code):
    for k in range(len(code) - 1, -1, -1):
        i = code[k]
        if i.mnemonic == 'fld' and i.operands and i.operands[0].type == X.X86_OP_MEM:
            return [i.address] + operand(i.operands[0])
        if i.mnemonic[0] == 'f' or i.mnemonic == 'call':
            break
    return [0] + NOTHING


def branch(code, taken, fall):
    """the record of the conditional jump at the end of a straight piece of code"""
    k = len(code) - 2
    while k >= 0 and not (code[k].mnemonic in FLAGS or code[k].mnemonic in FLOAT_COMPARE):
        if code[k].mnemonic == 'call':
            return None
        k -= 1
    if k < 0:
        return None
    i = code[k]
    status = [c for c in code[max(0, k - 6):k] if c.mnemonic in FLOAT_COMPARE]
    if i.mnemonic in ('test', 'and', 'cmp', 'sub', 'dec') and status and any(c.mnemonic == 'fnstsw' for c in code[max(0, k - 5):k]) \
            or i.mnemonic in FLOAT_COMPARE:
        c = i if i.mnemonic in FLOAT_COMPARE else status[-1]
        at = code.index(c)
        b = operand(c.operands[0]) if c.operands and c.operands[0].type == X.X86_OP_MEM else NOTHING
        a = float_source(code[:at])
        return [c.address, 2, taken, fall] + a[1:] + b + a + [0] + NOTHING + [0, 0]
    kind = {'cmp': 0, 'sub': 0, 'test': 1, 'and': 1, 'or': 1}.get(i.mnemonic, 3)
    a = operand(i.operands[0])
    b = operand(i.operands[1]) if len(i.operands) > 1 else NOTHING
    if kind == 3:
        b = NOTHING
    if i.mnemonic == 'or' and (len(i.operands) < 2 or i.operands[0].reg != i.operands[1].reg):
        return None
    sa, sb = source(a, code[:k]), source(b, code[:k])
    return [i.address, kind, taken, fall] + a + b + (sa or [i.address] + a) + (sb or [i.address] + b) + [0, 0]


def blocks(va, length):
    high, todo, starts, straight = va + length, [(va, ())], {}, {}
    branches, decoded = [], {}
    while todo:
        start, before = todo.pop()
        if start in starts or not va <= start < high:
            continue
        code = list(before)[-40:]
        starts[start] = True
        at = start
        while at < high:
            i = decoded.get(at)
            if i is None:
                i = next(MD.disasm(bytes(IMAGE[at - BASE:at - BASE + 16]), at), None)
                if i is None:
                    break
                decoded[at] = i
            elif at != start and at in starts:
                break
            code.append(i)
            op = i.mnemonic
            if op[0] == 'j' or op.startswith('loop'):
                o = i.operands[0]
                to = o.imm & NONE if o.type == X.X86_OP_IMM else 0
                if op == 'jmp':
                    todo += [(to, ())] if to else [(t, ()) for t in table(o.mem.disp & NONE, va, high)] if o.type == X.X86_OP_MEM and o.mem.scale == 4 else []
                else:
                    r = branch(code, to, at + i.size) if op[0] == 'j' and op not in ('jecxz', 'jcxz') else None
                    if r:
                        branches.append(r)
                    todo += [(to, tuple(code)), (at + i.size, tuple(code))]
                break
            if op.startswith('ret') or op == 'int3':
                break
            at += i.size
    best = {}
    for r in branches:
        if r[0] not in best or (r[17] > 0) + (r[24] > 0) > (best[r[0]][17] > 0) + (best[r[0]][24] > 0):
            best[r[0]] = r
    return sorted(starts), [best[k] for k in sorted(best)]


def setup(exe):
    global IMAGE, BASE, MD
    pe = pefile.PE(exe, fast_load=True)
    BASE, IMAGE = pe.OPTIONAL_HEADER.ImageBase, bytes(pe.get_memory_mapped_image())
    MD = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
    MD.detail = True


def many(work):
    out, count, ways = [], 0, 0
    for va, length in work:
        found, branches = blocks(va, length)
        count, ways = count + len(found), ways + len(branches)
        out.append(struct.pack('<3I', va, len(found), len(branches)) + struct.pack('<%dI' % len(found), *found)
                   + b''.join(struct.pack('<32I', *b) for b in branches))
    return b''.join(out), count, ways


if __name__ == '__main__':
    exe, out = sys.argv[1:3]
    live = sorted(int(x, 16) for x in open(sys.argv[3] if len(sys.argv) > 3 else 'data/recomp/hook_allow.txt').read().split())
    size = {int(r['va'], 16): int(r['size'] or 0) for r in csv.DictReader(open('data/target/functions.csv'))}
    work = [(va, size.get(va) or 1) for va in live]
    with concurrent.futures.ProcessPoolExecutor(8, initializer=setup, initargs=(exe,)) as pool:
        parts = list(pool.map(many, [work[i:i + 500] for i in range(0, len(work), 500)]))
    with open(out, 'wb') as f:
        for p in parts:
            f.write(p[0])
    print(len(live), 'functions', sum(p[1] for p in parts), 'blocks', sum(p[2] for p in parts), 'branches')
