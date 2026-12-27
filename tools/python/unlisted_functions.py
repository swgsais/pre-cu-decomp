"""Find functions that only pointers reach and add them to data/target/functions.csv as `unlisted`.

Usage:
  python tools/python/unlisted_functions.py <target.exe> [--write]

The Ghidra inventory finds functions through calls. A callback, a table entry or a virtual function
nobody names stays uncovered. The compiler starts every function on a 16-byte boundary and fills
the space before it, so each uncovered piece of .text is read from such a start. It counts as a function
when it decodes without a gap up to its last return or jump, which leaves switch tables out.
A piece that starts in the middle of something (no filler before it, a `pop` first, a frame register
nobody set up) belongs to the function before it and is left out as well.
"""
import csv, struct, sys
import capstone
from capstone import x86

LIMIT = 0x01318000   # the statically linked runtime starts here; its layout does not follow the rule

def main():
    D = open(sys.argv[1], 'rb').read()
    pe = struct.unpack_from('<I', D, 0x3C)[0]
    ns, osz = struct.unpack_from('<H', D, pe + 6)[0], struct.unpack_from('<H', D, pe + 20)[0]
    for i in range(ns):
        nm, vs, va, rs, rp = struct.unpack_from('<8sIIII', D, pe + 24 + osz + 40 * i)
        if nm.startswith(b'.text'):
            tv, tr, te = va + 0x400000, rp, va + 0x400000 + min(vs, rs)
    path = 'data/target/functions.csv'
    rows = list(csv.DictReader(open(path, encoding='utf-8')))
    T = {int(r['va'], 16): int(r['size']) for r in rows}
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32); md.detail = True
    fill = (0x90, 0xCC); code = lambda a, b: D[tr + a - tv:tr + b - tv]
    new = []; end = tv; bad = 0
    for v in sorted(T) + [te]:
        if v > end and end < LIMIT:
            a = (end + 15) & ~15
            clean = all(x in fill for x in code(end, a))
            if a == end and v > a:       # no filler: the function before must end in a return or a jump
                t = code(a - 5, a)
                clean = t[4] == 0xC3 or t[2] == 0xC2 or t[0] == 0xE9 or t[3] == 0xEB or t[4] in fill
            while clean and a < min(v, LIMIT):
                b = code(a, v)
                if b[0] in fill:
                    a += 16; continue
                pos = far = a; done = None; frame = False; odd = 0
                for ins in md.disasm(b, a):
                    pos = ins.address + ins.size
                    if ins.mnemonic == 'push' and ins.op_str == 'ebp': frame = True
                    if ins.address == a and (ins.mnemonic in ('pop', 'nop') or b[0] == 0): odd = 1
                    if not frame and 'ebp' in ins.op_str: odd = 1
                    if ins.group(capstone.CS_GRP_PRIVILEGE) or ins.mnemonic in ('les', 'lds', 'arpl', 'bound', 'aas', 'retf', 'in', 'out', 'iretd', 'enter', 'scasb', 'scasd', 'outsd', 'xchg', 'adc') and not frame: odd = 1
                    if ins.group(capstone.CS_GRP_JUMP):
                        o = ins.operands[0]
                        if o.type == x86.X86_OP_IMM and a <= o.imm < v: far = max(far, o.imm)
                    if ins.mnemonic in ('ret', 'jmp') and far < pos:
                        done = pos; break
                    if ins.address % 16 == 0 and ins.address > a and code(ins.address - 1, ins.address)[0] in fill and far < ins.address:
                        break
                if not done or odd:      # a switch table or a piece of the function before: leave the rest out
                    bad += 1; break
                new.append((a, done - a))
                a = (done + 15) & ~15
                clean = all(x in fill for x in code(done, min(a, v)))
        end = max(end, v + T.get(v, 0))
    print('new functions', len(new), 'of five bytes or more', sum(s >= 5 for _, s in new), 'pieces left out', bad)
    if '--write' in sys.argv:
        rows += [dict(va='0x%08X' % a, size=s, kind='unlisted', callers='', callees='', instructions='', code_hash='') for a, s in new]
        rows.sort(key=lambda r: r['va'])
        with open(path, 'w', newline='', encoding='utf-8') as f:
            w = csv.DictWriter(f, fieldnames=list(rows[0]), lineterminator='\n'); w.writeheader(); w.writerows(rows)
    else:
        for a, s in new[:6] + [x for x in new if x[1] > 40][:12]: print('%08X %d %s' % (a, s, code(a, a + min(s, 12)).hex()))
        have = {a for a, _ in new}
        for a in (0x012C6180, 0x00D02B30, 0x0085E310, 0x00B53920, 0x00AC1920, 0x00EE00D0): print('%08X' % a, a in have)

main()
