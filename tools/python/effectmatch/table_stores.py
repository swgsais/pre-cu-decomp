# table_stores.py EXE DLL MAP PAIRS [all]
# Class tables that each side puts into an object, followed into the functions that are called on the object or on a part
# of it. The class of an original table is known from its type information (data/recomp/vtable_map.tsv), so a difference
# at the same offset shows a member of another type, or a pair that mixes up a class and its base or member.
#
# Without "all" only constructors are compared. In destructors VC6 leaves out the table of a class without a written
# destructor, so most of their differences mean nothing.
import bisect, collections, concurrent.futures, re, sys
import capstone, pefile
from capstone import x86

WORKERS = 8
DEPTH = 8


class Side:
    def __init__(self, path, starts):
        pe = pefile.PE(path, fast_load=True)
        self.base, text = pe.OPTIONAL_HEADER.ImageBase, pe.sections[0]
        self.data = bytes(pe.get_memory_mapped_image())
        self.low = self.base + text.VirtualAddress
        self.high = self.low + text.Misc_VirtualSize
        self.starts, self.memo = starts, {}
        self.md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
        self.md.detail = True

    def word(self, a):
        return int.from_bytes(self.data[a - self.base:a - self.base + 4], 'little') if self.base <= a < self.base + len(self.data) - 4 else 0

    def table(self, a):
        return a % 4 == 0 and not self.low <= a < self.high and self.low <= self.word(a) < self.high

    def own(self, at):
        """[(offset, table)] and [(offset, function called on that part, True)] in the order of the code"""
        if at in self.memo:
            return self.memo[at]
        for _ in range(4):                                  # a jump to the real function
            if self.data[at - self.base] != 0xE9:
                break
            at += 5 + int.from_bytes(self.data[at - self.base + 1:at - self.base + 5], 'little', signed=True)
        i = bisect.bisect_right(self.starts, at)
        end = min(self.starts[i] if i < len(self.starts) else at + 4000, at + 16000)
        this, local, loaded, out = {x86.X86_REG_ECX: 0}, {}, {}, []
        frame = (x86.X86_REG_ESP,)                          # and ebp, once it has taken the stack pointer
        for x in self.md.disasm(self.data[at - self.base:end - self.base], at):
            ops, m = x.operands, x.mnemonic
            if m in ('mov', 'lea') and len(ops) == 2:
                to, by = ops
                if to.type == by.type == x86.X86_OP_REG and to.reg == x86.X86_REG_EBP and by.reg == x86.X86_REG_ESP:
                    frame = (x86.X86_REG_ESP, x86.X86_REG_EBP)
                    continue
                if to.type == x86.X86_OP_MEM:
                    if not to.mem.index:
                        value = by.imm & 0xFFFFFFFF if by.type == x86.X86_OP_IMM else loaded.get(by.reg) if by.type == x86.X86_OP_REG else None
                        if to.mem.base in frame:
                            if by.type == x86.X86_OP_REG and by.reg in this:
                                local[to.mem.base, to.mem.disp] = this[by.reg]
                            else:
                                local.pop((to.mem.base, to.mem.disp), None)
                        elif to.mem.base in this and value and self.table(value):
                            out.append((this[to.mem.base] + to.mem.disp, value))
                    continue
                if to.type == x86.X86_OP_REG:
                    new = None
                    if m == 'mov' and by.type == x86.X86_OP_REG:
                        new = this.get(by.reg)
                    elif m == 'mov' and by.type == x86.X86_OP_MEM:
                        new = local.get((by.mem.base, by.mem.disp))
                    elif m == 'lea' and by.mem.base in this and not by.mem.index:
                        new = this[by.mem.base] + by.mem.disp
                    this.pop(to.reg, None)
                    loaded.pop(to.reg, None)
                    if new is not None:
                        this[to.reg] = new
                    elif by.type == x86.X86_OP_IMM:
                        loaded[to.reg] = by.imm & 0xFFFFFFFF
                    continue
            if m in ('call', 'jmp') and ops and ops[0].type == x86.X86_OP_IMM:
                to = ops[0].imm & 0xFFFFFFFF
                if x86.X86_REG_ECX in this and self.low <= to < self.high and not at <= to < end:
                    out.append((this[x86.X86_REG_ECX], to, True))
            if m == 'call':
                # a constructor gives the object back in eax; VC6 goes on using ecx and edx when the function leaves them alone
                self_ = this.get(x86.X86_REG_ECX)
                this.pop(x86.X86_REG_EAX, None)
                loaded.pop(x86.X86_REG_EAX, None)
            elif m in ('add', 'sub') and ops[0].type == x86.X86_OP_REG and ops[0].reg in this and ops[1].type == x86.X86_OP_IMM:
                this[ops[0].reg] += ops[1].imm if m == 'add' else -ops[1].imm
            elif ops and ops[0].type == x86.X86_OP_REG and m not in ('cmp', 'test', 'push'):
                this.pop(ops[0].reg, None)
                loaded.pop(ops[0].reg, None)
        self.memo[at] = out
        return out

    def all(self, at, depth=DEPTH, seen=()):
        """the table that stands at each offset in the end"""
        last = {}
        for row in self.own(at):
            if len(row) == 2:
                last[row[0]] = row[1]
            elif depth and row[1] not in seen:
                for offset, table in self.all(row[1], depth - 1, seen + (at,)).items():
                    last[row[0] + offset] = table
        return last


def work(job):
    exe, dll, starts, ours, rows = job
    left, right = Side(exe, starts), Side(dll, ours)
    return [(va, left.all(va), right.all(at), symbol) for va, at, symbol in rows]


if __name__ == '__main__':
    exe, dll, mapping, pairs = sys.argv[1:5]
    every = 'all' in sys.argv[5:]
    starts = sorted({int(l.split(',')[0], 16) for l in open('data/target/functions.csv') if l.startswith('0x')})
    at, names = {}, collections.defaultdict(set)
    for line in open(mapping, encoding='latin1'):
        m = re.match(r'\s*000[1-9]:[0-9a-f]{8}\s+(\S+)\s+([0-9a-f]{8})\s', line)
        if m:
            at.setdefault(m[1], int(m[2], 16))
            names[int(m[2], 16)].add(m[1])
    known = {}
    for line in open('data/recomp/vtable_map.tsv'):
        r = line.split('\t')
        if r[1][:2] == '0x':
            known[int(r[1], 16)] = r[0]
    rows = [l.split()[:2] for l in open(pairs)]
    rows = [(int(v, 16), at[s], s) for v, s in rows if s in at and (every or s.startswith('??0'))]
    with concurrent.futures.ProcessPoolExecutor(WORKERS) as pool:
        found = sum(pool.map(work, [(exe, dll, starts, sorted(names), rows[i::WORKERS]) for i in range(WORKERS)]), [])
    count = collections.Counter()
    for va, a, b, symbol in sorted(found, key=lambda x: x[0]):
        for o in sorted(set(a) | set(b)):
            x, y = known.get(a.get(o)), names.get(b.get(o), set())
            kind = 'ours only' if o not in a else 'original only' if o not in b else 'unknown' if not x else 'same' if x in y else 'differs'
            count[kind] += 1
            if kind not in ('same', 'unknown'):
                print('0x%08X %-13s +%X %s | %s | %s' % (va, kind, o, x or ('%08X' % a[o] if o in a else '-'), min(y)[:110] if y else '-', symbol[:150]))
    print(dict(count))
