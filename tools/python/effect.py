#!/usr/bin/env python3
"""Canonical effect of a small x86 function, for comparing two compilers' output.

The function is executed on symbols. Direct calls are followed, so it does not matter which of
the two compilers inlined a callee. The result is a tree: a tuple of stores to memory that is
not the function's own stack, calls that cannot be followed, a condition with one subtree for
each outcome, and the value in eax at the end together with the bytes the function pops.

Values are linear sums of terms modulo 2**32: (constant, ((term, factor), ...)).
A loop, a deep recursion, too many branches or an unknown instruction raises Unknown.
"""
import capstone
from capstone import x86 as X

M = 0xFFFFFFFF
REG32 = ['eax', 'ecx', 'edx', 'ebx', 'esp', 'ebp', 'esi', 'edi']
PART = {}
for r in 'abcd':
    PART[r + 'x'] = ('e' + r + 'x', 0, 16)
    PART[r + 'l'] = ('e' + r + 'x', 0, 8)
    PART[r + 'h'] = ('e' + r + 'x', 8, 8)
for r in ('si', 'di', 'bp', 'sp'):
    PART[r] = ('e' + r, 0, 16)
FLIP = {'je': 'jne', 'jne': 'je', 'jl': 'jge', 'jge': 'jl', 'jle': 'jg', 'jg': 'jle', 'jb': 'jae', 'jae': 'jb',
        'jbe': 'ja', 'ja': 'jbe', 'js': 'jns', 'jns': 'js'}
SWAP = {'je': 'je', 'jne': 'jne', 'jl': 'jg', 'jg': 'jl', 'jle': 'jge', 'jge': 'jle', 'jb': 'ja', 'ja': 'jb',
        'jbe': 'jae', 'jae': 'jbe'}


class Unknown(Exception):
    pass


def con(v):
    return (v & M, ())


def term(t):
    if len(t) > 2 and len(repr(t)) > 1500:
        raise Unknown('big value')
    return (0, ((t, 1),))


def add(a, b, f=1):
    c = dict(a[1])
    for t, k in b[1]:
        k = (c.get(t, 0) + f * k) & M
        if k:
            c[t] = k
        else:
            c.pop(t, None)
    return ((a[0] + f * b[0]) & M, tuple(sorted(c.items(), key=repr)))


def scale(a, k):
    return ((a[0] * k) & M, tuple(sorted(((t, f * k & M) for t, f in a[1] if f * k & M), key=repr)))


def op(name, *a):
    if name == 'nz' and not a[0][1]:
        return con(M if a[0][0] else 0)
    if name in ('and', 'or', 'xor', 'mul', 'fadd', 'fmul'):
        a = tuple(sorted(a, key=repr))
    return term((name,) + a)


def bases(v):
    return {t for t, _ in v[1]}


def without(tree, x):
    """the tree without stores through pointer x"""
    out = []
    for e in tree:
        if e[0] == 'st' and x in bases(e[2]):
            continue
        out.append(('if', e[1], without(e[2], x), without(e[3], x)) if e[0] == 'if' else e)
    return tuple(out)


def plain(tree):
    """for comparing: the value in eax does not count, dead stores go, runs of stores are sorted"""
    out, run = [], []

    def flush():
        out.extend(sorted(run, key=repr))
        run.clear()
    last = {}
    for i, e in enumerate(tree):
        if e[0] == 'st':
            last[e[2], e[1]] = i
    for i, e in enumerate(tree):
        if e[0] == 'st':
            if last[e[2], e[1]] == i:
                run.append(e)
            continue
        flush()
        if e[0] == 'end':
            e = e[:2]
        elif e[0] == 'if':
            a, b = plain(e[2]), plain(e[3])
            if a == b:
                out.extend(a)
                continue
            if e[1][0] == 'z':                             # placement new tests its pointer for null
                x = [t for t, _ in e[1][1][1]]
                if any(plain(without(b, t)) == plain(without(a, t)) for t in x):
                    out.extend(b)
                    continue
            e = ('if', e[1], a, b)
        out.append(e)
    flush()
    return tuple(out)


class Machine:
    """code: provides fetch(address) -> (instruction, {operand kind: replacement}), see the two users"""

    def __init__(self, code, limit=400, forks=10):
        self.code, self.limit, self.forks = code, limit, forks
        self.steps = 0

    # state: regs, memory (stack and forwarded stores), x87 stack, xmm, flags, events, call stack
    def run(self, entry):
        self.steps = 0
        regs = {r: term(('in', r)) for r in REG32}
        regs['esp'] = term('S')
        st = dict(regs=regs, stack={}, mem={}, fpu=[], xmm={}, flags=None, out=[], frames=[], n=0, epoch=0)
        return self.go(entry, st, 0, frozenset())

    @staticmethod
    def copy(s):
        return dict(regs=dict(s['regs']), stack=dict(s['stack']), mem=dict(s['mem']), fpu=list(s['fpu']),
                    xmm=dict(s['xmm']), flags=s['flags'], out=[], frames=list(s['frames']), n=s['n'], epoch=s['epoch'],
                    status=s.get('status'), saved=s.get('saved', ()), pushed=s.get('pushed', 0))

    def sp(self, a):
        """offset from the entry stack pointer or None"""
        if a[1] == (('S', 1),):
            return a[0] - (1 << 32) if a[0] & 0x80000000 else a[0]
        return None

    def load(self, s, a, size):
        k = self.sp(a)
        if k is not None:
            v = s['stack'].get((k, size))
            if v is not None:
                return v
            for (o, z), v in s['stack'].items():          # part of a wider value, or parts of a narrower one
                if o <= k and k + size <= o + z:
                    return self.part(v, (k - o) * 8, size * 8)
                if o < k + size and k < o + z:
                    raise Unknown('mixed stack access')
            if k >= 4:
                return self.part(term(('arg', k // 4)), k % 4 * 8, size * 8) if size < 4 else term(('arg', k // 4))
            return term(('junk',))
        v = self.code.constant(a, size)
        if v is not None:
            return con(v)
        v = s['mem'].get((a, size))
        if v is not None:
            return v
        return term(('L', size, a, s['epoch']))

    def part(self, v, shift, bits):
        if bits == 32:
            return v
        if not v[1]:
            return con(v[0] >> shift & ((1 << bits) - 1))
        if v[0] == 0 and len(v[1]) == 1 and v[1][0][1] == 1:
            t = v[1][0][0]
            if t[0] == 'L' and t[1] * 8 <= bits and not shift:
                return v
            if t[0] == 'L' and shift % 8 == 0:
                return term(('L', bits // 8, add(t[2], con(shift // 8)), t[3]))
            if t[0] == 'ins':
                _, sh, bi, new, old = t
                if sh == shift and bi == bits:
                    return new
                if sh >= shift + bits or shift >= sh + bi:
                    return self.part(old, shift, bits)
                if sh <= shift and shift + bits <= sh + bi:
                    return self.part(new, shift - sh, bits)
            if t[0] == 'P' and t[1] == 0 and not shift:
                return v if t[2] <= bits else self.part(t[3], 0, bits)
            if t[0] in ('bool',) and not shift:
                return v
            if t[0] in ('sx', 'zx') and not shift and t[1] >= bits:
                return self.part(t[2], 0, bits)
        return term(('P', shift, bits, v))

    def store(self, s, a, size, v):
        k = self.sp(a)
        if size < 4:
            v = self.part(v, 0, size * 8)
        if k is not None:
            for o, z in list(s['stack']):
                if o < k + size and k < o + z and (o, z) != (k, size):
                    if k <= o and o + z <= k + size:
                        del s['stack'][o, z]
                    else:
                        old = s['stack'][o, z]
                        s['stack'][o, z] = term(('ins', (k - o) * 8, size * 8, v, old))
                        return
            s['stack'][k, size] = v
            return
        # a store may overlap what was loaded through another pointer: only equal bases keep their values
        for b, z in list(s['mem']):
            if b[1] != a[1] or (b[0] < a[0] + size and a[0] < b[0] + z):
                del s['mem'][b, z]
        s['epoch'] += 0 if self.only_base(s, a) else 1
        s['mem'][a, size] = v
        s['out'].append(('st', size, a, v))

    def only_base(self, s, a):
        return True                                        # loads after a store are compared by position in the list

    def go(self, pc, s, depth, seen):
        while True:
            self.steps += 1
            if self.steps > self.limit * 4:
                raise Unknown('too long')
            ins, rel = self.code.fetch(pc)
            m = ins.mnemonic
            r = s['regs']
            nxt = pc + ins.size if isinstance(pc, int) else (pc[0], pc[1] + ins.size)
            o = ins.operands

            def ea(x):
                if x.mem.segment == X.X86_REG_FS:
                    return None
                a = rel.get('mem') or con(x.mem.disp)
                if rel.get('mem') is None:
                    a = self.code.address(x.mem.disp & M) if x.mem.disp & M >= 0x400000 and x.mem.disp & M < 0x1A00000 else con(x.mem.disp)
                if x.mem.base:
                    a = add(a, r[ins.reg_name(x.mem.base)])
                if x.mem.index:
                    a = add(a, scale(r[ins.reg_name(x.mem.index)], x.mem.scale))
                return a

            def get(x):
                if x.type == X.X86_OP_IMM:
                    if rel.get('imm') is not None:
                        return rel['imm']
                    v = x.imm & M
                    return self.code.address(v) if 0x400000 <= v < 0x1A00000 and x.size == 4 else con(v & ((1 << 8 * x.size) - 1))
                if x.type == X.X86_OP_REG:
                    n = ins.reg_name(x.reg)
                    if n in r:
                        return r[n]
                    if n in PART:
                        b, sh, bi = PART[n]
                        return self.part(r[b], sh, bi)
                    raise Unknown(n)
                a = ea(x)
                return term(('junk',)) if a is None else self.load(s, a, x.size)

            def put(x, v):
                if x.type == X.X86_OP_REG:
                    n = ins.reg_name(x.reg)
                    if n in r:
                        r[n] = v
                    elif n in PART:
                        b, sh, bi = PART[n]
                        v = self.part(v, 0, bi)
                        old = r[b]
                        if not old[1] and not v[1]:
                            r[b] = con(old[0] & ~(((1 << bi) - 1) << sh) | v[0] << sh)
                        elif not old[1] and not sh and old[0] >> bi == 0:
                            r[b] = v
                        else:
                            r[b] = term(('ins', sh, bi, v, old))
                    else:
                        raise Unknown(n)
                else:
                    a = ea(x)
                    if a is not None:
                        self.store(s, a, x.size, v)

            def push(v):
                r['esp'] = add(r['esp'], con(-4))
                self.store(s, r['esp'], 4, v)

            def pop():
                v = self.load(s, r['esp'], 4)
                r['esp'] = add(r['esp'], con(4))
                return v

            if m in ('nop', 'fwait', 'wait', 'cld'):
                pass
            elif m == 'mov':
                put(o[0], get(o[1]))
            elif m == 'lea':
                put(o[0], ea(o[1]))
            elif m == 'push':
                v = get(o[0])
                push(v)
                if not (len(v[1]) == 1 and v[1][0][0][0] == 'in'):
                    s['pushed'] = s.get('pushed', 0) + 1
            elif m == 'pop':
                v = pop()
                put(o[0], v)
            elif m == 'leave':
                r['esp'] = r['ebp']
                r['ebp'] = pop()
            elif m in ('add', 'sub'):
                a, b = get(o[0]), get(o[1])
                if m == 'sub' and o[0].size < 4 or m == 'add' and o[0].size < 4:
                    v = self.part(add(a, b, 1 if m == 'add' else -1), 0, o[0].size * 8)
                else:
                    v = add(a, b, 1 if m == 'add' else -1)
                if o[0].size == 4 and v[1] == (('S', 1),) and o[0].type == X.X86_OP_REG and ins.reg_name(o[0].reg) == 'esp':
                    pass
                put(o[0], v)
                s['flags'] = ('cmp', a, b) if m == 'sub' else ('cmp', v, con(0))
            elif m in ('inc', 'dec'):
                v = add(get(o[0]), con(1 if m == 'inc' else -1))
                v = self.part(v, 0, o[0].size * 8)
                put(o[0], v)
                s['flags'] = ('cmp', v, con(0))
            elif m in ('and', 'or', 'xor'):
                a, b = get(o[0]), get(o[1])
                if m == 'xor' and a == b and o[1].type == X.X86_OP_REG:
                    v = con(0)
                elif not a[1] and not b[1]:
                    v = con({'and': a[0] & b[0], 'or': a[0] | b[0], 'xor': a[0] ^ b[0]}[m])
                elif m == 'and' and con(0) in (a, b):
                    v = con(0)
                elif m == 'or' and (0xFFFFFFFF if o[0].size == 4 else (1 << 8 * o[0].size) - 1, ()) in (a, b):
                    v = con(M if o[0].size == 4 else (1 << 8 * o[0].size) - 1)
                elif m == 'and' and o[0].size == 4 and con(0xFF) in (a, b):
                    v = self.part(a if b == con(0xFF) else b, 0, 8)
                else:
                    v = op(m, a, b)
                put(o[0], v)
                s['flags'] = ('cmp', v, con(0))
            elif m == 'neg':
                v = scale(get(o[0]), M)
                put(o[0], v)
                s['flags'] = ('neg', v)
            elif m == 'not':
                put(o[0], add(con(M), get(o[0]), -1))
            elif m in ('shl', 'sal'):
                k = get(o[1])
                a = get(o[0])
                v = scale(a, 1 << (k[0] & 31)) if not k[1] and o[0].size == 4 else op('shl', a, k)
                put(o[0], v)
                s['flags'] = ('cmp', v, con(0))
            elif m in ('shr', 'sar'):
                a, k = get(o[0]), get(o[1])
                v = con(a[0] >> (k[0] & 31)) if not a[1] and not k[1] and m == 'shr' else op(m, a, k)
                put(o[0], v)
                s['flags'] = ('cmp', v, con(0))
            elif m == 'imul' and len(o) > 1:
                a, b = get(o[-2]), get(o[-1])
                put(o[0], scale(a, b[0]) if not b[1] else scale(b, a[0]) if not a[1] else op('mul', a, b))
                s['flags'] = None
            elif m in ('imul', 'mul'):
                a, b = r['eax'], get(o[0])
                r['eax'], r['edx'] = op('mul', a, b), op('mulhi' + m[0], *sorted((a, b), key=repr))
                s['flags'] = None
            elif m == 'cdq':
                r['edx'] = op('sar', r['eax'], con(31))
            elif m in ('idiv', 'div'):
                a, b = (r['edx'], r['eax']), get(o[0])
                r['eax'], r['edx'] = op(m, a[1], b), op(m + 'r', a[1], b)
                s['flags'] = None
            elif m == 'sbb' and s['flags'] and s['flags'][0] == 'neg' and get(o[0]) == get(o[1]):
                put(o[0], op('nz', self.half(s['flags'][1])))
                s['flags'] = None
            elif m in ('movzx', 'movsx'):
                v = get(o[1])
                b = o[1].size * 8
                if m == 'movzx' or not v[1]:
                    if m == 'movsx' and v[0] >> (b - 1) & 1:
                        v = con(v[0] | ~((1 << b) - 1))
                    put(o[0], v)
                else:
                    put(o[0], term(('sx', b, v)))
            elif m == 'cmp':
                s['flags'] = ('cmp', get(o[0]), get(o[1]))
            elif m in ('fnstsw', 'lahf'):
                if m == 'lahf':
                    s['status'] = s['flags']
                r['eax'] = term(('status',))
            elif m == 'test' and ins.op_str.startswith('ah, ') and s.get('status') and r['eax'] == term(('status',)):
                f = s['status']
                if not f or f[0] not in ('x87', 'sse') or len(f) != 3:
                    raise Unknown('status')
                s['flags'] = ('x87', o[1].imm) + f[-2:]
            elif m in ('rep movsd', 'rep stosd'):
                n = r['ecx']
                if n[1] or n[0] > 64:
                    raise Unknown(m)
                for i in range(n[0]):
                    self.store(s, add(r['edi'], con(4 * i)), 4, self.load(s, add(r['esi'], con(4 * i)), 4) if m[4] == 'm' else r['eax'])
                r['edi'] = add(r['edi'], con(4 * n[0]))
                if m[4] == 'm':
                    r['esi'] = add(r['esi'], con(4 * n[0]))
                r['ecx'] = con(0)
            elif m in ('movsd', 'stosd') and not [q for q in o if q.type == X.X86_OP_REG and ins.reg_name(q.reg).startswith('xmm')]:
                self.store(s, r['edi'], 4, self.load(s, r['esi'], 4) if m[0] == 'm' else r['eax'])
                r['edi'] = add(r['edi'], con(4))
                if m[0] == 'm':
                    r['esi'] = add(r['esi'], con(4))
            elif m == 'test':
                a, b = get(o[0]), get(o[1])
                s['flags'] = ('cmp', a if a == b else op('and', a, b) if a[1] or b[1] else con(a[0] & b[0]), con(0))
            elif m == 'xchg':
                a, b = get(o[0]), get(o[1])
                put(o[0], b)
                put(o[1], a)
            elif m.startswith('set') and 'j' + m[3:] in FLIP:
                c, neg = self.cond('j' + m[3:], s['flags'])
                put(o[0], con(c ^ neg) if isinstance(c, bool) else term(('bool', c, neg)))
            elif m in FLIP or m in ('jp', 'jnp'):
                c, neg = self.cond(m, s['flags'])
                target = self.code.target(pc, ins)
                if not isinstance(c, bool):
                    c = s.get('known', {}).get(c, c)       # decided earlier on this path
                if isinstance(c, bool):
                    pc = target if c != neg else nxt
                    continue
                if target in seen or self.forks_used(s) >= self.forks:
                    raise Unknown('loop')
                yes, no = (nxt, target) if neg else (target, nxt)
                a, b = self.copy(s), self.copy(s)
                a['forks'] = b['forks'] = self.forks_used(s) + 1
                a['known'], b['known'] = {**s.get('known', {}), c: True}, {**s.get('known', {}), c: False}
                a, b = self.go(yes, a, depth, seen | {pc}), self.go(no, b, depth, seen | {pc})
                return tuple(s['out']) + ((a,) if a == b else (('if', c, a, b),)) if a != b else tuple(s['out']) + a
            elif m == 'jmp':
                if o[0].type != X.X86_OP_IMM:
                    raise Unknown('jump table')
                t = self.code.target(pc, ins)
                if t is None:
                    s['out'].append(('jmp', self.code.name(pc, ins)))
                    return tuple(s['out'])
                if t in seen or (pc, 'j') in seen:
                    raise Unknown('loop')
                seen = seen | {(pc, 'j')}
                pc = t
                continue
            elif m == 'ret':
                n = o[0].imm if o else 0
                r['esp'] = add(r['esp'], con(4 + n))
                if s['frames']:
                    pc, seen, depth = s['frames'].pop()
                    continue
                s['out'].append(('end', n, r['eax']))
                return tuple(s['out'])
            elif m == 'call':
                special = self.code.special(pc, ins)
                if special == 'prolog':
                    size = self.load(s, r['esp'], 4)       # the frame size was pushed, the slot gets the old ebp
                    s['saved'] = s.get('saved', ()) + ({q: r[q] for q in ('ebp', 'ebx', 'esi', 'edi')},)
                    r['ebp'] = r['esp']
                    r['esp'] = add(r['esp'], con(-0x1C - (size[0] + 3 & ~3)))
                elif special == 'epilog':
                    r['esp'] = add(r['ebp'], con(4))
                    r.update(s['saved'][-1])
                    s['saved'] = s['saved'][:-1]
                elif special == 'skip':
                    r['eax'] = term(('junk',))
                else:
                    t = self.code.target(pc, ins) if o[0].type == X.X86_OP_IMM else None
                    if t is not None and depth < 8 and self.code.follow(t):
                        s['frames'].append((nxt, seen, depth))
                        r['esp'] = add(r['esp'], con(-4))
                        depth += 1
                        pc = t
                        continue
                    n = self.code.pops(t) if t is not None else None
                    args = ()
                    if o[0].type == X.X86_OP_IMM:
                        who = self.code.name(pc, ins)
                    else:
                        who = ('ind', get(o[0]))
                    if n is None:                          # a call through a pointer
                        if t is not None:
                            raise Unknown('pops')
                        n = 4 * s.get('pushed', 0)
                        after, _ = self.code.fetch(nxt)
                        if after.mnemonic == 'add' and after.op_str.startswith('esp') or after.mnemonic == 'pop' and after.op_str == 'ecx':
                            n = 0
                    pushed, s['pushed'] = s.get('pushed', 0), 0
                    if n == 0 and pushed:                  # the caller removes the arguments
                        count, at = 0, nxt
                        while True:
                            after, _ = self.code.fetch(at)
                            if after.mnemonic == 'add' and after.op_str.startswith('esp'):
                                count += after.operands[1].imm // 4
                            elif after.mnemonic == 'pop' and after.op_str == 'ecx':
                                count += 1
                            else:
                                break
                            at = at + after.size if isinstance(at, int) else (at[0], at[1] + after.size)
                        count = min(count or pushed, pushed, 6)
                        who = self.code.name(pc, ins) if o[0].type == X.X86_OP_IMM else None
                        cargs = tuple(self.clean(self.load(s, add(r['esp'], con(4 * i)), 4)) for i in range(1 if who in ('NEW', 'DEL') else count))
                    args = tuple(self.clean(self.load(s, add(r['esp'], con(4 * i)), 4)) for i in range(n // 4))
                    if n == 0 and pushed:
                        args = cargs
                    this = self.clean(r['ecx']) if n or who[0] == 'ind' else None
                    s['out'].append(('call', who, this, args))
                    r['esp'] = add(r['esp'], con(n))
                    s['n'] += 1
                    r['eax'] = term(('ret', s['n']))
                    r['ecx'] = r['edx'] = term(('junk',))
                    s['mem'].clear()
                    s['epoch'] += 1
                    s['flags'] = None
            else:
                self.floating(s, m, o, ins, ea, get, put, rel)
            pc = nxt

    @staticmethod
    def forks_used(s):
        return s.get('forks', 0)

    def clean(self, v):
        return term('stack') if any(t == 'S' for t, _ in v[1]) else v

    @staticmethod
    def half(v):
        """a value and its negative are zero together: one form for both"""
        w = scale(v, M)
        return min(v, w, key=repr)

    def cond(self, m, f):
        if f is None:
            raise Unknown('flags')
        if f[0] == 'x87':                                  # test ah, mask after fnstsw: bit 0 less, bit 6 equal, bit 2 no order
            mask, a, b = f[1:]
            less, more, same = ('flt', a, b), ('flt', b, a), ('feq',) + tuple(sorted((a, b), key=repr))
            table = {(5, 'jp'): (less, True), (5, 'jnp'): (less, False), (1, 'jne'): (less, False), (1, 'je'): (less, True),
                     (0x41, 'jne'): (more, True), (0x41, 'je'): (more, False), (0x41, 'jp'): (more, False), (0x41, 'jnp'): (more, True),
                     (0x44, 'jp'): (same, True), (0x44, 'jnp'): (same, False), (0x40, 'jne'): (same, False), (0x40, 'je'): (same, True)}
            if (mask, m) not in table:
                raise Unknown('fpu test')
            return table[mask, m]
        if f[0] == 'sse':
            a, b = f[1:]
            table = {'jb': (('flt', a, b), False), 'jae': (('flt', a, b), True), 'ja': (('flt', b, a), False), 'jbe': (('flt', b, a), True)}
            if m not in table:
                raise Unknown('sse test')
            return table[m]
        if m in ('jp', 'jnp'):
            raise Unknown('parity')
        if f[0] == 'neg':
            a, b = self.half(f[1]), con(0)
        else:
            a, b = f[1], f[2]
        if not a[1] and not b[1]:
            u, v = a[0], b[0]
            su, sv = ((x ^ 0x80000000) - 0x80000000 for x in (u, v))
            t = {'je': u == v, 'jl': su < sv, 'jle': su <= sv, 'jb': u < v, 'jbe': u <= v, 'js': (u - v & M) >> 31 == 1}
            return (t[m], False) if m in t else (t[FLIP[m]], True)
        if m in ('js', 'jns'):
            return ('s', add(a, b, -1)), m == 'jns'
        if m in ('je', 'jne'):
            d = add(a, b, -1)
            one = d[1][0][0] if len(d[1]) == 1 and d[0] == 0 else None
            if one and one[0] == 'bool':                   # testing a flag that was made from a condition
                return one[1], one[2] ^ (m == 'je')
            return ('z', self.half(d)), m == 'jne'
        if repr(a) > repr(b):
            a, b, m = b, a, SWAP[m]
        if m in ('jge', 'jg', 'jae', 'ja'):
            return (FLIP[m], a, b), True
        return (m, a, b), False

    def floating(self, s, m, o, ins, ea, get, put, rel):
        x, f = s['xmm'], s['fpu']
        sizes = {'movss': 4, 'movsd': 8, 'movq': 8, 'movlps': 8, 'movlpd': 8, 'movups': 16, 'movaps': 16, 'movdqu': 16,
                 'movdqa': 16, 'movd': 4, 'movupd': 16, 'movapd': 16}

        def rd(a, n):
            return tuple(self.load(s, add(a, con(4 * i)), 4) for i in range(n // 4))
        if m in sizes and len(o) == 2:
            n = sizes[m]
            if o[1].type == X.X86_OP_MEM:
                v = rd(ea(o[1]), n)
            elif ins.reg_name(o[1].reg) in s['regs']:
                v = (get(o[1]),)
            else:
                v = x.get(ins.reg_name(o[1].reg), (con(0),) * 4)[:n // 4]
            if o[0].type == X.X86_OP_MEM:
                a = ea(o[0])
                for i in range(n // 4):
                    self.store(s, add(a, con(4 * i)), 4, v[i] if i < len(v) else con(0))
            elif ins.reg_name(o[0].reg) in s['regs']:
                put(o[0], v[0])
            else:
                x[ins.reg_name(o[0].reg)] = tuple(v) + (con(0),) * (4 - len(v))
        elif m in ('xorps', 'xorpd', 'pxor') and o[0].reg == o[1].reg:
            x[ins.reg_name(o[0].reg)] = (con(0),) * 4
        elif m in ('addss', 'subss', 'mulss', 'divss'):
            b = rd(ea(o[1]), 4)[0] if o[1].type == X.X86_OP_MEM else x.get(ins.reg_name(o[1].reg), (con(0),))[0]
            n = ins.reg_name(o[0].reg)
            v = x.get(n, (con(0),) * 4)
            x[n] = (op('f' + m[:3], v[0], b),) + tuple(v[1:])
        elif m == 'fld':
            if o[0].type == X.X86_OP_MEM:
                if o[0].size == 4:
                    f.append(self.load(s, ea(o[0]), 4))
                elif o[0].size == 8:
                    f.append(('d',) + rd(ea(o[0]), 8))
                else:
                    raise Unknown(m)
            else:
                f.append(f[-1 - (o[0].reg - X.X86_REG_ST0)])
        elif m in ('fcom', 'fcomp', 'fucomp', 'fcompp', 'fucompp') and f:
            if m.endswith('pp'):
                a, b = f.pop(), f.pop()
            else:
                a = f[-1]
                if o and o[0].type == X.X86_OP_MEM:
                    if o[0].size != 4:
                        raise Unknown(m)
                    b = self.load(s, ea(o[0]), 4)
                else:
                    b = f[-1 - ((o[0].reg - X.X86_REG_ST0) if o else 1)]
                if m[-1] == 'p':
                    f.pop()
            s['status'] = ('x87', a, b)
        elif m in ('comiss', 'ucomiss'):
            b = rd(ea(o[1]), 4)[0] if o[1].type == X.X86_OP_MEM else x.get(ins.reg_name(o[1].reg), (con(0),))[0]
            s['flags'] = ('sse', x.get(ins.reg_name(o[0].reg), (con(0),))[0], b)
        elif m == 'fxch' and f:
            i = o[0].reg - X.X86_REG_ST0 if o else 1
            f[-1], f[-1 - i] = f[-1 - i], f[-1]
        elif m in ('fldz', 'fld1'):
            f.append(con(0 if m == 'fldz' else 0x3F800000))
        elif m in ('fstp', 'fst'):
            if not f:
                raise Unknown('fpu')
            v = f[-1]
            if o[0].type == X.X86_OP_MEM:
                a = ea(o[0])
                if v[0] == 'd':
                    if o[0].size != 8:
                        raise Unknown(m)
                    self.store(s, a, 4, v[1])
                    self.store(s, add(a, con(4)), 4, v[2])
                elif o[0].size == 4:
                    self.store(s, a, 4, v)
                else:
                    raise Unknown(m)
            else:
                i = o[0].reg - X.X86_REG_ST0
                if i:
                    f[-1 - i] = v
            if m == 'fstp':
                f.pop()
        elif m in ('fadd', 'fmul', 'fsub', 'fdiv') and len(o) == 1 and o[0].type == X.X86_OP_MEM and o[0].size == 4 and f:
            f[-1] = op(m, f[-1], self.load(s, ea(o[0]), 4))
        elif m in ('faddp', 'fmulp') and len(f) > 1:
            b = f.pop()
            f[-1] = op(m[:-1], f[-1], b)
        else:
            raise Unknown(m)
        s['flags'] = s['flags'] if m.startswith('mov') or m[0] == 'f' else s['flags']


def usual(tree):
    """plain(), without two habits of the old compiler that change nothing:
    the null check in front of a placement new on the first argument, and the copy of an empty
    compare object (one byte at offset 8 of a tree)."""
    t = tuple(x for x in plain(tree))
    if len(t) == 1 and t[0][0] == 'if' and t[0][1] == ('z', (0, ((('arg', 1), 1),))) and len(t[0][2]) == 1 and t[0][2][0][0] == 'end':
        t = t[0][3]
    return _no_compare(t)


def _no_compare(t):
    o = []
    for x in t:
        if x[0] == 'if':
            x = (x[0], x[1], _no_compare(x[2]), _no_compare(x[3]))
        elif x[0] == 'st' and x[1] == 1 and x[2][0] == 8 and len(x[2][1]) == 1 and x[2][1][0][0] in (('in', 'ecx'), ('arg', 1)):
            v = x[3]
            if len(v[1]) == 1 and (v[1][0][0][0] in ('P', 'junk') or v[1][0][0][0] == 'L' and v[1][0][0][1] == 1 and v[1][0][0][2][0] == 0):
                continue
        o.append(x)
    return tuple(o)
