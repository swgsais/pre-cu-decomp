# object_offsets.py EXE DLL MAP PAIRS
# Which places does a function use behind its object and its arguments? For both sides the offsets are collected along the
# branches and through direct calls, as paths: T.4 is the word at [this+4], T.4.8 the word at [[this+4]+8]. An inlined
# helper and a called one give the same paths, so the sets can be compared. Reported are pairs in which ours fits the
# original much better when its offsets are moved by a fixed amount: a function of the class paired with one of its member or
# base at another offset. The second kind is pairs that share hardly anything.
import collections, concurrent.futures, re, struct, sys
import capstone, pefile

sys.setrecursionlimit(20000)
REGS = ['eax', 'ecx', 'edx', 'ebx', 'esp', 'ebp', 'esi', 'edi']
PART = {'al': 'eax', 'ah': 'eax', 'ax': 'eax', 'cl': 'ecx', 'ch': 'ecx', 'cx': 'ecx', 'dl': 'edx', 'dh': 'edx', 'dx': 'edx',
        'bl': 'ebx', 'bh': 'ebx', 'bx': 'ebx', 'si': 'esi', 'di': 'edi'}
MEMORY = re.compile(r'\[([^\]]*)\]')
DEEP, MOST = 4, 1500
SIZE = {'byte': 1, 'word': 2, 'dword': 4, 'qword': 8, 'xmmword': 16, 'tbyte': 10}
LOCAL, NUMBER, OTHER = ('S',), ('#',), ('?',)            # a place on the stack, a known number, anything else


def parse(m):
    """base, displacement and whether an index takes part"""
    base, disp, index, sign = None, 0, False, 1
    for t in m.replace('- ', '+ -').split(' + '):
        t = t.strip()
        if '*' in t:
            index = True
        elif t in REGS:
            if base is None:
                base = t
            else:
                index = True
        else:
            disp += int(t, 0)
    return base, (disp + 0x80000000 & 0xFFFFFFFF) - 0x80000000, index


class Side:
    def __init__(self, image, base, skip):
        self.image, self.base, self.skip = image, base, skip
        self.md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
        self.known, self.busy, self.pops = {}, set(), {}

    def code(self, at):
        o = at - self.base
        return self.md.disasm_lite(self.image[o:o + 600], at) if 0 <= o < len(self.image) else ()

    def table(self, at):
        out, o = [], at - self.base
        while 0 < o < len(self.image) - 4 and len(out) < 400:
            t = struct.unpack_from('<I', self.image, o)[0]
            if not self.low <= t < self.high:
                break
            out.append(t)
            o += 4
        return out

    def summary(self, start):
        """paths used, what eax holds at the end, bytes of arguments removed"""
        if start in self.known:
            return self.known[start]
        if start in self.busy or len(self.busy) > 60:
            return None
        self.busy.add(start)
        used, back, pop = set(), None, 0
        todo, seen = [(start, {'ecx': (('T',), 0), 'esp': (LOCAL, 0)}, {})], set()
        steps = 0
        while todo and steps < 6000:
            at, r, st = todo.pop()
            if at in seen:
                continue
            following = at
            while following is not None:
                at, following, after = following, None, None
                for a, n, op, arg in self.code(at):
                    after = a + n
                    if a in seen:
                        break
                    seen.add(a)
                    steps += 1
                    p = arg.split(', ')
                    # memory operands: note the place, and what is loaded from it
                    value, where = None, None
                    m = MEMORY.search(arg)
                    if 'es:[' in arg or op.startswith('rep'):
                        # string instructions: both pointers move on, a known count gives the whole range
                        size = {'b': 1, 'w': 2, 'd': 4}.get(op[-1], 4)
                        count = 1
                        if op.startswith('rep'):
                            c = r.get('ecx')
                            count = c[1] if c and c[0] == NUMBER and 0 < c[1] < 300 else 1
                            r['ecx'] = None
                        for q in ('esi', 'edi') if 'mov' in op or 'cmps' in op else ('edi',):
                            q_ = r.get(q)
                            if q_ and q_[0] not in (LOCAL, NUMBER, OTHER) and len(q_[0]) <= DEEP:
                                used.update(q_[0] + (q_[1] + x & ~3,) for x in range(0, count * size, 4) or (0,))
                            if q_ and q_[0] == LOCAL:
                                if q == 'edi':
                                    for x in range(0, count * size, 4):
                                        st[q_[1] + x] = (OTHER, 0)
                            r[q] = (q_[0], q_[1] + count * size) if q_ else None
                        continue
                    if m and op != 'lea' and 'fs:' not in arg:
                        b, d, ix = parse(m[1])
                        s = r.get(b) if b else None
                        if s:
                            path, k = s
                            if path == LOCAL:
                                if not ix:
                                    where = k + d
                                    value = st.get(where)
                                    if value is None and where >= 4 and not where & 3 and where < 64:
                                        value = (('A%d' % (where // 4 - 1),), 0)
                            elif path not in (NUMBER, OTHER) and len(path) <= DEEP and not ix and -0x100 <= k + d < 0x10000:
                                w = SIZE.get(arg[:m.start()].split(' ptr')[0].split(' ')[-1], 4)
                                if len(used) < MOST:
                                    used.update(path + (k + d + x & ~3,) for x in range(0, w, 4))
                                if len(path) < DEEP:
                                    value = (path + (k + d,), 0)
                    sp = r.get('esp')
                    if op == 'push':
                        v = value if m else r.get(arg) if arg in REGS else (NUMBER, int(arg, 0)) if arg[:1].isdigit() else None
                        v = v or (OTHER, 0)
                        if sp:
                            r['esp'] = (sp[0], sp[1] - 4)
                            st[sp[1] - 4] = v
                    elif op == 'pop':
                        if sp:
                            if arg in REGS:
                                r[arg] = st.get(sp[1])
                            r['esp'] = (sp[0], sp[1] + 4)
                    elif op in ('call', 'jmp') and not (op == 'jmp' and arg.startswith('0x') and self.low <= int(arg, 16) < self.high and int(arg, 16) not in self.entries):
                        t = int(arg, 16) if arg.startswith('0x') else 0
                        if op == 'jmp' and not t:
                            if m and '*4' in arg:
                                for x in self.table(parse(m[1])[1]):
                                    todo.append((x, dict(r), dict(st)))
                            break
                        q = self.summary(t) if t and t not in self.skip else None
                        if t in self.skip:
                            # the exception prologue sets ebp to the frame of its caller
                            if sp:
                                r['ebp'] = (LOCAL, -4)
                                r['esp'] = (LOCAL, sp[1] - 12)
                            continue
                        first = sp[1] if sp else None
                        passed = [r.get('ecx')] + [st.get(first + 4 * x) for x in range(8)] if first is not None else []
                        if t in self.copies and first is not None:
                            n_ = st.get(first + 8)
                            n_ = n_[1] if n_ and n_[0] == NUMBER and 0 < n_[1] < 1200 else 4
                            for q_ in (st.get(first), st.get(first + 4) if self.copies[t] else None):
                                if q_ and q_[0] not in (LOCAL, NUMBER, OTHER) and len(q_[0]) <= DEEP:
                                    used.update(q_[0] + (q_[1] + x & ~3,) for x in range(0, n_, 4))
                        if op == 'jmp' and first is not None:
                            first += 4
                        if q:
                            for path in q[0]:
                                root = path[0]
                                s = r.get('ecx') if root == 'T' else (st.get(first + 4 * int(root[1:])) if first is not None else None)
                                if s is None and root != 'T' and first is not None and first + 4 * int(root[1:]) >= 4 and op == 'jmp':
                                    s = (('A%d' % ((first + 4 * int(root[1:])) // 4 - 1),), 0)
                                if s and s[0] not in (LOCAL, NUMBER, OTHER) and len(used) < MOST:
                                    new = s[0] + (s[1] + path[1],) + path[2:]
                                    if len(new) <= DEEP + 1:
                                        used.add(new)
                            e = q[1]
                            if e and e[0][0] not in 'S#?':
                                s = r.get('ecx') if e[0][0] == 'T' else (st.get(first + 4 * int(e[0][0][1:])) if first is not None else None)
                                e = ((s[0] + (s[1] + e[0][1],) + e[0][2:], e[1]) if len(e[0]) > 1 else (s[0], s[1] + e[1])) if s and s[0] not in (LOCAL, NUMBER, OTHER) else None
                            r['eax'] = e if e is None or e[0] not in (LOCAL, NUMBER, OTHER) else None
                        else:
                            r['eax'] = None
                        r['ecx'] = r['edx'] = None
                        for q_ in passed:                 # the callee may write where it was given a local
                            if q_ and q_[0] == LOCAL:
                                for x in range(0, 16, 4):
                                    st[q_[1] + x] = (OTHER, 0)
                        if op == 'jmp':
                            back, pop = r['eax'], q[2] if q else 0
                            break
                        if sp:
                            r['esp'] = (sp[0], sp[1] + (q[2] if q else 0))
                    elif op.startswith('ret'):
                        back, pop = r.get('eax'), int(arg, 0) if arg else 0
                        break
                    elif op[0] == 'j' or op.startswith('loop'):
                        t = int(arg, 16)
                        if op == 'jmp':
                            todo.append((t, r, st))
                            break
                        todo.append((t, dict(r), dict(st)))
                    elif op == 'int3':
                        break
                    elif op == 'mov':
                        v = value if m and not p[0].endswith(']') else r.get(p[1])
                        if p[0].endswith(']'):
                            if where is not None:
                                st[where] = (v if p[1] in REGS else (NUMBER, int(p[1], 0)) if p[1][:1].isdigit() and 'dword' in p[0] else None) or (OTHER, 0)
                        elif p[0] in REGS:
                            r[p[0]] = (NUMBER, int(p[1], 0)) if p[1][:1].isdigit() else v
                        elif p[0] in PART:
                            r[PART[p[0]]] = None
                    elif op == 'lea':
                        b, d, ix = parse(m[1])
                        s = r.get(b) if b and not ix else None
                        r[p[0]] = (s[0], s[1] + d) if s else None
                    elif op in ('add', 'sub') and p[0] in REGS:
                        s = r.get(p[0])
                        r[p[0]] = (s[0], (s[1] + (int(p[1], 0) if op == 'add' else -int(p[1], 0)) + 0x80000000 & 0xFFFFFFFF) - 0x80000000) if s and re.fullmatch(r'-?(0x)?[0-9a-f]+', p[1]) else None
                    elif op in ('inc', 'dec') and p[0] in REGS:
                        s = r.get(p[0])
                        r[p[0]] = (s[0], s[1] + (1 if op == 'inc' else -1)) if s else None
                    elif op == 'leave':
                        s = r.get('ebp')
                        r['esp'] = (s[0], s[1] + 4) if s else None
                        r['ebp'] = st.get(s[1]) if s else None
                    elif op == 'and' and p[0] == 'esp':
                        pass
                    elif op in ('cmp', 'test', 'nop') or op[0] == 'f':
                        pass
                    elif op == 'xchg' or op.startswith('cmov'):
                        r[PART.get(p[0], p[0])] = None
                    elif p[0] in REGS or p[0] in PART:
                        r[PART.get(p[0], p[0])] = None
                    elif where is not None and p[0].endswith(']'):
                        st[where] = (OTHER, 0)
                    if op in ('cdq', 'mul', 'imul', 'div', 'idiv'):
                        r['edx'] = None
                        if op != 'cdq' and len(p) == 1:
                            r['eax'] = None
                else:                                    # the piece that was decoded is used up: go on behind it
                    if after is not None and after not in seen and steps < 6000:
                        following = after
        self.busy.discard(start)
        self.known[start] = (used, back, pop)
        return self.known[start]


def symbols(path):
    at, skip, copies = {}, set(), {}
    for l in open(path, encoding='latin1'):
        m = re.match(r'\s*0001:[0-9a-f]{8}\s+(\S+)\s+([0-9a-f]{8})\s', l)
        if m:
            at.setdefault(m[1], int(m[2], 16))
            if m[1].startswith('__EH_prolog') or m[1].startswith('__SEH_prolog') or m[1] == '__chkstk':
                skip.add(int(m[2], 16))
            if m[1] in ('_memmove', '_memcpy', '_memset'):
                copies[int(m[2], 16)] = m[1] != '_memset'
    return at, skip, copies


def work(which, image, work_list, at, skip, copies):
    pe = pefile.PE(image, fast_load=True)
    s = Side(bytes(pe.get_memory_mapped_image()), pe.OPTIONAL_HEADER.ImageBase, skip)
    s.low, s.high = s.base + 0x1000, s.base + (0x11DC000 if which == 0 else 0x1570000)
    s.entries, s.copies = at, copies
    out = {}
    for v, a in work_list:
        q = s.summary(a)
        out[v] = q[0] if q else set()
    return out


def near(a, b):
    return len(a & b) / max(1, len(a | b))


def move(s, d):
    return {(p[0], p[1] + d) + p[2:] for p in s}


if __name__ == '__main__':
    exe, dll, names, pairs = sys.argv[1:5]
    at, skip, copies = symbols(names)
    P = [(int(l.split()[0], 16), l.split()[1]) for l in open(pairs)]
    P = [(v, s) for v, s in P if s in at]
    entries = {int(l.split()[0], 16) for l in open(pairs)}
    with concurrent.futures.ProcessPoolExecutor(8) as pool:
        parts = [P[i::4] for i in range(4)]
        a = [pool.submit(work, 0, exe, [(v, v) for v, _ in p], entries, {0x131E4E4}, {0x131D240: True, 0x132C190: True, 0x1333100: False}) for p in parts]
        b = [pool.submit(work, 1, dll, [(v, at[s]) for v, s in p], set(at.values()), skip, copies) for p in parts]
        A, B = {}, {}
        for x in a:
            A.update(x.result())
        for x in b:
            B.update(x.result())
    count = collections.Counter()
    for v, s in P:
        for root in ('T', 'A0', 'A1', 'A2'):
            x, y = ({p for p in A[v] if p[0] == root}, {p for p in B[v] if p[0] == root})
            if not x or not y:
                count[root, 'one side' if x or y else 'none'] += 1
                continue
            n = near(x, y)
            count[root, 'same' if n == 1 else 'close' if n >= .5 else 'far'] += 1
            # once with everything, once with the fields of the object itself only
            if len(sys.argv) > 5 and root == 'T':
                with open(sys.argv[5], 'a') as f:
                    f.write('%08X\t%s\t%s\t%s\n' % (v, ' '.join('%X' % p[1] for p in sorted(x) if len(p) == 2), ' '.join('%X' % p[1] for p in sorted(y) if len(p) == 2), s))
            x1, y1 = {p for p in x if len(p) == 2}, {p for p in y if len(p) == 2}
            for deep, x, y in ((True, x, y), (False, x1, y1)):
                n = near(x, y)
                best = max(((near(x, move(y, d)), -abs(d), d) for d in range(-64, 65, 4) if d), default=(0, 0, 0))
                kind = 'moved' if best[0] > n + .25 or best[0] >= .5 > n else 'apart' if not deep and not x & y else 'far' if deep and n < .15 and len(x) > 2 and len(y) > 2 else ''
                if kind:
                    show = lambda q: ' '.join('.'.join('%X' % k for k in p[1:]) for p in sorted(q)[:9])
                    print('0x%08X %s %s %s %.2f moved by %d %.2f | %s | %s | %s' % (v, kind, 'deep' if deep else 'own', root, n, best[2], best[0], show(x), show(y), s[:110]))
    print(sorted(count.items()), file=sys.stderr)
