# Stand-ins for the calls that both a function and its rebuilt copy make, for recomp/difftest/difftest.cpp.
#
#   python tools/python/difftest_calls.py <original.exe> <list of addresses> <name> [all]
#
# A function that calls into the system, or through made-up class tables, faults on both sides and stays
# undecided. Here the calls that both bodies make are replaced by a stand-in that notes the arguments and
# returns the same value on both sides. Calls only one side makes (the other has them inlined) run for real,
# with their own calls treated the same way. Virtual calls and imports get a stand-in too, and zero globals
# that both sides use are filled alike. Without "all" only callees that are undecided themselves are replaced.
# Results: build/dt/<name>.tsv as difftest.py writes them; the calls of both sides are compared as well.
import bisect, collections, csv, os, re, sys
import capstone, pefile
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import difftest

LOW, HIGH = 0x401000, 0x15DC000           # code of the original
SAVED = {'ebx', 'esi', 'edi', 'ebp'}
X87_USE = ('fstp', 'fst', 'fcom', 'fcomp', 'fcompp', 'fucom', 'fucomp', 'fucompp', 'fmul', 'fadd', 'fsub', 'fsubr', 'fdiv',
           'fdivr', 'fchs', 'fabs', 'fsqrt', 'fmulp', 'faddp', 'fsubp', 'fsubrp', 'fdivp', 'fdivrp', 'fistp', 'fist',
           'ftst', 'fxch', 'fcos', 'fsin', 'frndint')
WILD = 'DT_WILD' in os.environ          # memory on demand, see recomp/difftest/wild.h
RUN_FOR_REAL = re.compile(r'^\?\?[01_]|^_|^\?\?[23]|_STL@@|^\?\?\$')

# library calls with a stand-in: arguments and result; the copy has the same name with an underscore, or the 32-bit time version
LIBRARY = dict(fopen='PP P', fclose='P 4', fread='P44P 4', fwrite='P44P 4', fflush='P 4', ftell='P 4', fseek='P44 4', fgets='P4P P',
               fputs='PP 4', getenv='P P', strtod='PP D', atof='P D', mktime='P 4', gmtime='P P', strftime='P4PP 4',
               fprintf='PP 4', printf='P 4', __RTtypeid='P P')


class Image:
    """decoded functions of one side, on demand"""
    def __init__(self, path, starts):
        self.pe = pefile.PE(path, fast_load=True)
        self.pe.parse_data_directories([pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_IMPORT']])
        self.base = self.pe.OPTIONAL_HEADER.ImageBase
        self.memory = self.pe.get_memory_mapped_image()
        self.starts = sorted(starts)
        self.names = {i.address: (i.name or b'%d' % i.ordinal).decode() for d in self.pe.DIRECTORY_ENTRY_IMPORT for i in d.imports}
        self.decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
        self.seen, self.removed = {}, {}

    def body(self, va):
        if va not in self.seen:
            self.seen[va] = self.read(va)
        return self.seen[va]

    def removes(self, va):
        """bytes of arguments a function removes itself, None when unknown"""
        if va not in self.removed:
            i = bisect.bisect_right(self.starts, va)
            end = min(self.starts[i] if i < len(self.starts) else va + 0x4000, va + 0x4000)
            code = self.decoder.disasm_lite(bytes(self.memory[va - self.base:end - self.base]), va) if 0 <= va - self.base < len(self.memory) else ()
            found = {int(o or '0', 0) for _, _, m, o in code if m == 'ret'}
            self.removed[va] = next(iter(found)) if len(found) == 1 else None
        return self.removed[va]

    def read(self, va):
        i = bisect.bisect_right(self.starts, va)
        end = min(self.starts[i] if i < len(self.starts) else va + 0x4000, va + 0x4000)
        code = list(self.decoder.disasm_lite(bytes(self.memory[va - self.base:end - self.base]), va))
        labels = {int(o, 16) for _, _, m, o in code if m[0] == 'j' and o.startswith('0x')}
        calls, virtual, tails, imports, rets, data = [], [], [], [], set(), set()
        pushed, written, early, before = 0, set(), True, []
        for k, (at, size, m, o) in enumerate(code):
            if at in labels:
                pushed, before = 0, []
            for x in re.findall(r'\[(?:e\w\w(?:\*[1248])? \+ )?0x([0-9a-f]{6,8})\]', o):
                data.add(int(x, 16))
            if m == 'push':
                if o in SAVED and o not in written or o == 'ecx' and k < 9 and 'ecx' not in written:
                    continue
                if early and k < 6 and any('fs:[' in x[3] for x in code[k:k + 5]) and (o == '-1' or o.startswith('0x') or o == 'eax'):      # exception frame
                    continue
                pushed += 4
            elif m == 'sub' and o.startswith('esp, '):
                if k > 12 and o[5:6].isdigit():         # anything else is data read as code
                    pushed += int(o[5:], 0)
            elif m == 'ret':
                rets.add(int(o or '0', 0)); pushed, before = 0, []
            elif m == 'call' or m == 'jmp' and not (o.startswith('0x') and va <= int(o, 16) < end):
                after = code[k + 1] if k + 1 < len(code) else (0, 0, '', '')
                cleanup = after[2] == 'add' and after[3].startswith('esp, ')
                pop, keep = 0 if cleanup else pushed, 0
                if o.startswith('0x'):
                    if size == 5:
                        far = self.jump_thunk(int(o, 16))
                        if far:                 # an import reached through a jump: its name says what it removes
                            s = signature(far) if far[0] == '?' else None
                            known = s and s[0] and 'X' not in s[2]
                            imports.append((at, far, sum(8 if c in 'DQ' else 4 for c in s[2]) if known else pop, 'F' if s and s[1] in 'FD' else 'P'))
                        else:
                            calls.append((at, int(o, 16)))
                            # the original pushes the arguments of this call before the virtual call that gives its object
                            need = None if cleanup else self.removes(int(o, 16))
                            missing = (need or 0) - pushed
                            for n in reversed(before):
                                if missing <= 0:
                                    break
                                back, slot, had, number = virtual[n]
                                virtual[n] = (back, slot, had - min(had, missing), number); missing -= min(had, missing)
                            if need and 0 < pushed - need <= 16:
                                keep = pushed - need
                else:
                    x = re.fullmatch(r'dword ptr \[0x([0-9a-f]+)\]', o)
                    if x and int(x[1], 16) in self.names:
                        if size == 6:
                            imports.append((at, self.names[int(x[1], 16)], pop))
                    elif m == 'jmp' and 'e' in o and '*' not in o:
                        x = re.fullmatch(r'dword ptr \[e\w\w(?: \+ (0x[0-9a-f]+|\d+))?\]', o)
                        if x:
                            tails.append(int(x[1] or '0', 0))
                    elif m == 'call':
                        x = re.fullmatch(r'dword ptr \[e\w\w(?: \+ (0x[0-9a-f]+|\d+))?\]', o)
                        if pop and self.cleaned_later(code, k + 1, pop):
                            pop = 0
                        virtual.append((at + size, int(x[1] or '0', 0) if x else 0xFFFF, pop, self.takes_float(code, k + 1)))
                        before.append(len(virtual) - 1)
                pushed, early = keep, False
            elif m[0] == 'j':
                early = False
            w = re.match(r'(e\w\w)\b', o)
            if w and m not in ('push', 'cmp', 'test', 'call', 'jmp'):
                written.add(w[1])
        return dict(tails=tails, calls=calls, virtual=virtual, imports=imports, rets=rets, data=data)

    def jump_thunk(self, va):
        i = va - self.base
        if not 0 <= i < len(self.memory) - 6 or bytes(self.memory[i:i + 2]) != b'\xff\x25':
            return None
        return self.names.get(int.from_bytes(bytes(self.memory[i + 2:i + 6]), 'little'))

    @staticmethod
    def cleaned_later(code, k, size):
        """the caller removes the arguments, but some moves later"""
        for at, length, m, o in code[k:k + 10]:
            if m == 'add' and o.startswith('esp, '):
                return int(o[5:], 0) == size
            if m in ('push', 'pop', 'call', 'ret') or m[0] == 'j':
                return False
        return False

    @staticmethod
    def takes_float(code, k):
        for at, size, m, o in code[k:k + 7]:
            if m in X87_USE:
                return True
            if m[0] == 'f' or m == 'call' or m[0] == 'j' or m == 'ret':
                return False
        return False


def split(text):
    out, depth, last = [], 0, 0
    for i, c in enumerate(text):
        depth += c in '<(['
        depth -= c in '>)]'
        if c == ',' and not depth:
            out.append(text[last:i]); last = i + 1
    return [x.strip() for x in out + [text[last:]]]


def kind_of(t):
    """P pointer, W buffer, O pointer to a plain number that may be written, F float, D double, Q 8 bytes, 1 2 4 numbers, V void, X by value"""
    t = re.sub(r' const$', '', t.strip())
    if t.endswith(('*', '&')) or '(' in t:
        base = t.rstrip('*& ')
        if '(' not in t and 'const' not in t and base in ('float', 'int', 'long', 'unsigned long', 'unsigned int'):
            return 'O'
        if t == 'void *':
            return 'W'
        return 'P'
    t = re.sub(r'^(const|volatile) ', '', t)
    table = {'float': 'F', 'double': 'D', '__int64': 'Q', 'unsigned __int64': 'Q', 'bool': '1', 'char': '1', 'signed char': '1',
             'unsigned char': '1', 'short': '2', 'unsigned short': '2', 'wchar_t': '2', 'char16_t': '2', 'int': '4', 'long': '4',
             'unsigned int': '4', 'unsigned long': '4', 'void': 'V', '...': 'E'}
    return table.get(t, '4' if t.startswith('enum ') else 'X')


# results that the caller makes room for, and nothing but floats in them: a 8 bytes, b 12, c 16, d 48
PLAIN = {'Vector2d': 'a', 'Vector': 'b', 'Sphere': 'c', 'Quaternion': 'c', 'VectorArgb': 'c', 'Transform': 'd'}


def signature(symbol):
    """(member, kind of the result, kinds of the arguments) or None"""
    text = re.sub(r'^\[thunk\]:\s*', '', difftest.full(symbol))
    m = re.match(r'(?:(?:public|protected|private): )?(static )?(?:virtual )?(.*?)\s*(__cdecl|__thiscall|__stdcall)\s', text)
    if not m or not text.rstrip().rstrip('const').rstrip().endswith(')'):
        return None
    member, end = m[3] == '__thiscall', text.rindex(')')
    depth, i = 0, end
    while True:
        depth += text[i] == ')'
        depth -= text[i] == '('
        if not depth:
            break
        i -= 1
    args = [kind_of(a) for a in split(text[i + 1:end])]
    args = [a for a in args if a not in 'VE']
    result = kind_of(m[2]) if m[2] else ('S' if symbol.startswith(('??0', '??_G', '??_E')) else 'V')
    plain = PLAIN.get(re.sub(r'^class | const$', '', m[2].strip())) if result == 'X' else None
    if plain:
        return member, plain, 'P' + ''.join(args)
    return member, result, ''.join(args)


def closure(image, start, expand, resolve):
    """call sites of a body and of the helpers in `expand`, as key -> sites"""
    todo, seen, found = [start], {start}, collections.defaultdict(list)
    bodies = []
    while todo and len(seen) < 60:
        va = todo.pop(); body = image.body(va); bodies.append(body)
        for at, to in body['calls']:
            key, to = resolve(to)
            found[key].append(at)
            if key in expand and to not in seen:
                seen.add(to); todo.append(to)
    return found, bodies


def further(image, start, stood, resolve):
    """a body and everything it reaches without passing a stand-in"""
    todo, seen, bodies = [start], {start}, []
    while todo and len(bodies) < 150:
        body = image.body(todo.pop(0)); bodies.append(body)
        for _, to in body['calls']:
            key, to = resolve(to)
            if key not in stood and to not in seen:
                seen.add(to); todo.append(to)
    return bodies


def main():
    exe, wanted, name = sys.argv[1:4]
    every = 'all' in sys.argv[4:]
    pairs = {int(v, 16): s for v, s in difftest.load_pairs().items()}
    copies = difftest.load_map(difftest.DLL + '.map')
    pe = pefile.PE(difftest.DLL + '.dll', fast_load=True); base = pe.OPTIONAL_HEADER.ImageBase
    start = {copies[s] + base: v for v, s in pairs.items() if s in copies}
    registry = [int(r['va'], 16) for r in csv.DictReader(open('symbols/functions.csv', encoding='utf-8'))]
    library = {}
    for r in csv.DictReader(open('symbols/functions.csv', encoding='utf-8')):
        if r['status'] == 'library' and r['name'] in LIBRARY:
            kinds, result = LIBRARY[r['name']].split()
            for symbol in ('_' + r['name'], '__%s32' % r['name']):
                if symbol in copies:
                    va = int(r['va'], 16); start[copies[symbol] + base] = va; library[va] = '0 N%s %s' % (result, kinds)
    org = Image(exe, registry)
    cpy = Image(difftest.DLL + '.dll', [a + base for a in copies.values() if a < 0x1600000])
    cpy.names.update(org.names)            # library calls of the copy go through the original's import table
    undecided = set()
    for line in open(difftest.OUT + 'all.tsv'):
        c = line.split('\t')
        if c[1].isdigit() and int(c[1]) < 4:
            undecided.add(int(c[0], 16))
    bind = sorted((int(a, 16), int(n, 16), int(v, 16)) for a, n, v in (l.split() for l in open('build/hooks/bind.txt')))
    to_copy = {v + i: a + i for a, n, v in bind if v >= 0x184D000 and n >= 4 for i in range(0, max(n, 1), 4)}

    def resolve_org(va):
        for _ in range(4):
            if va in pairs or not LOW <= va < HIGH:
                break
            b = org.body(va)
            if len(b['calls']) == 1 and b['calls'][0][0] == va and org.memory[va - org.base] == 0xE9:
                va = b['calls'][0][1]
            else:
                break
        return va, va

    def resolve_cpy(va):
        for _ in range(4):
            if va in start or not 0x1000 <= va - base < 0x15D0000 or cpy.memory[va - base] != 0xE9:
                break
            va = va + 5 + int.from_bytes(cpy.memory[va - base + 1:va - base + 5], 'little', signed=True)
        return start.get(va, -va), va

    signatures = {}

    def stand_in(key):
        """bytes removed, kind of the object and the result, kinds of the arguments; None when it must run for real"""
        if key in library:
            return library[key]
        symbol = pairs.get(key)
        if not symbol or symbol not in copies or re.match(r'_|\?\?[23]|\?\?_[UV]', symbol):
            return None
        if symbol not in signatures:
            signatures[symbol] = signature(symbol)
        s = signatures[symbol]
        if not s or s[1] == 'X':
            return None
        rets = org.body(key)['rets'] | cpy.body(copies[symbol] + base)['rets']
        size = sum(8 if c in 'DQ' else 4 for c in s[2])
        pop = next(iter(rets)) if len(rets) == 1 else size if s[0] and 'X' not in s[2] else 0 if not s[0] else None
        if pop is None or len(rets) > 1:
            return None
        return '%X %s%s %s' % (pop, 'M' if s[0] else 'N', s[1], s[2].split('X')[0][:12] or '-')

    rest = {}
    lines, stats = [], collections.Counter()
    for va in (int(l, 16) for l in open(wanted) if l.strip()):
        if va not in pairs or pairs[va] not in copies:
            continue
        mine = copies[pairs[va]] + base
        left, right = set(), set()
        for _ in range(3):
            a, bodies_a = closure(org, va, left, resolve_org)
            b, bodies_b = closure(cpy, mine, right, resolve_cpy)
            left, right = set(a) - set(b), set(b) - set(a)
        items, later = [], []
        for key in set(a) & set(b):
            if key == va or (not every and key not in undecided):
                continue
            real = key in pairs and RUN_FOR_REAL.search(pairs[key]) and '0MemoryBlockManager@@' not in pairs[key]
            how = stand_in(key)
            if not how:
                continue
            for side, sites, off in (('O', a[key], 0), ('C', b[key], base)):
                (later if real else items).extend(['%s %X %X %s' % (side, at - off, key, how) for at in sites])
        # imports by name, virtual calls by their place in the class table, when both sides remove the same bytes
        for kind, code in (('imports', 'I'),) if WILD else (('imports', 'I'), ('virtual', 'V')):
            groups = []
            for bodies in (bodies_a, bodies_b):
                g = collections.defaultdict(list)
                for body in bodies:
                    for x in body[kind]:
                        g[x[1]].append(x)
                groups.append(g)
            if kind == 'virtual':          # the last call of the function under test, made as a jump
                pop = next(iter(org.body(va)['rets']), 0)
                for g, body in zip(groups, (org.body(va), cpy.body(mine))):
                    for key in body['tails']:
                        g[key].append((1 if g is groups[0] else base + 1, key, pop, False))
            for key in set(groups[0]) & set(groups[1]):
                pops = [{x[2] for x in g[key]} for g in groups]
                for side, g, own, other, off in (('O', groups[0], pops[0], pops[1], 0), ('C', groups[1], pops[1], pops[0], base)):
                    for x in g[key]:
                        pop = x[2] if x[2] in other else next(iter(other)) if len(other) == 1 and side == 'C' else x[2]
                        number = key if kind == 'virtual' else sum(ord(c) * 31 ** (i % 5) for i, c in enumerate(key)) & 0xFFFFFF
                        real = 'F' if kind == 'virtual' and x[3] else x[3] if kind == 'imports' and len(x) > 3 else 'P'
                        if kind == 'imports' and key in KEEP_IMPORT:
                            continue
                        items.append('%s %X %X %X %s%s -' % ({'O': 'V', 'C': 'W'}[side] if code == 'V' else {'O': 'I', 'C': 'J'}[side],
                                                              x[0] - off, 0x80000000 | number, pop, 'N', real))
        extra_slots = []
        # a call through a pointer: known by the address it leads to, which is the same made-up one on both sides
        if WILD:
            stood = {int(x.split()[2], 16) for x in items if x[0] in 'OC'}
            both = (('U', further(org, va, stood, resolve_org), 0), ('T', further(cpy, mine, stood, resolve_cpy), base))
            sizes = [collections.defaultdict(set), collections.defaultdict(set)]
            for (_, bodies, _), size in zip(both, sizes):
                for body in bodies:
                    for x in body['virtual']:
                        size[x[1]].add(x[2])
            for (kind, bodies, off), other in zip(both, reversed(sizes)):
                for body in bodies:
                    for x in body['virtual']:
                        # one place of the class table takes one number of arguments: the smaller count is the right one
                        pop = min(other[x[1]]) if x[1] != 0xFFFF and len(other[x[1]]) == 1 and min(other[x[1]]) < x[2] else x[2]
                        extra_slots.append('%s %X 0 %X N%s -' % (kind, x[0] - off, pop, 'F' if x[3] else 'P'))
            own = signature(pairs[va])
            items.append('U 1 0 %X N%s -' % (next(iter(org.body(va)['rets']), 0), 'F' if own and own[1] in 'FD' else 'P'))
        for g in sorted(set().union(*(x['data'] for x in bodies_a))):
            if g & ~3 in to_copy and 0x184D000 <= g < 0x19BD000 and not 0x19A8F08 <= g < 0x19A8F50:      # not the node pool
                items.append('G %X %X' % (g & ~3, to_copy[g & ~3]))
        stats['with stand-ins'] += bool(items)
        if len(items) > 900:
            items = items[:900]; stats['cut'] += 1
        items += extra_slots[:3000]
        lines.append((va, ';'.join(items))); rest['%08X' % va] = ';'.join(later[:900 - len(items)])
    print(dict(stats), 'functions', len(lines))
    extra = {'%08X' % va: text for va, text in lines}
    results, todo, added = {}, sorted(extra), collections.defaultdict(set)
    known = sorted(pairs); mine = sorted(start)
    for turn in range(14):
        for r in difftest.compare(exe, [(v, pairs[int(v, 16)]) for v in todo], name, extra):
            if r:
                results[r[0].upper()] = r
        # both sides stop in the same function, called from somewhere further down: that one gets a stand-in too
        again = []
        for v in todo:
            m = re.match(r'both stop at (\w+) on \w+, copy (\w+)', results[v][7]) if v in results else None
            if not m or int(results[v][1]):
                continue
            x, y = int(m[1], 16), int(m[2], 16) + base
            f = registry[bisect.bisect_right(registry, x) - 1] if LOW <= x < HIGH else 0
            g = start.get(mine[bisect.bisect_right(mine, y) - 1], 0)
            new = {f} if f and f == g and f != int(v, 16) and f not in added[v] else set()
            for k in new:
                how = stand_in(k)
                added[v].add(k)
                if how:
                    extra[v] = 'E %X %X %s;F %X %X %s;' % (k, k, how, copies[pairs[k]], k, how) + extra[v]
                    again.append(v)
        todo = sorted(set(again))
        if not todo or turn == 8:          # what is left also gets stand-ins for constructors, containers and templates
            todo = [v for v in sorted(results) if not int(results[v][1]) and rest.get(v) and results[v][7].startswith('both')]
            for v in todo:
                extra[v] = rest.pop(v) + ';' + extra[v]
        print('turn', turn, 'again', len(todo), flush=True)
        if not todo:
            break
    # A stand-in is wrong for a function that one side calls and the other has built in: differing functions run again
    # without those, then without the one named in the difference. A run that no longer decides anything changes nothing.
    def without(text, turn, detail):
        parts = [x for x in text.split(';') if x]
        count = collections.Counter((x.split()[0], x.split()[2]) for x in parts if x[0] in 'OC')
        named = re.search(r'call ([0-9A-F]{8})', detail)
        named = int(named[1], 16) if named else 0
        keep = []
        for x in parts:
            f = x.split()
            key = int(f[2], 16) if x[0] in 'OCEF' else 0
            library = key in pairs and RUN_FOR_REAL.search(pairs[key])
            if key and (key == named or x[0] in 'OC' and count['O', f[2]] != count['C', f[2]] or turn and library):
                continue
            keep.append(x)
        return ';'.join(keep)

    differ = [v for v in sorted(results) if results[v][1] != results[v][2]]
    for turn in range(6):
        todo = []
        for v in differ:
            text = without(extra[v], turn, results[v][7])
            if text != ';'.join(x for x in extra[v].split(';') if x):
                extra[v] = text; todo.append(v)
        print('without', turn, 'again', len(todo), flush=True)
        if not todo:
            break
        differ = []
        for r in difftest.compare(exe, [(v, pairs[int(v, 16)]) for v in todo], name, extra):
            if r and int(r[1]):
                results[r[0].upper()] = r
                if r[1] != r[2]:
                    differ.append(r[0].upper())
    rows = sorted(results.values())
    open(difftest.OUT + name + '.tsv', 'w').write('\n'.join('\t'.join(r) for r in rows) + '\n')
    print(collections.Counter('undecided' if not int(r[1]) else 'same' if r[1] == r[2] else 'differs' for r in rows))


KEEP_IMPORT = {"EnterCriticalSection", "LeaveCriticalSection", "InitializeCriticalSection", "DeleteCriticalSection",
               "TryEnterCriticalSection", "InterlockedIncrement", "InterlockedDecrement", "InterlockedExchange",
               "InterlockedExchangeAdd", "InterlockedCompareExchange", "EncodePointer", "DecodePointer", "GetCurrentThreadId",
               "TlsGetValue", "FlsGetValue", "GetLastError", "SetLastError", "Sleep", "lstrlenA", "lstrlenW",
               "MultiByteToWideChar", "WideCharToMultiByte", "IsProcessorFeaturePresent"}
if __name__ == '__main__':
    main()
