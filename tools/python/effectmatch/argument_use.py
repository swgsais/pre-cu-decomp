# How the original uses each stack argument, against the types in the symbol it is paired with.
#
#   python tools/python/effectmatch/argument_use.py EXE PAIRS
#
# Overloads take the same number of bytes and often the same shape of code, so a pair can name the wrong one. This reads
# only the original: the width of each read, whether the value is used as an address, and whether it is loaded as a
# float or as an integer. Arguments that the function writes to are left out, because VC6 reuses their stack place.
# The list ends at the first argument whose size the name does not tell (an object passed by value).
import collections, ctypes, re, sys
import capstone, pefile

exe, pairfile = sys.argv[1:3]
pe = pefile.PE(exe, fast_load=True)
base, image = pe.OPTIONAL_HEADER.ImageBase, pe.get_memory_mapped_image()
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
NUM = r'(0x[0-9a-f]+|\d+)'


def undecorate(name):
    buf = ctypes.create_string_buffer(8192)
    ctypes.windll.dbghelp.UnDecorateSymbolName(name.encode(), buf, 8192, 0)
    return buf.value.decode()


def split(text):
    out, depth, cur = [], 0, ''
    for ch in text:
        depth += (ch in '<(') - (ch in '>)')
        if ch == ',' and depth == 0:
            out.append(cur.strip())
            cur = ''
        else:
            cur += ch
    return out + [cur.strip()] if cur.strip() else out


def kind(t):
    if t.endswith(('*', '&', '* const')) or '(__' in t:
        return 4, 'address'
    t = t.replace('const', '').strip()
    for names, size, k in (
            (('bool', 'char', 'signed char', 'unsigned char'), 4, 'byte'),
            (('short', 'unsigned short', 'wchar_t', 'char16_t'), 4, 'word'),
            (('double',), 8, 'double'), (('__int64', 'unsigned __int64'), 8, 'int64'),
            (('int', 'unsigned int', 'long', 'unsigned long'), 4, 'integer'), (('float',), 4, 'float')):
        if t in names:
            return size, k
    return (4, 'integer') if t.startswith('enum ') else None


def uses(rva, limit=2500):
    """offset of the argument (0 = first) -> set of uses"""
    use, hold, far, depth, frame, n, called = collections.defaultdict(set), {}, rva, 0, False, 0, False
    for i in md.disasm(image[rva:rva + limit], rva):
        op, a, n = i.mnemonic, i.op_str, n + 1
        if n == 2 and op == 'mov' and a == 'ebp, esp':
            frame = True
            continue
        if op[0] == 'j' and a.startswith('0x') and rva <= int(a, 16) < rva + limit:
            far = max(far, int(a, 16))

        def place(text):
            m = re.fullmatch(r'\[ebp \+ %s\]' % NUM, text) if frame else None
            if m and int(m[1], 0) >= 8:
                return int(m[1], 0) - 8
            m = re.fullmatch(r'\[esp(?: \+ %s)?\]' % NUM, text) if not frame and not called else None
            if m and int(m[1] or '0', 0) - depth - 4 >= 0:
                return int(m[1] or '0', 0) - depth - 4
            return None
        parts = a.split(', ')
        for k, part in enumerate(parts):
            m = re.fullmatch(r'(?:(byte|word|dword|qword) ptr )?(\[.*\])', part)
            if not m:
                continue
            off = place(m[2])
            if off is None:
                r = re.fullmatch(r'\[(e..)(?: [+-] (?:0x[0-9a-f]{1,3}|\d+))?\]', m[2])
                if r and r[1] in hold and op != 'lea':
                    use[hold[r[1]]].add('address')
            elif op == 'lea' or k == 0 and (op in ('mov', 'fst', 'fstp', 'add', 'sub', 'and', 'or', 'inc', 'dec', 'fistp', 'neg', 'shl', 'shr', 'sar', 'xor', 'pop') or op.startswith('set')):
                use[off].add('written')
            elif op.startswith('fi'):
                use[off].add('integer')
            elif op[0] == 'f':
                use[off].add('float' if m[1] == 'dword' else 'double')
            elif m[1] in ('byte', 'word'):
                use[off].add(m[1])
            else:
                use[off].add('dword')
        m = re.fullmatch(r'(e..), dword ptr (\[.*\])', a)
        off = place(m[2]) if m and op == 'mov' else None
        m2 = re.fullmatch(r'(e..), (e..)', a)
        if off is not None:
            hold[m[1]] = off
        elif op == 'mov' and m2 and m2[2] in hold:
            hold[m2[1]] = hold[m2[2]]
        elif op == 'call':
            called = True
            for r in ('eax', 'ecx', 'edx'):
                hold.pop(r, None)
        elif op not in ('cmp', 'test', 'push') and op[0] not in 'jf':
            low = {'al': 'eax', 'bl': 'ebx', 'cl': 'ecx', 'dl': 'edx', 'ax': 'eax', 'cx': 'ecx', 'dx': 'edx'}.get(parts[0], parts[0])
            hold.pop(low, None)
        if op[0] == 'j' and op != 'jmp' or op == 'jmp':
            pass
        if op == 'push':
            depth += 4
        elif op == 'pop':
            depth -= 4
        elif parts[0] == 'esp' and op in ('sub', 'add') and re.fullmatch(NUM, parts[-1]):
            depth += int(parts[1], 0) * (1 if op == 'sub' else -1)
        if (op.startswith('ret') or op == 'jmp') and i.address >= far:
            break
        if op.startswith('ret') or op == 'jmp' and not frame:
            hold.clear()
            if op.startswith('ret') and not frame:
                break                                   # the depth behind an early return is not known
    return use


count = collections.Counter()
for line in open(pairfile):
    va, name = line.split()[:2]
    if name[0] != '?' or name.startswith(('??_G', '??_E')):
        continue
    text = undecorate(name)
    depth, k = 0, -1
    for p in range(text.rfind(')'), -1, -1):
        depth += (text[p] == ')') - (text[p] == '(')
        if depth == 0:
            k = p
            break
    if k < 0:
        continue
    head, args = text[:k], split(text[k + 1:text.rfind(')')])
    result = re.sub(r'^((public|private|protected): )?((static|virtual) )?', '', head)
    result = re.split(r'__(?:cdecl|thiscall|stdcall|fastcall)', result)[0].strip()
    off = 4 if re.match(r'(class|struct|union) ', result) and not result.endswith(('*', '&', '* const')) else 0
    found = uses(int(va, 16) - base)
    count['functions'] += 1
    for n, arg in enumerate(args):
        k = kind(arg)
        if not k:
            break
        size, t = k
        u = found.get(off, set())
        off += size
        if not u or 'written' in u:
            continue
        count['arguments'] += 1
        odd = None
        if t != 'address' and 'address' in u:
            odd = 'used as an address'
        elif t == 'address' and u & {'byte', 'word'} and not u & {'dword', 'address'}:
            odd = 'read as a small number'
        elif t in ('address', 'integer', 'byte', 'word') and u & {'float', 'double'}:
            odd = 'loaded as a float'
        elif t in ('float', 'double') and u & {'integer', 'byte', 'word'}:
            odd = 'loaded as an integer'
        elif t == 'double' and 'float' in u or t == 'float' and 'double' in u:
            odd = 'float of the other size'
        elif t == 'integer' and u == {'word'}:
            odd = 'read as 16 bits'
        if odd:
            print(va, 'argument', n + 1, '(%s)' % arg[:40], odd, name[:160])
print(dict(count), file=sys.stderr)
