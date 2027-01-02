# What the original destroys in its exception clean-up blocks, against the names of the functions that do it.
#
#   python tools/python/effectmatch/cleanup_calls.py EXE PAIRS
#
# Empty destructors and the small helpers of containers have the same code for every type, so the difference test and a
# comparison of the code cannot tell them apart. Their callers can. This reads only the original:
#
#   own    a deleting destructor calls the destructor of its own class
#   form   ~allocator works on a one-byte temporary (mostly at an odd stack offset), never on a member or on `this`;
#          ~_STLP_alloc_proxy is never used on an odd offset
#   type   every vector type has one ~_STLP_alloc_proxy, shared by ~vector and ~_Vector_base, and no other type uses it
#   value  the clean-up helpers of a container function carry the value type of that container
#
# `value` also lists helpers of an element destructor that VC6 inlined into the container. Read those before you call
# them wrong.
import collections, ctypes, re, struct, sys
import pefile

exe, pairfile = sys.argv[1:3]
pe = pefile.PE(exe, fast_load=True)
BASE, IMAGE = pe.OPTIONAL_HEADER.ImageBase, pe.get_memory_mapped_image()
text = pe.sections[0]
LOW, HIGH = text.VirtualAddress, text.VirtualAddress + text.Misc_VirtualSize
name = {}
for line in open(pairfile):
    va, symbol = line.split()[:2]
    name[int(va, 16)] = symbol
starts = sorted(name)
HELPER = ('??1?$allocator@', '??1?$_STLP_alloc_proxy@')
CONTAINER = re.compile(r'\?(?:\?[01_]?[GE]?|[A-Za-z_]+@)\?\$(?:_Rb_tree|_Rb_tree_base|map|set|multimap|multiset|hashtable'
                       r'|hash_map|list|_List_base|deque|_Deque_base|vector|_Vector_base)@')


def undecorate(symbol):
    buf = ctypes.create_string_buffer(65536)
    ctypes.windll.dbghelp.UnDecorateSymbolName(symbol.encode(), buf, 65535, 0x1000)
    out = re.sub(r'\b(class|struct|enum|union) ', '', buf.value.decode('latin1'))
    return re.sub(r' (?=[*&>])', '', out).replace(', ', ',').replace('unsigned short', 'char16_t')


def short(out):
    for letter, full in (('char16_t', 'wstring'), ('char', 'string')):
        out = out.replace('_STL::basic_string<%s,_STL::char_traits<%s>,_STL::allocator<%s>>' % ((letter,) * 3), full)
    return out.replace('_STL::', '')[:110]


def word(rva):
    return struct.unpack_from('<I', IMAGE, rva)[0]


def target(rva):
    return rva + 5 + struct.unpack_from('<i', IMAGE, rva + 1)[0]


def blocks(va):
    """clean-up blocks of the function at va: push handler; handler: mov eax, FuncInfo; jmp frame handler"""
    rva = va - BASE
    head = re.search(rb'\x68(....)\x64\xa1\x00\x00\x00\x00', IMAGE[rva:rva + 24], re.S)
    if not head:
        return []
    handler = struct.unpack('<I', head.group(1))[0] - BASE
    if not LOW <= handler < HIGH or IMAGE[handler] != 0xb8:
        return []
    info = word(handler + 1) - BASE
    if not 0 < info < len(IMAGE) - 16 or word(info) != 0x19930520:
        return []
    count, table = word(info + 4), word(info + 8) - BASE
    return [a - BASE for a in (word(table + 8 * i + 4) for i in range(count)) if a]


def jump(rva):
    """last call of a clean-up block that ends in `jmp destructor`: (destructor, form of the object)"""
    at = rva
    if IMAGE[at:at + 2] == b'\x8b\x4d':                                     # mov ecx, [ebp + n]
        form, at = 'this' if IMAGE[at + 2] == 0xf0 else 'pointer', at + 3
    elif IMAGE[at:at + 2] == b'\x8d\x4d':                                   # lea ecx, [ebp + n]
        form, at = 'byte' if IMAGE[at + 2] % 4 else 'whole', at + 3
    elif IMAGE[at:at + 2] == b'\x8d\x8d':
        form, at = 'byte' if IMAGE[at + 2] % 4 else 'whole', at + 6
    else:
        return None
    if IMAGE[at:at + 2] == b'\x83\xc1':                                     # add ecx, n
        form, at = 'member', at + 3
    elif IMAGE[at:at + 2] == b'\x81\xc1':
        form, at = 'member', at + 6
    return (target(at) + BASE, form) if IMAGE[at] == 0xe9 else None


def arguments(out, key, whole_last=False):
    """text between key's < and its >, or only the last argument of it"""
    i = out.rfind(key) if whole_last else out.find(key)
    i += len(key)
    depth, j, cut = 1, i, i
    while depth:
        depth += (out[j] == '<') - (out[j] == '>')
        if out[j] == ',' and depth == 1:
            cut = j + 1
        j += 1
    return out[i:j - 1], out[cut:j - 1]


helper = {va: undecorate(s) for va, s in name.items() if s.startswith(HELPER)}
value = {va: arguments(arguments(out, '_STLP_alloc_proxy<')[1] + ' ', 'allocator<')[0] if '_STLP_alloc_proxy<' in out.split('::~')[0][:30]
         else arguments(out, 'allocator<')[0] for va, out in helper.items()}
form, users = collections.defaultdict(collections.Counter), collections.defaultdict(set)
for va in starts:
    for rva in blocks(va):
        hit = jump(rva)
        if hit:
            form[hit[0]][hit[1]] += 1
            users[va].add(hit[0])

own = 0
for va in starts:
    if name[va].startswith('??_G'):
        rva = va - BASE
        for at in range(rva, rva + 40):
            if IMAGE[at] == 0xe8 and LOW <= target(at) < HIGH:
                break
        else:
            continue
        callee = name.get(target(at) + BASE)
        if callee and callee.startswith('??1'):
            own += 1
            want = re.sub(r'@@[QUEMAI]A[EP].*$', '', name[va][4:])
            if re.sub(r'@@[QUEMAI]A[EP].*$', '', callee[3:]) != want:
                print('own    %08X %s calls %08X %s' % (va, short(undecorate(name[va])), target(at) + BASE, short(undecorate(callee))))

for va, kinds in sorted(form.items()):
    if va in helper:
        allocator = helper[va].startswith('_STL::allocator<')
        if not set(kinds) <= ({'byte', 'whole'} if allocator else {'this', 'member', 'pointer', 'whole'}):
            print('form   %08X %s is used on %s' % (va, short(helper[va]), '+'.join(sorted(kinds))))

by_type, by_helper = collections.defaultdict(dict), collections.defaultdict(dict)
for va, called in users.items():
    got = re.match(r'\?\?1\?\$(?:vector|_Vector_base)@(.*)@_STL@@QAE@XZ$', name[va])
    called = [a for a in called if a in helper]
    if got and len(called) == 1:
        by_type[got.group(1)].setdefault(called[0], va)
        by_helper[called[0]].setdefault(got.group(1), va)
for found, what in ((by_type, 'one vector type, two helpers'), (by_helper, 'one helper, two vector types')):
    for d in found.values():
        if len(d) > 1:
            print('type   %s: %s' % (what, '; '.join('%08X %s' % (v, short(undecorate(name[v]))) for v in sorted(d.values()))))

checked = 0
for va, called in sorted(users.items()):
    if CONTAINER.match(name[va]):
        me = undecorate(name[va])
        for a in sorted(called):
            if a in helper:
                checked += 1
                if value[a] not in me:
                    print('value  %08X %s in %08X %s' % (a, short(helper[a]), va, short(me)))
print('%d deleting destructors, %d clean-up helpers, %d vector types, %d clean-up calls of containers'
      % (own, len([a for a in form if a in helper]), len(by_type), checked))
