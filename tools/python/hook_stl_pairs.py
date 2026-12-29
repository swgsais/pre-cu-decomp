#!/usr/bin/env python3
"""Pair STLport instances with their originals by the functions that call them.

usage: hook_stl_pairs.py <original-exe> <swgclient_recomp.lib> <out.tsv>   (run from the repository root)

Needs build/hooks/pairs.txt and data/target/functions.csv. The registry knows most instances only
by their member name (`_STL::_Rb_tree::_M_find`) or by a role name, so the element type has to come from the caller.
For every paired caller the callees without a pair are grouped by member name and argument bytes on both sides. A
group of the same size on both sides gives one vote per position, in order of the calls. New pairs
are used as callers in the next round.
A symbol is paired with an address when at least 80% of its votes and of the votes of the
address agree, both remove the same number of argument bytes, and the element sizes that show in
the bodies (allocation sizes, multipliers, steps) do not contradict each other. A registry row that
already names its element type must name the same one.
Rows are inferred from call sites and body constants.
"""
import sys, os, re, struct, collections, csv, ctypes, pefile, capstone
from capstone import x86 as X
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import hook_safety as H
from gen_hooks import plain_ctor
EXE, LIB, OUT = sys.argv[1:4]
dh = ctypes.WinDLL('dbghelp')
def und(s, fl=0x1000):
    b = ctypes.create_string_buffer(8192)
    return b.value.decode('latin1') if dh.UnDecorateSymbolName(s.encode(), b, 8192, fl) else s
def member(n):
    """_STL::a<b<c>>::d<e> -> a::d ; None when not an STL name"""
    if not n.startswith('_STL::'): return None
    out = ''; d = 0; i = 6
    m = re.search(r'operator\s*(<<|>>|<=|>=|<|>|->)', n); op = ''
    if m and n.rstrip().endswith(m.group(0)): op = 'operator' + m.group(1); n = n[:m.start()]
    for c in n[i:]:
        if c == '<': d += 1
        elif c == '>' : d -= 1
        elif d == 0: out += c
    return (out + op).replace(' ', '')
# provisional role names of the registry and the members they stand for; only roles with one meaning
ROLE = [(r'rbtree\d*_find', 'find'), (r'rbtree\d*_lower_bound', 'lower_bound'), (r'rbtree\d*_upper_bound', 'upper_bound'), (r'rbtree\d*_insert_unique', '_Rb_tree::insert_unique'),
    (r'rbtree\d*_insert$', '_Rb_tree::_M_insert'), (r'rbtree\d*_create_node', '_Rb_tree::_M_create_node'), (r'rbtree\d*_erase_subtree', '_Rb_tree::_M_erase'), (r'rbtree\d*_erase_node', '_Rb_tree::erase'),
    (r'rbtree\d*_base_dtor', '_Rb_tree_base::~_Rb_tree_base'), (r'vector\d*_push_back', 'vector::push_back'), (r'vector\d*_insert_overflow', 'vector::_M_insert_overflow'), (r'vector\d*_fill_insert', 'vector::_M_fill_insert'),
    (r'vector\d*_erase', 'vector::erase'), (r'vector\d*_allocate_and_copy', 'vector::_M_allocate_and_copy'), (r'vector\d*_reserve', 'vector::reserve'), (r'find_ptr', 'std_find'), (r'uninitialized_copy', '__uninitialized_copy')]
ALIAS = {'find': 'std_find', '__find': 'std_find'}
for t in ('map', 'set', '_Rb_tree', 'multimap', 'multiset'):
    ALIAS.update({t + '::find': 'find', t + '::_M_find': 'find', t + '::lower_bound': 'lower_bound', t + '::_M_lower_bound': 'lower_bound', t + '::upper_bound': 'upper_bound', t + '::_M_upper_bound': 'upper_bound'})
def family(name):
    if name.startswith('pc_stl_'):
        q = re.sub('_[0-9A-F]{8}$', '', name[7:])
        for a, b in ROLE:
            if re.match(a, q): return b
        return None
    m = member(name)
    return ALIAS.get(m, m)
pe = pefile.PE(EXE, fast_load=True); base = pe.OPTIONAL_HEADER.ImageBase
sizes = {int(r['va'], 16): int(r['size']) for r in csv.DictReader(open('data/target/functions.csv', encoding='utf-8'))}
R = {int(r['va'], 16): r for r in csv.DictReader(open('symbols/functions.csv', encoding='utf-8'))}
old = set()
if os.path.exists(OUT): old = {l.split('\t')[1] for l in open(OUT, encoding='utf-8').read().splitlines()[1:]}
P = {l.split()[1]: int(l.split()[0], 16) for l in open('build/hooks/pairs.txt') if l.split()[1] not in old}
BAD = set(open('data/recomp/pair_bad.txt').read().split())
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32); md.detail = True
def obytes(va): return pe.get_data(va - base, sizes[va])
def ocalls(va):
    out = []; end = va + sizes[va]
    for ins in md.disasm(obytes(va), va):
        if ins.id == X.X86_INS_INT3: break
        if ins.id in (X.X86_INS_CALL, X.X86_INS_JMP) and ins.operands and ins.operands[0].type == X.X86_OP_IMM:
            t = ins.operands[0].imm & 0xffffffff
            if (ins.id == X.X86_INS_CALL or not va <= t < end) and t not in out: out.append(t)
    return out
def feat(code, va):
    """argument bytes removed, element sizes that show"""
    ret = set(); sz = set(); shift = set()
    for ins in md.disasm(code, va):
        if ins.id == X.X86_INS_INT3: break
        o = ins.operands
        if ins.id == X.X86_INS_RET: ret.add(o[0].imm if o else 0)
        elif ins.id == X.X86_INS_IMUL and len(o) == 3: sz.add(o[2].imm & 0xffffffff)
        elif ins.id == X.X86_INS_PUSH and o[0].type == X.X86_OP_IMM and 8 < o[0].imm < 0x1000: sz.add(o[0].imm)
        elif ins.id in (X.X86_INS_ADD, X.X86_INS_SUB) and o[1].type == X.X86_OP_IMM and 8 < abs(o[1].imm) < 0x1000 and o[0].type == X.X86_OP_REG and o[0].reg != X.X86_REG_ESP: sz.add(abs(o[1].imm))
    return ret, sz
LC = {}; CODE = {}
for mname, body in H.members(LIB):
    p = H.parse_obj(body)
    if not p: continue
    secs, syms = p
    nsec = struct.unpack_from('<H', body, 2)[0]; optsz = struct.unpack_from('<H', body, 16)[0]
    raw = [struct.unpack_from('<8sIIIIIIHHI', body, 20 + optsz + i * 40) for i in range(nsec)]
    for s in syms:
        if not s: continue
        name, value, sect, typ, cls = s
        if not (sect > 0 and cls == 2 and raw[sect - 1][9] & 0x20) or name in CODE: continue
        _, vs, va, rawsz, rawptr, relptr, _, nrel, _, ch = raw[sect - 1]
        code = body[rawptr + value:rawptr + rawsz]; seq = []
        for r in range(nrel):
            off, sx, t = struct.unpack_from('<IIH', body, relptr + r * 10)
            if t == 0x14 and syms[sx] is not None and syms[sx][4] == 2: seq.append((off, syms[sx][0]))
        CODE[name] = code; LC[name] = list(dict.fromkeys(n for _, n in sorted(seq)))
print('functions in the library', len(CODE), 'pairs', len(P))
UM = {}
def um(n):
    if n not in UM: UM[n] = family(und(n)) if '_STL@@' in n else None
    return UM[n]
def om(v): return family(R[v]['name']) if v in R else None
OC = {}; OF = {}; UF = {}
def oc(v):
    if v not in OC: OC[v] = ocalls(v)
    return OC[v]
def fo(v):
    if v not in OF: OF[v] = feat(obytes(v), v)
    return OF[v]
def fu(n):
    if n not in UF: UF[n] = feat(CODE[n], 0)
    return UF[n]
def group(m, f): return m, tuple(sorted(f[0]))      # overloads that remove other argument bytes are separate groups
def drop(n, k):
    """remove `,k<...>` with everything between its brackets"""
    while (i := n.find(',' + k + '<')) >= 0:
        j = i + len(k) + 2; d = 1
        while d and j < len(n): d += (n[j] == '<') - (n[j] == '>'); j += 1
        n = n[:i] + n[j:]
    return n
def loose(n):
    """a name without what the registry and the undecorated symbol write differently"""
    n = plain_ctor(n).replace(' ', '')
    for x, y in (("`anonymousnamespace'::", ''), ('__cdecl', ''), ('const', ''), ('enum', ''), ('unsignedshort', 'char16_t'), ('unsignedlong', 'unsignedint'), ('__int64', 'longlong'), ('_STL::__', '_STL::')): n = n.replace(x, y)
    n = re.sub(r'\blong\b', 'int', n)
    for k in ('_STL::allocator', '_STL::char_traits', '_STL::less', '_STL::_Select1st', '_STL::_Identity'): n = drop(n, k)
    if n.endswith('>') and '>::' in n:           # the member's own template arguments
        i = n.rfind('>::'); j = n.find('<', i)
        if j > 0: n = n[:j]
    if n.startswith('_STL::map<'):               # a map member and the tree member of the same name
        d = 0
        for i in range(10, len(n)):
            d += (n[i] == '<') - (n[i] == '>')
            if n[i] == ',' and d == 0: k = n[10:i]; n = '_STL::_Rb_tree<%s,_STL::pair<%s,%s' % (k, k, n[i + 1:].replace('>::', '>>::', 1) if n.count('>::') == 1 else n[i + 1:][::-1].replace('::>', '::>>', 1)[::-1]); break
    return n
# members with overloads that remove the same argument bytes: erase(iterator) and erase(key),
# append(first, last) and append(count, value). Callers cannot tell them apart; a body has to be
# read, and the pair belongs in pair_manual.tsv.
OVERLOADED = re.compile(r'\?(erase@\?\$(_Rb_tree|map|set|list)@|insert@\?\$list@|_M_clear@)|\?\??\$?\w+(@PA_S|@PB_S|@PAD|@PBD)?@\?\$basic_string@')
def fits(n, v):
    if OVERLOADED.match(n) and not n.startswith('??1'): return 'overloads look the same to a caller'
    r = R[v]['name']
    if '<' in r and not r.startswith('pc_') and loose(r) != loose(und(n)): return 'registry has another type'
    (ra, sa), (rb, sb) = fo(v), fu(n)
    if ra and rb and ra != rb: return 'argument bytes differ'
    sa, sb = sa - {0x80}, sb - {0x80}      # 0x80: the largest block of the node allocator
    if sa and sb and not sa & sb: return 'element sizes differ'
    return ''
K = {n: v for n, v in P.items() if v in sizes}; NEW = {}; rej = collections.Counter()
for rnd in range(12):
    own = set(K.values()); f = collections.defaultdict(collections.Counter); b = collections.defaultdict(collections.Counter)
    for n, v in K.items():
        if n not in LC or n in BAD: continue
        U = [u for u in LC[n] if u not in K and u in CODE and u not in BAD and um(u)]
        if not U: continue
        gu = collections.defaultdict(list); go = collections.defaultdict(list)
        for u in U: gu[group(um(u), fu(u))].append(u)
        for t in oc(v):
            if t not in own and t in sizes and om(t): go[group(om(t), fo(t))].append(t)
        for m, us in gu.items():
            if len(us) == len(go.get(m, ())):
                for u, t in zip(us, go[m]): f[u][t] += 1; b[t][u] += 1
    new = {}; rej = collections.Counter()
    for u, c in f.items():
        (v, k), = c.most_common(1); t = sum(c.values()); (u2, k2), = b[v].most_common(1); t2 = sum(b[v].values())
        if u2 != u or k < 0.8 * t or k2 < 0.8 * t2: rej['votes disagree'] += 1; continue
        w = fits(u, v)
        if w: rej[w] += 1; continue
        new[u] = (v, k, t)
    print('round', rnd, 'accepted', len(new), dict(rej))
    if not new: break
    NEW.update(new); K.update({n: t[0] for n, t in new.items()})
with open(OUT, 'w', newline='\n', encoding='utf-8') as f:
    f.write('va\tsymbol\tkind\tevidence\n')
    for v, n, k, t in sorted((v, n, k, t) for n, (v, k, t) in NEW.items()):
        s = (OF[v][1] & UF[n][1]) - {0x80}
        f.write('0x%08X\t%s\treverse\t%d of %d callers with the same member%s\n' % (v, n, k, t, ', element sizes ' + ' '.join('%X' % x for x in sorted(s)) if s else ''))
print('pairs', len(NEW))
