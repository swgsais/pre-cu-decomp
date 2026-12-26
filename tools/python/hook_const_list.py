#!/usr/bin/env python3
"""List constants of our library that hold the same value as the original's own copy.

usage: hook_const_list.py <swgclient_recomp.lib> <out.txt> [report.tsv]   (run from the repository root)

Why: a const object with a constructor lives in writable memory (it is filled in at start-up), so
hook_safety.py counts every function that reads one as touching our own globals. Many of them are
plain values built from literals: `const StringId abort("ui", "abort")` in a header gives every
source file its own copy, in the original as well. A hooked function that reads our copy sees the
same value the original function reads in its copy.

A symbol is listed when all of this holds for every definition of it in the library:
  - its decorated name says const (storage class B) and its type is one of TYPES: a class without
    virtual functions that owns nothing but its own text or numbers;
  - its dynamic initialiser (??__E<symbol>@@YAXXZ), when it has one, refers only to the symbol
    itself, literals, real-number constants and the functions in PURE: constructors and helpers
    that depend on their arguments alone.
The hook DLL does not run static initialisers by itself. A listed constant that has one and is not
bound to the original's copy holds its value only because the loader runs that initialiser: see
hook_init_list.py. Until 2026-12-26 this was missing, and initialisers of namespace-scope constants
(??__Ename@Namespace@@YAXXZ, no type in the name) were not checked at all.
Not listed: anything initialised from another global or from a function outside PURE.

Inferred, not observed: that our constant equals the original's rests on our class layout and
constructor being right, which the field check and the login gate test, not this tool.
"""
import sys,os,struct,collections,re
sys.path.insert(0,os.path.dirname(os.path.abspath(__file__))); import hook_safety as H
LIB,OUT=sys.argv[1:3]
TYPES=(r'V\?\$basic_string@DV\?\$char_traits@D@_STL@@V\?\$allocator@D@2@@_STL@@', r'V\?\$basic_string@_SV\?\$char_traits@_S@_STL@@V\?\$allocator@_S@2@@_STL@@',
       r'VStringId@@', r'VUILowerString@@', r'V1@', r'VVector@@', r'VVector2d@@', r'VVectorArgb@@', r'VPackedArgb@@', r'UUIColor@@', r'UUIPoint@@', r'UUISize@@',
       r'[CDEFGHIJKMN]', r'_[NJK]', r'W4[A-Za-z0-9_@]+@@')
TYPE_RE=re.compile(r'@@[0-3](?:'+'|'.join(TYPES)+r')B$')
PURE=re.compile(r'^(\?_S_free_list@\?\$__node_alloc@|\?_S_lock@\?\$_Node_Alloc_Lock@|\?_S_chunk_alloc@\?\$__node_alloc@|\?\?1ConstCharCrcLowerString@@|\?\?[01]\?\$_Node_Alloc_Lock@|\?calculateCrc@CrcLowerString@@SA|\?normalizeAndCalculate@Crc@@SA|\?calculate@Crc@@SAIPBD@Z|\?\?0ConstCharCrcLowerString@@QAE@PBD@Z|\?\?\$\?H[D_]S?V\?\$char_traits@|\?\?[01]\?\$basic_string@|\?\?[01]\?\$_String_base@|\?\?0\?\$_STLP_alloc_proxy@|\?_M_range_initialize@\?\$basic_string@|\?_M_allocate_block@\?\$_String_base@|\?_M_throw_length_error@|\?_M_allocate@\?\$__node_alloc@|\?_M_deallocate@\?\$__node_alloc@|'
                r'\?\?[01]StringId@@|\?updateHash@UILowerString@@|\?install@UILowerString@@|\?\?0Vector@@|\?\?0Vector2d@@|\?\?0VectorArgb@@|\?\?0PackedArgb@@|\?\?0UIColor@@|'
                r'\?allocate@\?\$__node_alloc@|\?allocate@\?\$allocator@[D_]S?@_STL@@|\?narrowToWide@Unicode@@|\?\?2@YAPAXI|\?\?3@YAXPAX|_atexit$|__ftol2|__CI|_memcpy$|_memmove$|_memset$|_strlen$|_wcslen$|__real@|__fltused|\?\?__F|\$T\d|__ehfuncinfo|__unwindfunclet|__ehhandler|___CxxFrameHandler|___security_cookie|@__security_check_cookie)')
def initname(sym):
    # ??__E?name@Class@@2V..B@@YAXXZ (class static: the whole decorated name) or
    # ??__Ename@Namespace@@YAXXZ (namespace scope: the name without its type)
    n=sym[5:-7]
    return n if n.startswith('?') else '?'+n
def initkey(name,init):
    if name in init: return name
    b=re.split(r'@@(?=[0-3])',name)[0]
    return b if b in init else None
defs=collections.Counter(); why={}; copies=collections.defaultdict(list); hasinit=set()
for mname,body in H.members(LIB):
    p=H.parse_obj(body)
    if not p: continue
    secs,syms=p
    nsec=struct.unpack_from('<H',body,2)[0]; optsz=struct.unpack_from('<H',body,16)[0]
    raw=[struct.unpack_from('<8sIIIIIIHHI',body,20+optsz+i*40) for i in range(nsec)]
    init={}
    for s in syms:
        if s and s[2]>0 and s[0].startswith('??__E') and s[0].endswith('@@YAXXZ') and raw[s[2]-1][9]&0x20: init[initname(s[0])]=s[2]-1
    for s in syms:
        if not s or s[2]<=0 or s[4] not in (2,3): continue
        name=s[0]; ch=raw[s[2]-1][9]
        if ch&0x20 or not ch&0x80000000 or not name.startswith('?') or not TYPE_RE.search(name): continue
        defs[name]+=1; others=set(); ik=initkey(name,init)
        if ik:
            hasinit.add(name); r=raw[init[ik]]
            for k in range(r[7]):
                off,sx,t=struct.unpack_from('<IIH',body,r[5]+k*10)
                t2=syms[sx]
                if not t2: continue
                n=t2[0]
                if n==name or n.startswith('??_C@') or PURE.match(n): continue
                if t2[2]>0 and (n.startswith(('.','$')) or n=='') and not raw[t2[2]-1][9]&0x80000020: continue   # read-only data of this file
                others.add(n)
        copies[name].append(others)
# A constant may also be initialised from another listed constant, when that one has no dynamic
# initialiser of its own: it then holds its value before any initialiser runs, so the order of
# initialisers cannot change the result.
keep={n for n in defs if not any(copies[n])}
while True:
    more={n for n in defs if n not in keep and all(o in keep and o not in hasinit for c in copies[n] for o in c)}
    if not more: break
    keep|=more
for n in defs:
    if n not in keep: why[n]=sorted(o for c in copies[n] for o in c if not (o in keep and o not in hasinit))[0]
keep=sorted(keep); good={n:(defs[n] if n in keep else 0) for n in defs}
open(OUT,'w',newline='\n').write('\n'.join(keep)+'\n')
if len(sys.argv)>3:
    with open(sys.argv[3],'w',newline='\n',encoding='utf-8') as f:
        f.write('symbol\tcopies\tlisted\tfirst_other_reference\n')
        for n in sorted(defs): f.write('%s\t%d\t%s\t%s\n'%(n,defs[n],'yes' if good[n]==defs[n] else 'no',why.get(n,'')))
print('const symbols of the listed types',len(defs),'copies',sum(defs.values()),'listed',len(keep),'not listed',len(defs)-len(keep))
