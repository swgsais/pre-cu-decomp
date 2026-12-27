#!/usr/bin/env python3
"""Compare which functions a rebuilt function calls with what its original calls.

usage: hook_shape_check.py <original-exe> <swgclient_recomp.lib> <out.tsv>   (run from the repository root)

Needs build/hooks/pairs.txt, data/target/functions.csv and symbols/functions.csv.

Observed per paired function: the targets of the direct calls and tail jumps of the original, and
the symbols its rebuilt copy calls. Library templates, the C runtime and operator new/delete are
left out on both sides: the two compilers place those calls differently.

  extra    a paired callee of the rebuilt copy that the original does not call
  missing  a paired callee of the original that the rebuilt copy does not call

A difference is excused when inlining explains it:
  - the callee is small (<= SMALL bytes), or calls nothing and is not large (<= LEAF bytes)
  - it is defined in the same source file and is not large (<= LEAF bytes)
  - it is a constructor, destructor or assignment, which the two compilers inline differently
  - it belongs to the same class template, or is one of a few helpers (HELPERS)
  - the other side reaches it, or something it calls, within three steps
  - the unoptimised build of our function reaches the missing callee within six steps
    (build/odcalls.tsv, optional: symbol <tab> callees of an /Od /Ob0 build)
What is left is counted. The verdict
`shifted` (fail) is given when two differences are left, or one that is at least a quarter of
the callees compared. It is inferred: a different call list suggests a different body, it
does not prove one.
"""
import sys,os,re,struct,collections,csv,ctypes,pefile,capstone
from capstone import x86 as X
sys.path.insert(0,os.path.dirname(os.path.abspath(__file__))); import hook_safety as H
EXE,LIB,OUT=sys.argv[1:4]
SMALL=48; LEAF=260; MINDIFF=1
dh=ctypes.WinDLL('dbghelp')
def und(s):
    b=ctypes.create_string_buffer(4096); return b.value.decode('latin1') if dh.UnDecorateSymbolName(s.encode(),b,4096,0x1000) else s
pe=pefile.PE(EXE,fast_load=True); base=pe.OPTIONAL_HEADER.ImageBase
sizes={int(r['va'],16):int(r['size']) for r in csv.DictReader(open('data/target/functions.csv',encoding='utf-8'))}
R={int(r['va'],16):r for r in csv.DictReader(open('symbols/functions.csv',encoding='utf-8'))}
bad=set(open('data/recomp/pair_bad.txt').read().split())
P={}
for l in open('build/hooks/pairs.txt'):
    a,n=l.split()[:2]
    if n not in bad: P[n]=int(a,16)
ADDR=collections.defaultdict(set)
for n,a in P.items(): ADDR[a].add(n)
def libname(n):
    return H.own_scope(n) or not n.startswith('?') or n.startswith(('??2@','??3@','??_U@','??_V@'))
def libaddr(a):
    r=R.get(a)
    if r and (r['name'].startswith(('pc_stl_','_STL::','operator ','pc_crt_','_')) or r['area'] in ('crt','stlport')): return True
    return any(libname(n) for n in ADDR.get(a,()))
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); md.detail=True
memo={}
def ocalls(va):
    if va in memo: return memo[va]
    out=set(); end=va+sizes.get(va,0)
    if va in sizes:
        for ins in md.disasm(pe.get_data(va-base,sizes[va]),va):
            if ins.id==X.X86_INS_INT3: break
            if ins.id in (X.X86_INS_CALL,X.X86_INS_JMP) and ins.operands and ins.operands[0].type==X.X86_OP_IMM:
                t=ins.operands[0].imm&0xffffffff
                if ins.id==X.X86_INS_CALL or not va<=t<end: out.add(t)
    memo[va]=out; return out
def closure(S):
    r=set(S)
    for _ in range(3): r|={y for x in r for y in ocalls(x) if not libaddr(y)}
    return r
SPECIAL=re.compile(r'::~|operator=$|deleting_destructor|(?:^|::)(\w+)(?:<.*>)?::\1$')
# small steps of templates and inline headers, seen inlined at one call and called at the next
HELPERS={'WatchedByList::add','Archive::ByteStream::put','Archive::ReadIterator::get','Archive::AutoByteStream::unpack','Unicode::narrowToWide'}
def template(r): return r['name'][:r['name'].rfind('>')+1] if r and '>::' in r['name'] else None
def excused(e,va,other):
    size=sizes.get(e,0); r=R.get(e)
    if r and (r['name'] in HELPERS or (template(r) and template(r).split('<')[0]==(template(R.get(va)) or '').split('<')[0])): return True
    if r and r['name'].endswith('::removeReceiver'): return True
    own={y for y in ocalls(e) if y!=e and not libaddr(y) and sizes.get(y,0)>SMALL}
    if size<=SMALL or (not own and size<=LEAF): return True
    if r and (SPECIAL.search(r['name']) or (size<=LEAF and r['unit'] and r['unit']==R.get(va,r)['unit'] and va in R)): return True
    return e in other or bool(own&other)
F={}
for mname,body in H.members(LIB):
    p=H.parse_obj(body)
    if not p: continue
    secs,syms=p
    nsec=struct.unpack_from('<H',body,2)[0]; optsz=struct.unpack_from('<H',body,16)[0]
    raw=[struct.unpack_from('<8sIIIIIIHHI',body,20+optsz+i*40) for i in range(nsec)]
    for s in syms:
        if not s: continue
        name,value,sect,typ,cls=s
        if not (sect>0 and cls==2 and raw[sect-1][9]&0x20) or name in F: continue
        _,vs,va,rawsz,rawptr,relptr,_,nrel,_,ch=raw[sect-1]
        c=set(); unp=set()
        for r in range(nrel):
            off,sx,t=struct.unpack_from('<IIH',body,relptr+r*10)
            if t==0x14 and syms[sx] is not None:
                n2=syms[sx][0]
                if syms[sx][4]!=2: continue
                if n2 in P: c.add(P[n2])
                elif n2!=name: unp.add(n2)
        F[name]=(c,unp)
def through(n):
    """paired callees of n, also those reached through callees of ours that have no pair"""
    A=set(F[n][0]); todo=list(F[n][1]); seen=set(todo)
    while todo:
        c,u=F.get(todo.pop(),(set(),set())); A|=c; new=u-seen; seen|=new; todo+=new
    return A
OD={}
if os.path.exists('build/odcalls.tsv'):
    for l in open('build/odcalls.tsv'):
        a,_,c=l.rstrip('\n').partition('\t'); OD[a]=c.split()
def odreach(n,depth=6):
    """paired addresses that n reaches before inlining; not followed through a callee of the original"""
    out=set(); cur=[n]; seen={n}; stop={t for t in ocalls(P[n])}
    for _ in range(depth):
        nx=[]
        for x in cur:
            for c in OD.get(x,()):
                if c in seen: continue
                seen.add(c)
                if c in P: out.add(P[c])
                if P.get(c) not in stop: nx.append(c)
        cur=nx
    return out
rows=[]; verd=collections.Counter()
for n in F:
    if n not in P: continue
    A=F[n][0]; unp=len(F[n][1]); reach=through(n)
    va=P[n]
    if va not in sizes: continue
    O={t for t in ocalls(va) if t!=va and not libaddr(t)}
    A={a for a in A if a!=va and not libaddr(a)}
    Opaired={t for t in O if t in ADDR}
    co,ca=closure(O),closure(reach)
    extra=[e for e in A-O if not excused(e,va,co)]          # else the original inlined e
    missing=[m for m in Opaired-A if not excused(m,va,ca)]  # else our compiler inlined m
    if missing and n in OD: od=odreach(n); missing=[m for m in missing if m not in od]
    total=len(A|Opaired); d=len(extra)+len(missing)
    v='none' if total==0 else 'shifted' if d>=2 or (d>=MINDIFF and 4*d>=total) else 'different' if d else 'same'
    verd[v]+=1
    rows.append((v,va,n,total,len(extra),len(missing),unp,' '.join('%08X'%x for x in sorted(extra)[:6]),' '.join('%08X'%x for x in sorted(missing)[:6])))
with open(OUT,'w',newline='\n',encoding='utf-8') as f:
    f.write('verdict\tva\tsymbol\tcallees\textra\tmissing\tunpaired\textra_list\tmissing_list\n')
    for r in sorted(rows,key=lambda r:r[1]): f.write('%s\t0x%08X\t%s\t%d\t%d\t%d\t%d\t%s\t%s\n'%r)
print('shape checked',len(rows),dict(verd))
