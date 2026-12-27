#!/usr/bin/env python3
"""Find hooks whose rebuilt body runs one of our own member functions that has no original.

usage: hook_callee_check.py <swgclient_recomp.lib> <out.tsv> [original.exe]   (run from the repository root)

Needs build/hooks/pairs.txt, build/hooks/hooks_symbols.txt and data/recomp/pair_bad.txt.

A hooked function runs as our code on the original's objects. Each function it calls is either
paired with an original (then the loader hands the call over, or the callee is itself checked) or
it is not. An unpaired callee was compared with nothing: no field, slot or return check ever saw
it. This walks the calls of every hook through unpaired library functions and lists the unpaired
thiscall members it reaches, leaving out constructors, destructors, library templates and the
C runtime.

verdict `shifted` (fail): reaches at least one such member. Proven on the login gate, 2026-12-26:
CreatureObject::addedToContainer passed every other check and crashed inside the unpaired
SkeletalAppearance2::isWearing, which reads a list the Pre-CU class lays out differently.

A member the target inlined everywhere can never be paired, so two kinds are taken as checked:
  offsets  every offset it uses from `this` was seen in both bodies of a paired function of the
           same class whose field check says `same`, and the same holds for the
           virtual slots it calls
  sibling  the same member of another instance of the same class template is paired and is bad in
           no check
  inlined  every offset it uses from `this`, and every virtual slot, is also a displacement in the
           original body of the calling function, which is where the target has its inlined copy. One such caller settles it for all callers
The first needs build/hooks/field_stl.tsv and vslot_stl.tsv of the same build.
"""
import sys,struct,collections,re,os
sys.path.insert(0,os.path.dirname(os.path.abspath(__file__))); import hook_safety as H
lib,OUT=sys.argv[1:3]; EXE=sys.argv[3] if len(sys.argv)>3 else None
body_of={}; defsec={}; rel={}; info={}; oid=0; secname={}
def secdata(body,si):
    """Raw bytes of section number si of an object file (normal or /bigobj)."""
    big=body[:4]==b'\0\0\xff\xff'; base=56 if big else 20+struct.unpack_from('<H',body,16)[0]
    size,ptr=struct.unpack_from('<II',body,base+40*si+16); return body[ptr:ptr+size]
for mname,body in H.members(lib):
    p=H.parse_obj(body)
    if not p: continue
    secs,syms=p
    for si,(nm,ch,relptr,nrel) in enumerate(secs):
        info[(oid,si+1)]=(nm,ch); res=[]
        for r in range(nrel):
            va,sx,typ=struct.unpack_from('<IIH',body,relptr+r*10); s=syms[sx]
            if s is None or typ!=0x14: continue
            name,value,sect,t,cls=s
            res.append(('sec',(oid,sect),name) if sect>0 else ('ext',name,name))
        rel[(oid,si+1)]=res
        if ch&H.IMAGE_SCN_CNT_CODE: body_of[(oid,si+1)]=bytes(secdata(body,si))
    for s in syms:
        if not s: continue
        name,value,sect,t,cls=s
        if sect>0 and cls==2 and info[(oid,sect)][1]&H.IMAGE_SCN_CNT_CODE: defsec[name]=(oid,sect); secname[(oid,sect)]=name
    oid+=1
P={}
for l in open('build/hooks/pairs.txt'):
    a,n=l.split()[:2]; P[n]=a
bad=set(open('data/recomp/pair_bad.txt').read().split())
B=set(P)-bad
def kind(n):
    if H.own_scope(n) or n.startswith(('_','??2@','??3@','??_U@','??_V@')) or not n.startswith('?'): return 'lib'
    if re.search(r'@@[ABEFIJMNQRUV][A-D]E',n): return 'member'     # thiscall member
    return 'static'
def family(n):
    """(member, class template) of a template member, or None. The arguments are left out."""
    m=re.match(r'\?(\?\$)?([\w?]+)@(\?\$\w+)@',n)
    if m: return m[2],m[3]
    m=re.match(r'\?\?\$(\w+)@.*?@@?(\w+)@@Q',n)          # member template of a plain class
    return (m[1],m[2]) if m else None
def klass(n):
    m=re.match(r'\?(?:\?\w|[\w]+@)(.*?)@@[ABEFIJMNQRUV]',n)
    return m[1] if m else None
siblings={family(n) for n in B if n in defsec}-{None}
def seen_both(path):
    """class -> values that the check of `path` saw in both bodies of a function it calls `same`"""
    D={}
    if not os.path.exists(path): return D
    for l in open(path,encoding='utf-8'):
        q=l.rstrip('\n').split('\t')
        if q[0]!='same' or len(q)<5 or not q[3]: continue
        both={int(x,16) for x in q[3].split()}&{int(x,16) for x in q[4].split()}
        for n in va_syms.get(int(q[1],16),[]):
            if klass(n): D.setdefault(klass(n),set()).update(both)
    return D
va_syms={}
for n,a in P.items():
    if n in B: va_syms.setdefault(int(a,16),[]).append(n)
offs=seen_both('build/hooks/field_stl.tsv'); slots=seen_both('build/hooks/vslot_stl.tsv')
import capstone; from capstone import x86 as X; from hook_field_check import field_offsets; from hook_vslot_check import slot_calls
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); md.detail=True
how=collections.Counter(); ok_memo={}
def checked(n):
    if n in ok_memo: return ok_memo[n]
    r=None
    if family(n) in siblings: r='sibling'
    elif klass(n) and n in defsec:
        code=body_of[defsec[n]]
        v=set(slot_calls(md,code,0))
        o=set(field_offsets(md,code,0))
        if v<=slots.get(klass(n),set()) and o<=offs.get(klass(n),set()): r='offsets'
    how[r]+=1; ok_memo[n]=r; return r
import csv
inv={}
if EXE:
    import pefile
    pe=pefile.PE(EXE,fast_load=True); image=pe.get_memory_mapped_image(); base=pe.OPTIONAL_HEADER.ImageBase
    starts=sorted(int(r['va'],16) for r in csv.DictReader(open('data/target/functions.csv',encoding='utf-8')))
    inv=dict(zip(starts,starts[1:]))
use_memo={}
def uses(n):
    if n not in use_memo:
        code=body_of[defsec[n]] if n in defsec else b''
        use_memo[n]=(set(field_offsets(md,code,0))|set(slot_calls(md,code,0)))-{0}
    return use_memo[n]
disp_memo={}
def displacements(va):
    """every displacement from a register other than the frame in the original function at `va`"""
    if va not in disp_memo:
        D=set()
        for i in md.disasm(bytes(image[va-base:inv.get(va,va)-base]),va):
            for o in i.operands:
                if o.type==X.X86_OP_MEM and o.mem.base not in (0,X.X86_REG_EBP,X.X86_REG_ESP): D.add(o.mem.disp)
                if o.type==X.X86_OP_IMM and i.mnemonic in('add','lea'): D.add(o.imm)
        disp_memo[va]=D
    return disp_memo[va]
def inlined(n,va):
    u=uses(n); return bool(EXE and u) and u<=displacements(va)
memo={}
def reach(key,stack):
    if key in memo: return memo[key]
    if key in stack: return frozenset()
    stack.add(key); R=set()
    for k,tgt,name in rel.get(key,[]):
        if name in B: continue
        t=tgt if k=='sec' else defsec.get(name)
        if t is None or not info[t][1]&H.IMAGE_SCN_CNT_CODE: continue
        nm=secname.get(t,name)
        R.add(nm); R|=reach(t,stack)
    stack.discard(key); memo[key]=frozenset(R); return memo[key]
sys.setrecursionlimit(1000000)
byva={}
for n,a in P.items(): byva.setdefault(a[2:].upper().zfill(8),[]).append(n)
rows=[]; c=collections.Counter(); proven=set()
for l in open('build/hooks/hooks_symbols.txt'):
    p=l.split()
    v=p[0][2:].upper().zfill(8)
    ns=[n for n in byva.get(v,[]) if n in defsec]
    if not ns: rows.append(('none',v,'','')); c['none']+=1; continue
    r=sorted(n for n in reach(defsec[ns[0]],set()) if kind(n)=='member' and not n.startswith(('??0','??1','??_G','??_E')) and not checked(n))
    proven.update(n for n in r if inlined(n,int(v,16)))
    rows.append((None,v,ns[0],r))
how['inlined']=len(proven)          # one caller settles the layout, so the member is good for the others too
for j,(k,v,n,r) in enumerate(rows):
    if k: continue
    r=[x for x in r if x not in proven]; k='shifted' if r else 'same'; c[k]+=1
    rows[j]=(k,v,n,' '.join(r[:8]))
with open(OUT,'w',newline='\n',encoding='utf-8') as f:
    f.write('verdict\tva\tsymbol\tunpaired_members\n')
    for k,v,n,d in rows: f.write('%s\t0x%s\t%s\t%s\n'%(k,v,n,d))
print('callee checked',len(rows),dict(c),'members without a pair',dict(how))
