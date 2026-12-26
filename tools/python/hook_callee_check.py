#!/usr/bin/env python3
"""Find hooks whose rebuilt body runs one of our own member functions that has no original.

usage: hook_callee_check.py <swgclient_recomp.lib> <out.tsv>   (run from the repository root)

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
"""
import sys,struct,collections,re,os
sys.path.insert(0,os.path.dirname(os.path.abspath(__file__))); import hook_safety as H
lib,OUT=sys.argv[1:3]
defsec={}; rel={}; info={}; oid=0; secname={}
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
    if H.STD_MARK in n or '@_STL@@' in n or n.startswith(('_','??2@','??3@','??_U@','??_V@')) or not n.startswith('?'): return 'lib'
    if re.search(r'@@[ABEFIJMNQRUV][A-D]E',n): return 'member'     # thiscall member
    return 'static'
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
rows=[]; c=collections.Counter()
for l in open('build/hooks/hooks_symbols.txt'):
    p=l.split()
    v=p[0][2:].upper().zfill(8)
    ns=[n for n in byva.get(v,[]) if n in defsec]
    if not ns: rows.append(('none',v,'','')); c['none']+=1; continue
    r=sorted(n for n in reach(defsec[ns[0]],set()) if kind(n)=='member' and not n.startswith(('??0','??1','??_G','??_E')))
    k='shifted' if r else 'same'; c[k]+=1
    rows.append((k,v,ns[0],' '.join(r[:8])))
with open(OUT,'w',newline='\n',encoding='utf-8') as f:
    f.write('verdict\tva\tsymbol\tunpaired_members\n')
    for k,v,n,d in rows: f.write('%s\t0x%s\t%s\t%s\n'%(k,v,n,d))
print('callee checked',len(rows),dict(c))
