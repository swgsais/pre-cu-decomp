#!/usr/bin/env python3
"""Find open functions whose machine code equals that of a rebuilt function.

Two functions are twins when their instructions are the same and every call target or
exception handler that differs is itself a pair of twins. The exe is read from SWG_EXE.
Prints one line per open function: address, size, number of twins, name, first twins.
"""
import csv,os,struct,bisect,sys
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
sys.setrecursionlimit(5000)
d=open(os.environ['SWG_EXE'],'rb').read(); B=0x400000
R={int(r['va'],16):r for r in csv.DictReader(open('symbols/functions.csv',encoding='utf-8'))}
V=sorted(R); md=Cs(CS_ARCH_X86,CS_MODE_32)
def ext(v):
    i=bisect.bisect_right(V,v); e=V[i] if i<len(V) else v+16
    e=min(e,v+20000); b=d[v-B:e-B].rstrip(b'\x90\xcc'); return b
C={}
def ins(v):
    if v in C: return C[v]
    b=ext(v); n=len(b); o=[]; ref=[]
    for a,s,m,op in md.disasm_lite(b,v):
        c=b[a-v:a-v+s]
        if m in('call','jmp') and op.startswith('0x') and not v<=int(op,16)<v+n: o.append((m,)); ref.append(('c',int(op,16)))
        elif m=='push' and s==5 and 0x401000<=int(op,16)<0x15dbc9d if op.startswith('0x') else False: o.append(('ph',)); ref.append(('h',int(op,16)))
        else: o.append(c)
    C[v]=(o,ref); return C[v]
def hnd(h):
    # mov eax,funcinfo ; jmp
    if d[h-B]!=0xb8: return None
    f=struct.unpack_from('<I',d,h-B+1)[0]
    if not 0x15dc000<=f<0x19bcfd0: return None
    m,n,p,nt,pt=struct.unpack_from('<IIIII',d,f-B)
    if m&0xfffffff0!=0x19930520 or n>200: return None
    return [struct.unpack_from('<iI',d,p-B+8*i) for i in range(n)],nt
M={}
def blk(a,b,dep):
    if a==b: return True
    if a==0 or b==0: return False
    x=list(md.disasm_lite(d[a-B:a-B+60],a)); y=list(md.disasm_lite(d[b-B:b-B+60],b))
    for (p,s,m,o),(q,t,n,r) in zip(x,y):
        if m!=n: return False
        if m in('call','jmp') and o.startswith('0x') and r.startswith('0x'):
            if not eq(int(o,16),int(r,16),dep+1): return False
        elif d[p-B:p-B+s]!=d[q-B:q-B+t]: return False
        if m in('ret','jmp'): return True
    return False
def eq(a,b,dep=0):
    if a==b: return True
    k=(min(a,b),max(a,b))
    if k in M: return M[k]
    if dep>12: return False
    M[k]=True
    r=_eq(a,b,dep); M[k]=r
    return r
def _eq(a,b,dep):
    if a not in R or b not in R: return False
    o,x=ins(a); p,y=ins(b)
    if o!=p or len(x)!=len(y): return False
    for (k,s),(l,t) in zip(x,y):
        if k!=l: return False
        if s==t: continue
        if k=='c':
            if not eq(s,t,dep+1): return False
        else:
            h,g=hnd(s),hnd(t)
            if h is None or g is None or h[1]!=g[1] or len(h[0])!=len(g[0]): return False
            for (n,u),(m,w) in zip(h[0],g[0]):
                if n!=m or not blk(u,w,dep): return False
    return True
if __name__=='__main__':
    import collections
    L=collections.defaultdict(list)
    for i,v in enumerate(V):
        if R[v]['status']=='reconstructed': L[(len(ext(v)),d[v-B:v-B+4])].append(v)
    n=0
    for v in V:
        if R[v]['status']!='named': continue
        q=len(ext(v)); t=[]
        if q<4: continue
        for w in L[(q,d[v-B:v-B+4])]:
            M.clear()
            if eq(v,w): t.append(w)
            if len(t)>40: break
        if t: n+=1; print('%X'%v,q,len(t),R[v]['name'].replace('_STL::','')[:60],'=',' '.join('%X'%x for x in t[:3]),R[t[0]]['name'].replace('_STL::','')[:100])
    print(n)
