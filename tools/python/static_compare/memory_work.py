# which kinds of memory work each side reaches: node pool, new, delete, new[], delete[]. EXE DLL MAP PAIRS DEPTH
import os
import sys,re
src=open(os.path.join(os.path.dirname(os.path.abspath(__file__)),'texts.py')).read().split("if __name__=='__main__':")[0]
src=src.replace("                    elif k.type==x86.X86_OP_MEM and not k.mem.base and not k.mem.index:","                    elif k.type==x86.X86_OP_MEM and w and not k.mem.base and (k.mem.disp&0xffffffff) in kinds(1): C.add(k.mem.disp&0xffffffff)\n                    elif k.type==x86.X86_OP_MEM and not k.mem.base and not k.mem.index:")
assert 'kinds(1)' in src
exec(src)
K={}
def kinds(w):
    if w in K: return K[w]
    M={}
    def k(s):
        if s.startswith(('??2@YAPAXIPAX@Z','??3@YAXPAX0@Z')): return None
        if '__node_alloc@' in s and ('allocate@' in s or '_S_refill' in s or '_S_free_list' in s): return 'node'
        for p,n in (('??2@YA','node'),('??3@YA','node'),('??_U@YA','node'),('??_V@YA','node'),('??0?$_Node_Alloc_Lock','node')):
            if s.startswith(p): return n
        if '__stl_throw_length_error' in s: return 'len'
    if w:
        for l in open(MAP,errors='replace'):
            m=re.match(r'\s*[0-9a-f]{4}:[0-9a-f]{8}\s+(\S+)\s+([0-9a-f]{8})',l)
            if m and k(m[1]): M[int(m[2],16)]=k(m[1])
    else:
        for l in open(PAIRS):
            p=l.split()
            if len(p)>1 and k(p[1]): M[int(p[0],16)]=k(p[1])
        for a in (0x12EB5D0,): pass
    K[w]=M; return M
Z={}
def own(w,f):
    if (w,f) in Z: return Z[w,f]
    T,C=walk(w,f); M=kinds(w); r={M[c] for c in C if c in M}
    Z[w,f]=r; return r
def reachk(w,f,d):
    A=set(); todo={f}; seen=set(); M=kinds(w)
    for _ in range(d+1):
        nx=set()
        for g in todo:
            if g in seen or len(seen)>600: continue
            seen.add(g); A|=own(w,g); nx|=walk(w,g)[1]-set(M)
        todo=nx
    return A
def one3(L):
    R=[]
    for v,c,s in L:
        o=own(0,v); n=own(1,c)
        x=o-n; y=n-o
        if x: x-=reachk(1,c,D)
        if y: y-=reachk(0,v,D)
        if x or y: R.append((v,sorted(x),sorted(y),s))
    return R
if __name__=='__main__':
    sym={}
    for l in open(MAP,errors='replace'):
        m=re.match(r'\s*[0-9a-f]{4}:[0-9a-f]{8}\s+(\S+)\s+([0-9a-f]{8})',l)
        if m: sym.setdefault(m[1],int(m[2],16))
    L=[]
    for l in open(PAIRS):
        p=l.split()
        if len(p)>=2 and p[1] in sym: L.append((int(p[0],16),sym[p[1]],p[1]))
    Q=[L[i::N*8] for i in range(N*8)]
    with concurrent.futures.ProcessPoolExecutor(N) as ex: R=sorted(sum(ex.map(one3,Q),[]))
    with open('build/memory_work.txt','w') as f:
        for v,x,y,s in R: f.write('%08X\t%s\t%s\t%s\n'%(v,' '.join(x),' '.join(y),sh(s)))
    import collections
    print(len(L),len(R),collections.Counter((' '.join(x),' '.join(y)) for _,x,y,_ in R).most_common(20))
