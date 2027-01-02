# exception frames (objects with destructors alive across calls) on one side only. EXE DLL MAP PAIRS DEPTH
import os
import sys,re
sys.argv_=sys.argv
src=open(os.path.join(os.path.dirname(os.path.abspath(__file__)),'texts.py')).read().split("if __name__=='__main__':")[0]
exec(src)
def has(w,f):
    if w not in G: G[w]=load(w)
    im,base,hi,md,memo=G[w]
    for k,x in enumerate(md.disasm(im[f-base:f-base+110],f)):
        if k>24 or x.mnemonic.startswith('ret') or x.mnemonic in('jmp','int3'): return False
        if 'fs:[0]' in x.op_str: return True
    return False
def reachf(w,f,d):
    todo={f}; seen=set(); 
    for _ in range(d+1):
        nx=set()
        for g in todo:
            if g in seen or len(seen)>400: continue
            seen.add(g)
            if has(w,g): return True
            nx|=walk(w,g)[1]
        todo=nx
    return False
def one2(L):
    R=[]
    for v,c,s in L:
        o=has(0,v); n=has(1,c)
        if o and not n and not reachf(1,c,D): R.append((v,'O',s))
        if n and not o and not reachf(0,v,D): R.append((v,'C',s))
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
    K=[L[i::N*8] for i in range(N*8)]
    with concurrent.futures.ProcessPoolExecutor(N) as ex: R=sorted(sum(ex.map(one2,K),[]))
    with open('build/exception_frames.txt','w') as f:
        for v,w,s in R: f.write('%08X\t%s\t%s\n'%(v,w,sh(s)))
    print(len(L),len(R),sum(r[1]=='O' for r in R),sum(r[1]=='C' for r in R))
