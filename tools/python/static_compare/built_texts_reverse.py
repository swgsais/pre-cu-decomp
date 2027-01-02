# the other way round: original builds more texts than our source does, inlined helpers taken into account. EXE DLL MAP PAIRS 0
import os
import sys,pickle
src=open(os.path.join(os.path.dirname(os.path.abspath(__file__)),'built_texts_base.py')).read().split("\nif __name__=='__main__':")[0].replace("last8=o[0].type!=x86.X86_OP_IMM or o[0].imm in(8,16)","last8=o[0].type==x86.X86_OP_IMM and o[0].imm in(8,16)")
exec(src)
_sc=strctor
def strctor(s): return _sc(s) and 'throw_length' not in s
def calls(f): return walk(0,f)[1]
def oc(L): return [(v,count(0,v),sorted(calls(v))) for v in L]
if __name__=='__main__':
    G0=pickle.load(open('build/calls_noinline.pkl','rb')); L=[]; S2V={}
    for l in open(PAIRS):
        p=l.split()
        if len(p)>1 and p[1] in G0: L.append((int(p[0],16),p[1]))
        if len(p)>1: S2V.setdefault(p[1],int(p[0],16))
    with concurrent.futures.ProcessPoolExecutor(N) as ex: O={v:(n,set(c)) for v,n,c in sum(ex.map(oc,[[v for v,_ in L[i::96]] for i in range(96)]),[])}
    def total(s,C,d,seen):
        t=0
        for x in G0.get(s,()):
            if strctor(x): t+=1
            elif d and S2V.get(x,-1) not in C: t+=total(x,C,d-1,seen) if x in G0 else 3 if x.startswith('??0') or x.startswith('??4') else 0
        return t
    R=[]
    for v,s in L:
        n0=sum(strctor(x) for x in G0[s]); o,C=O[v]
        if o>n0:
            n=total(s,C,5,set())
            if o>n: R.append((o-n,o,n0,n,v,s))
    R.sort(reverse=True)
    with open('build/built_texts_reverse.txt','w') as f:
        for r in R: f.write('%d\t%d\t%d\t%d\t%08X\t%s\n'%(r[:5]+(sh(r[5]),)))
    print(len(L),len(R))
