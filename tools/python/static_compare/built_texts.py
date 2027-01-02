# strings built by our source (build without inlining, every call counted) against the original's body. EXE DLL MAP PAIRS
import os
import sys,re,glob,struct,pickle
src=open(os.path.join(os.path.dirname(os.path.abspath(__file__)),'built_texts_base.py')).read().split("\nif __name__=='__main__':")[0]
exec(src)
sys.path.insert(0,'tools/python')
def objs(fs):
    import hook_safety as H
    out={}
    for f in fs:
        b=open(f,'rb').read(); p=H.parse_obj(b)
        if not p: continue
        secs,syms=p; ns=struct.unpack_from('<H',b,2)[0]; op=struct.unpack_from('<H',b,16)[0]
        raw=[struct.unpack_from('<8sIIIIIIHHI',b,20+op+i*40) for i in range(ns)]
        for s in syms:
            if not s: continue
            name,value,sect,typ,cls=s
            if not(sect>0 and cls in(2,3) and name[:1]=='?' and raw[sect-1][9]&0x20) or name in out: continue
            _,vs,va,rs,rp,rl,_,nr,_,ch=raw[sect-1]; seq=[]
            for r in range(nr):
                off,sx,t=struct.unpack_from('<IIH',b,rl+r*10)
                if t==0x14 and syms[sx] is not None: seq.append((off,syms[sx][0]))
            out[name]=[n for _,n in sorted(seq)]
    return out
def one6(L): return [(v,count(0,v)) for v in L]
if __name__=='__main__':
    F=sorted(glob.glob('build/ob0/*.obj')); G0={}
    with concurrent.futures.ProcessPoolExecutor(N) as ex:
        for d in ex.map(objs,[F[i::48] for i in range(48)]):
            for k,v in d.items(): G0.setdefault(k,v)
    pickle.dump(G0,open('build/calls_noinline.pkl','wb'))
    L=[]
    for l in open(PAIRS):
        p=l.split()
        if len(p)>1 and p[1] in G0: L.append((int(p[0],16),p[1]))
    with concurrent.futures.ProcessPoolExecutor(N) as ex: O=dict(sum(ex.map(one6,[[v for v,_ in L[i::96]] for i in range(96)]),[]))
    R=[]
    for v,s in L:
        n=sum(strctor(x) for x in G0[s])
        if n>O[v]: R.append((n-O[v],O[v],n,v,s))
    R.sort(reverse=True)
    with open('build/built_texts.txt','w') as f:
        for d,o,n,v,s in R: f.write('%d\t%d\t%d\t%08X\t%s\n'%(d,o,n,v,sh(s)))
    print(len(G0),len(L),len(R))
