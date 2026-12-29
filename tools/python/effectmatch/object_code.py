# code and relocations of every function in the uninlined objects -> build/ob0code.pkl
import sys,glob,struct,pickle
from concurrent.futures import ProcessPoolExecutor
sys.path.insert(0,'tools/python')
def one(fs):
    import hook_safety as H
    out={}
    for f in fs:
        b=open(f,'rb').read(); p=H.parse_obj(b)
        if not p: continue
        _,syms=p; ns=struct.unpack_from('<H',b,2)[0]; op=struct.unpack_from('<H',b,16)[0]
        raw=[struct.unpack_from('<8sIIIIIIHHI',b,20+op+i*40) for i in range(ns)]
        for s in syms:
            if not s: continue
            n,v,k,t,c=s
            if not(k>0 and c==2 and raw[k-1][9]&0x20) or n in out: continue
            _,_,_,rs,rp,rl,_,nr,_,_=raw[k-1]; R={}
            for r in range(nr):
                o,x,ty=struct.unpack_from('<IIH',b,rl+r*10)
                if syms[x] is not None: R[o-v]=(syms[x][0],ty)
            out[n]=(b[rp+v:rp+rs],R)
    return out
if __name__=='__main__':
    F=sorted(glob.glob('build/ob0/*.obj')); G={}
    with ProcessPoolExecutor(12) as X:
        for d in X.map(one,[F[i::48] for i in range(48)]):
            for k,v in d.items(): G.setdefault(k,v)
    pickle.dump(G,open('build/ob0code.pkl','wb')); print(len(G))
