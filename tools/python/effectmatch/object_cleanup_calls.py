# calls made by exception clean-up blocks in the uninlined objects -> build/ob0eh.pkl {function: [callees]}
# usage: object_cleanup_calls.py [ob0|obd]
import sys,glob,struct,pickle
from concurrent.futures import ProcessPoolExecutor
sys.path.insert(0,'tools/python')
def one(fs):
    import hook_safety as H
    out={}
    for f in fs:
        b=open(f,'rb').read(); p=H.parse_obj(b)
        if not p: continue
        _,syms=p; ns=struct.unpack_from('<H',b,2)[0]; op=struct.unpack_from('<H',b,16)[0]; st=struct.unpack_from('<I',b,8)[0]
        raw=[struct.unpack_from('<8sIIIIIIHHI',b,20+op+i*40) for i in range(ns)]
        owner={}; assoc={}
        for i,s in enumerate(syms):
            if not s: continue
            n,v,k,t,c=s
            if k<=0: continue
            if c==2 and raw[k-1][9]&0x20 and v==0: owner.setdefault(k,n)
            if c==3 and i+1<len(syms) and syms[i+1] is None and raw[k-1][0].startswith(b'.text$x'):
                num,sel=struct.unpack_from('<HB',b,st+(i+1)*18+12)
                if sel==5: assoc[k]=num
        for k,a in assoc.items():
            n=owner.get(a)
            if not n: continue
            rl,nr=raw[k-1][5],raw[k-1][7]; q=[]
            for r in range(nr):
                o,x,ty=struct.unpack_from('<IIH',b,rl+r*10)
                if ty==0x14 and syms[x] and syms[x][4]==2: q.append((o,syms[x][0]))
            out.setdefault(n,list(dict.fromkeys(z for _,z in sorted(q))))
    return out
D=sys.argv[1] if len(sys.argv)>1 else 'ob0'
if __name__=='__main__':
    F=sorted(glob.glob('build/%s/*.obj'%D)); G={}
    with ProcessPoolExecutor(12) as X:
        for d in X.map(one,[F[i::48] for i in range(48)]):
            for k,v in d.items(): G.setdefault(k,v)
    G={k:[x for x in v if not x.startswith('___') and 'CxxFrameHandler' not in x and 'security' not in x] for k,v in G.items()}
    pickle.dump(G,open('build/%seh.pkl'%D,'wb')); print('functions',len(G),'calls',sum(map(len,G.values())),'targets',len({x for v in G.values() for x in v}))
