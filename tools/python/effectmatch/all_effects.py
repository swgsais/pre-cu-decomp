# effects of all targets and all functions of the uninlined build -> build/effects.pkl  {addr or symbol: (hash plain, hash full, size of tree) or text}
import time,sys,pickle,csv,hashlib,collections
from concurrent.futures import ProcessPoolExecutor
sys.path.insert(0,'tools/python/effectmatch'); sys.setrecursionlimit(4000)
def h(t): return hashlib.md5(repr(t).encode()).hexdigest()[:16]
def init():
    global F,O,U
    import effect_code as F
    O=F.ORG; U=F.Ours(pickle.load(open('build/ob0code.pkl','rb')),pickle.load(open('build/ob0.pkl','rb')))
def one(ks):
    out={}
    for k in ks:
        a=time.time()
        t=F.eff(O,k) if isinstance(k,int) else F.eff(U,(k,0))
        if time.time()-a>8: print('slow',k,int(time.time()-a),flush=True)
        if isinstance(t,str): out[k]=t; continue
        q=F.noeax(t); r=repr(q); out[k]=(h(q),h(t),len(r),r if len(r)<300 else r[:300])
    O.memo.clear(); U.memo.clear()      # decoded instructions; they grow to gigabytes
    return out
if __name__=='__main__':
    t0=time.time()
    T=[int(r['va'],16) for r in csv.DictReader(open('symbols/functions.csv',encoding='utf-8')) if r['status']!='reconstructed']
    T+=[int(l.split()[0],16) for l in open('build/hooks/pairs.txt')]
    C=pickle.load(open('build/ob0code.pkl','rb')); S=[k for k,v in C.items() if len(v[0])<700]
    W=T+S; W=[W[i::600] for i in range(600)]; R={}
    with ProcessPoolExecutor(int(sys.argv[1]) if len(sys.argv)>1 else 20,initializer=init) as X:
        for i,d in enumerate(X.map(one,W)):
            R.update(d)
            if i%50==0: print(i,int(time.time()-t0),flush=True)
    pickle.dump(R,open('build/effects.pkl','wb'))
    for n,K in (('original',[k for k in R if isinstance(k,int)]),('ours',[k for k in R if isinstance(k,str)])):
        print(n,len(K),'decided',sum(not isinstance(R[k],str) for k in K),collections.Counter(R[k] for k in K if isinstance(R[k],str)).most_common(9))
    a=b=0
    for l in open('build/hooks/pairs.txt'):
        v,s=l.split()[:2]; v=int(v,16)
        if s in R and not isinstance(R[s],str) and not isinstance(R[v],str): b+=1; a+=R[s][0]==R[v][0]
    print('pairs decided',b,'equal',a)
