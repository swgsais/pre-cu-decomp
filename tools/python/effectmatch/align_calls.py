# lines up the calls of each matched caller with ours. usage: align_calls.py [seed]   -> build/align.pkl {address: {symbol: votes}}
# ours is a tree: a call that the target does not make is opened, because the old compiler may have put it inline.
# known pairs are fixed points; an open call may match an open function with the same argument bytes and the same effect.
import sys,os
if __name__=='__main__': os.environ['ALIGN_SEED']=sys.argv[1] if len(sys.argv)>1 else '0'
sys.path.insert(0,'tools/python/effectmatch'); from stack_args import args_ok
SEED_=int(os.environ.get('ALIGN_SEED','0')) or None
exec(open('tools/python/effectmatch/position.py',encoding='utf-8').read())
_s=open('tools/python/effectmatch/match.py',encoding='utf-8').read(); exec(_s[_s.index('def closure('):_s.index('NEW={}; HOW={}')])
from concurrent.futures import ProcessPoolExecutor
SO=pickle.load(open('build/seq_ours.pkl','rb')); SN=pickle.load(open('build/seq_orig.pkl','rb'))
if SEED_ is None and os.path.exists('build/possum.pkl'):
    for v_,n_ in pickle.load(open('build/possum.pkl','rb')).items():
        if n_ not in K and v_ in R and R[v_]['status']=='named': K[n_]=v_
TRUE={}; HIDE=os.environ.get('ALIGN_HIDE')          # a file with known symbols to judge again: their pairs are taken as open
if HIDE:
    for n in open(HIDE).read().split():
        if n in K: TRUE[K[n]]=n
    for n in TRUE.values(): del K[n]
    for v in TRUE: R[v]=dict(R[v],status='named')
elif SEED_ is not None:
    random.seed(SEED_); l=sorted(n for n in K if '_STL' in n and n in G); 
    for n in random.sample(l,len(l)//10): TRUE[K[n]]=n
    for n in TRUE.values(): del K[n]
    for v in TRUE: R[v]=dict(R[v],status='named')
INVK=collections.defaultdict(set)
for n,v in K.items(): INVK[v].add(n)
ME={}
def meta_t(t):
    if t not in ME:
        r=R.get(t)
        if not r or r['status']!='named' or t in INVK or t not in sizes: ME[t]=None
        else:
            e=E_.get(t); e=None if e is None or isinstance(e,str) else e
            f=fam(r['name']) if r['name'].startswith(('_STL','pc_')) and t not in TRUE else None
            ME[t]=(tuple(sorted(feat(obytes(t),t)[0])),e,f,loose(r['name']) if '<' in r['name'] and t not in TRUE else None,'_STL' in r['name'] or r['name'].startswith('pc_stl'))
    return ME[t]
MO={}
def meta_o(n):
    if n not in MO:
        if n in K or n not in G: MO[n]=None
        else:
            e=E_.get(n); e=None if e is None or isinstance(e,str) else e
            MO[n]=(G[n][1],e,fam(undd(n)) if '_STL' in n else None,None)
    return MO[n]
SC={}
def score(t,n):
    if n in K: return 4 if K[n]==t else 0
    k=(t,n)
    if k in SC: return SC[k]
    a=meta_t(t); b=meta_o(n); s=0
    if a and b and a[0]==b[0] and (t,n) not in REJ:
        if a[1] and b[1]:
            if a[1][0]==b[1][0]:
                s=1 if a[1][2]<40 else 2
                if a[1][2]<40 and a[1][1]!=b[1][1]: s=0
        else: s=0.5 if a[2] and a[2]==b[2] else 0.25 if a[2] is None else 0
        if s and a[2] and b[2] and a[2]!=b[2]: s=0
        if s and a[2] and not b[2]: s=0
        if s and a[4] and '_STL' not in n: s=0
        if s and n.startswith('?deallocate@') and not dealloc_ok(t,n): s=0
        if s and not args_ok(t,n): s=0
        o=objset(t) if s else None
        if o is not None and n not in o: s=0
        if s and a[3] and loose(undd(n))==a[3]: s+=2
    SC[k]=s; return s
def tree(l,want,cap=2500):
    out=[]
    def go(l,d,path):
        for c in l:
            if len(out)>=cap: return
            i=len(out); out.append([c,0])
            if d<8 and c not in path and not(c in K and K[c] in want): go(SO.get(c,((),()))[0],d+1,path|{c})
            out[i][1]=len(out)
    go(l,0,frozenset()); return out
def align(T,O):
    n=len(O); m=len(T)
    if not n or not m or n*m>1500000: return []
    col={}
    for j,t in enumerate(T): col.setdefault(t,[]).append(j)
    S=[]
    for c,_ in O:
        row=[]
        for t,js in col.items():
            s=score(t,c)
            if s: row+=[(j,s) for j in js]
        S.append(row)
    B=[None]*(n+1); B[n]=[0]*(m+1)
    for i in range(n-1,-1,-1):
        nx=B[i+1]
        if not S[i]: B[i]=nx; continue
        b=nx[:]; e=B[O[i][1]]
        for j,s in S[i]:
            x=s+e[j+1]
            if x>b[j]: b[j]=x
        for j in range(m-1,-1,-1):
            if b[j+1]>b[j]: b[j]=b[j+1]
        B[i]=b
    tot=B[0][0]; F=[None]*(n+1); F[0]=[0]*(m+1); NEG=-1e9; pend=collections.defaultdict(list); pick=collections.defaultdict(set)
    for i in range(n):
        f=F[i]
        for g in pend.pop(i,()): 
            f=[max(a,b) for a,b in zip(f,g)]
        for j in range(1,m+1):
            if f[j-1]>f[j]: f=f[:] if f is F[i] else f; f[j]=f[j-1]
        if S[i]:
            e=B[O[i][1]]; g=[NEG]*(m+1); hit=False
            for j,s in S[i]:
                if abs(f[j]+s+e[j+1]-tot)<1e-6: pick[j].add(O[i][0])
                x=f[j]+s
                if x>g[j+1]: g[j+1]=x; hit=True
            if hit: pend[O[i][1]].append(g)
        F[i]=None; F[i+1]=f
    return [(T[j],next(iter(u))) for j,u in pick.items() if len(u)==1]
def work(ps):
    out=[]
    for v,n in ps:
        a,b=SN[v]; c,d=SO[n]
        for z,T,L in (('main',a,c),('eh-eh',b,d),('eh-main',b,c)):
            if not T or not L or not any(meta_t(t) for t in T): continue
            T=T[:600]; O=tree(L,set(T))
            for t,u in align(T,O):
                if z!='main' and not u.startswith('??1') and '?deallocate@' not in u: continue      # clean-up blocks destroy and free
                if u not in K: out.append((t,u,z,v))
    return out
if __name__=='__main__':
    P_=[(v,n) for n,v in K.items() if v in SN and n in SO and any(meta_t(t) for t in SN[v][0]+SN[v][1])]
    print('callers',len(P_),flush=True); W=[P_[i::320] for i in range(320)]; V=collections.defaultdict(lambda: collections.defaultdict(collections.Counter))
    with ProcessPoolExecutor(14) as X_:
        for l in X_.map(work,W):
            for t,u,z,v in l: V[t][u][z]+=1
    out={t:{u:dict(z) for u,z in d.items()} for t,d in V.items()}; pickle.dump(out,open('build/align%s.pkl'%('_hide' if HIDE else '' if SEED_ is None else '_seed'),'wb'))
    c=collections.Counter()
    def sure(t,u):
        a,b=meta_t(t),meta_o(u)
        return ('same effect, '+('empty' if a[1][3]=="(('end', 0),)" else 'small' if a[1][2]<40 else 'big')) if a and b and a[1] and b[1] else 'same family' if a and b and a[2] and a[2]==b[2] else 'blind'
    for t,d in out.items():
        n=sum(sum(x.values()) for x in d.values()); u=max(d,key=lambda x:sum(d[x].values())); k='one' if len(d)==1 else 'most' if sum(d[u].values())>=.75*n else 'split'
        z='main' if 'main' in d[u] else '+'.join(sorted(d[u]))
        c[(k,sure(t,u),z,min(n,2))+((TRUE[t]==u,) if t in TRUE else () if SEED_ is None and not HIDE else ('open',))]+=1
    for x in sorted(c.items(),key=str): 
        if SEED_ is None or x[0][-1]!='open': print(*x)
    if SEED_ is None and not HIDE:
        # what the hidden-pair runs showed to be right in more than 9 of 10 cases
        S=pickle.load(open('build/possum.pkl','rb')) if os.path.exists('build/possum.pkl') else {}; TG=pickle.load(open('build/possum_tag.pkl','rb')) if os.path.exists('build/possum_tag.pkl') else {}
        new={}
        for t,d in out.items():
            if len(d)>1: continue
            u=next(iter(d)); w=sure(t,u); m='main' in d[u]
            if w in('same effect, big','same effect, small') and m or w=='same effect, empty' and (m or 'eh-main' in d[u]): new[t]=u
        q=collections.Counter(new.values()); new={t:u for t,u in new.items() if q[u]==1}
        S.update(new); TG.update({t:'same-effect;place-in-matched-callers' for t in new}); print('accepted',len(new),'same partner twice',sum(x for x in q.values() if x>1),'total',len(S))
        pickle.dump(S,open('build/possum.pkl','wb')); pickle.dump(TG,open('build/possum_tag.pkl','wb'))
