# open functions that do the same as several of our template instances: which instance fits best?
# usage: choose_instance.py [seed]. With a seed a part of the known pairs is hidden and the choices are counted.
# score: how few other matched callers reach the instance, how near it is in their call tree, votes of align_calls.py, kind and type in the name.
import sys,os,math
if __name__=='__main__': os.environ['ALIGN_SEED']=sys.argv[1] if len(sys.argv)>1 else '0'
exec(open('tools/python/effectmatch/align_calls.py',encoding='utf-8').read().split("if __name__=='__main__':\n    P_=")[0])
AL=pickle.load(open('build/align%s.pkl'%('_seed' if SEED_ else ''),'rb'))
one={}
for n,v in K.items(): one[v]=n
cl=collections.defaultdict(set)
for v,(a,b) in SN.items():
    if v in one and one[v] in SO:
        for t in a+b: cl[t].add(v)
def dist(n,lim=9):                       # depth of every function in the call tree of n
    d={}; q=[n]; k=0
    while q and k<lim:
        k+=1; nx=[]
        for x in q:
            a,b=SO.get(x,((),()))
            for y in a+b:
                if y not in d: d[y]=k; nx.append(y)
        q=nx
    return d
DI={}; reach=collections.Counter()
for v in sorted({v for s in cl.values() for v in s}):
    d=dist(one[v]); reach.update(d.keys()); DI[v]={u:k for u,k in d.items() if u not in K and u in G}
def eff(n):
    e=E_.get(n); return e if e and not isinstance(e,str) else None
CAND={}
for t,r in R.items():
    if r['status']!='named' or t in one: continue
    e=eff(t); a=meta_t(t); cs=cl.get(t)
    if not e or not cs or not a: continue
    cs=sorted(cs,key=lambda v:len(DI[v]))[:40]; com=set(DI[cs[0]])
    for v in cs[1:]: com&=set(DI[v])
    l=[]
    for u in com:
        b=meta_o(u)
        if not b or not b[1] or b[1][0]!=e[0] or b[0]!=a[0] or (t,u) in REJ or not args_ok(t,u): continue
        if a[4] and '_STL' not in u: continue
        if u.startswith('?deallocate@') and not dealloc_ok(t,u): continue
        o=objset(t)
        if o is not None and u not in o: continue
        s=-1.5*math.log(reach[u])-sum(DI[v][u] for v in cs)/len(cs)*.5
        s+=2.5*math.log1p(sum(AL.get(t,{}).get(u,{}).values()))
        if a[2] and a[2]==b[2]: s+=2.5
        elif a[2] and b[2]: s-=1.5
        if a[3] and loose(undd(u))==a[3]: s+=6
        l.append((s,u))
    if l: CAND[t]=sorted(l,reverse=True)
# one instance for one address, the clearest first
used=set(); PICK={}
def gap(l): return l[0][0]-l[1][0] if len(l)>1 else 9
Q=dict(CAND)
while Q:
    for t in list(Q):
        Q[t]=[x for x in Q[t] if x[1] not in used]
        if not Q[t]: del Q[t]
    if not Q: break
    b=sorted(Q,key=lambda t:-gap(Q[t])); m=max(1,len(b)//12); 
    for t in b[:m]:
        u=Q[t][0][1]
        if u in used: continue
        PICK[t]=(u,gap(Q[t]),len(CAND[t])); used.add(u); del Q[t]
if __name__=='__main__':
    c=collections.Counter()
    for t,(u,g,n) in PICK.items():
        k='empty' if eff(t)[3]=="(('end', 0),)" else 'code'; z='gap 0' if g<.01 else 'gap <1' if g<1 else 'gap <3' if g<3 else 'gap 3+'
        if SEED_ and t in TRUE: c[k,z,'right' if TRUE[t]==u else 'right kind' if fam(undd(TRUE[t]))==fam(undd(u)) and fam(undd(u)) else 'wrong']+=1
        elif not SEED_: c[k,z]+=1
    for x in sorted(c.items()): print(*x)
    if SEED_: print('hidden, no candidate',sum(1 for t in TRUE if t not in PICK),'of',len(TRUE))
    else: pickle.dump((PICK,CAND),open('build/choose.pkl','wb')); print(len(PICK))
