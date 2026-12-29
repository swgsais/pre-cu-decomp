# ties of the trial run: matched callers, order of calls, type names, elimination -> build/tienew.pkl {address: (symbol, rule)}
import sys
s_=open('tools/python/effectmatch/match.py').read(); s_=s_[:s_.index('NEW={}; HOW={}')]
sys.argv=['x']; exec(s_)
R0=pickle.load(open('build/trial.pkl','rb'))
def verdict(r):
    if not r or int(r[1])==0 or int(r[2])==0: return 'open'
    if any(int(x) for x in r[3:6]) or 'takes' in r[7] or 'gives' in r[7]: return 'differs'
    return 'agrees'
own=set(K.values()); CA={}; OP={}; nag=[]
for t,d in R0.items():
    if t in own: continue
    v={u:verdict(r) for u,r in d.items() if u not in K}
    a={u for u in v if v[u]=='agrees'}; o={u for u in v if v[u]=='open'}
    if a: CA[t]=a; OP[t]=o
    elif not o: nag.append(t)
want=set(CA); cl=collections.defaultdict(list)
for n,v in K.items():
    if n in G:
        for t in oc(v):
            if t in want: cl[t].append(n)
RR={}
def rch(n):
    if n not in RR: RR[n]=set(u for u in closure(n,(),{}))
    return RR[n]
AL=pickle.load(open('build/align.pkl','rb')) if os.path.exists('build/align.pkl') else {}
pick={}; how=collections.Counter()
def give(t,u,h):
    pick[t]=(u,h); how[h]+=1; K[u]=t
    for x in CA: CA[x].discard(u); OP[x].discard(u)
for rnd in range(8):
    n0=len(pick)
    for t in sorted(CA):
        if t in pick: continue
        c=set(CA[t])|set(OP[t]); k=0
        for n in cl[t]:
            r=c&rch(n)
            if r: c=r; k+=1
        ag=c&CA[t]
        if len(c)==1 and ag and k: give(t,next(iter(c)),'callers %d'%min(k,3)); continue
        x=[u for u in ag if u in AL.get(t,())]
        if len(x)==1 and len(AL[t])==1: give(t,x[0],'place'); continue
        nm=R[t]['name']
        if len(ag)>1 and '<' in nm:
            l=loose(nm); x=[u for u in ag if loose(undd(u))==l]
            if len(x)==1: give(t,x[0],'name'); continue
        # order of calls in one matched caller
        for n in cl[t]:
            ts=[x for x in oc(K[n]) if x in CA and x not in pick and CA[x]&ag]
            us=[u for u in closure(n,(),{}) if u in ag and u not in {p[0] for p in pick.values()}]
            if len(ts)==len(us)>1 and len({frozenset(CA[x]) for x in ts})==1:
                give(t,us[ts.index(t)],'order'); break
    # elimination: a candidate that only one open function has
    cnt=collections.Counter(u for t in CA if t not in pick for u in CA[t]|OP[t])
    for t in sorted(CA):
        if t in pick or OP[t]: continue
        if len(CA[t])==1: give(t,next(iter(CA[t])),'last left')
    print('round',rnd,len(pick),dict(how))
    if len(pick)==n0: break
left=[t for t in CA if t not in pick]; print('left',len(left),'of them without matched caller',sum(not cl[t] for t in left),'none agrees',len(nag))
random.seed(2)
for t in random.sample(left,min(10,len(left))): print('%X'%t,R[t]['name'][:110],len(CA[t]),len(OP[t]),[und(n)[:60] for n in cl[t]][:3],[undd(u)[:120] for u in sorted(CA[t])][:2])
pickle.dump((pick,left,nag),open('build/tienew.pkl','wb'))
