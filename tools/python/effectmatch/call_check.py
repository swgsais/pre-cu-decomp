# usage: call_check.py   (after object_selection.py)
# -> build/call_check_miss.txt and call_check_extra.txt
# two-way call check of our own functions: calls of the original that ours never makes, calls of ours that the original never makes
import pickle,sys,re
exec(open('tools/python/effectmatch/position.py').read())
sys.path.insert(0,'tools/python'); from gen_hooks import undecorate as U
SEL=pickle.load(open('build/obsel.pkl','rb')); COD=pickle.load(open('build/ob0code.pkl','rb'))
BY=collections.defaultdict(set)
for n,v in K.items(): BY[v].add(n)
def own(u): return not ('_STL@@' in u or u.startswith(('??2','??3','??_U','??_V','??_G','??_E','??$')) or '@std@@' in u or 'boost@@' in u)
def refs(n):
    c=COD.get(n); return [s for s,_ in c[1].values()] if c else []
def walk(n,stop):
    hit=set(); S={n}; st=[(n,0)]
    while st:
        x,d=st.pop()
        for c in dict.fromkeys(list(G[x][0] if x in G else ())+refs(x)):
            if c in S: continue
            S.add(c)
            if c in K:
                hit.add(c)
                if K[c] in stop: continue
            if d<12 and c in G and len(S)<3000 and not (c in K and SEL.get(c,('',2))[1]==1 and SEL.get(c)[0]!=SEL.get(n,('',))[0]): st.append((c,d+1))
    return hit
CALLED=collections.Counter(); OD={}
for n,v in K.items():
    if n not in G: continue
    try: OD[v]=set(oc(v))
    except Exception: continue
    for x in OD[v]: CALLED[x]+=1
def deep(v,lim=3):
    S=set(); q=[(v,0)]
    while q:
        x,d=q.pop()
        for y in OD.get(x,()):
            if y in S: continue
            S.add(y)
            if d<lim and (not BY.get(y) or not all(own(u) for u in BY[y])): q.append((y,d+1))
    return S
miss=[]; extra=[]; tot=0
for n,v in K.items():
    if n not in G or not own(n) or v not in OD: continue
    tot+=1; o=OD[v]; h=walk(n,()); hv={K[c] for c in h}
    for x in o:
        if BY.get(x) and x not in hv and x!=v and all(own(u) for u in BY[x]): miss.append((v,n,x))
    near={K[c] for c in (G[n][0]) if c in K and SEL.get(c,('',2))[1]==1 and SEL[c][0]!=SEL.get(n,('',))[0] and own(c)}
    dd=deep(v)
    for x in near:
        if x not in dd: extra.append((v,n,x))
print('checked',tot,'missing',len(miss),'in',len({m[0] for m in miss}),'extra',len(extra),'in',len({m[0] for m in extra}))
mc=collections.Counter(x for _,_,x in miss); ec=collections.Counter(x for _,_,x in extra)
sh=lambda x:(U(sorted(BY[x])[0]) or sorted(BY[x])[0]).replace('_STL::','')[:80]
for nm,L,C in (('miss',miss,mc),('extra',extra,ec)):
    with open('build/call_check_%s.txt'%nm,'w',encoding='utf-8') as f:
        for v,n,x in sorted(L): f.write('%X %s | %X %s [%d of %d]\n'%(v,(U(n) or n).replace('_STL::','')[:80],x,sh(x),C[x],CALLED[x]))
print('miss most',[('%X'%x,sh(x)[:50],c,CALLED[x]) for x,c in mc.most_common(12)]); print('extra most',[('%X'%x,sh(x)[:50],c) for x,c in ec.most_common(12)])
pickle.dump((miss,extra),open('build/call_check.pkl','wb'))
