# match by effect and callers. usage: match.py [seed]   with a seed: hide a tenth of the known pairs and count
import sys,pickle,collections,re,random
SEED=int(sys.argv[1]) if len(sys.argv)>1 else None
src=open('tools/python/effectmatch/family_match.py').read(); src=src[src.index('sys.argv='):src.index('def lim(n)')]
a=src.index('HOLD=len'); b=src.index("sys.path.insert(0,'tools/python/effectmatch')"); src=src[:a]+"K={n:v for n,v in P.items() if v in sizes and n not in BAD}\n"+src[b:]
sys.argv=['x']; exec(src)
EH=pickle.load(open('build/ehcalls.pkl','rb'))
_oc=oc
_o2={}
def oc(v):
    if v not in _o2: _o2[v]=list(dict.fromkeys((list(_oc(v)) if v in sizes else [])+[x for x in EH.get(v,[]) if x in sizes]))
    return _o2[v]
GD=pickle.load(open('build/obd.pkl','rb'))
for n_,g_ in list(G.items()):
    if n_ in GD: G[n_]=(list(dict.fromkeys(list(GD[n_][0])+list(g_[0]))),)+tuple(g_[1:])
for n_,l_ in pickle.load(open('build/obdeh.pkl','rb')).items():
    if n_ in G: g_=G[n_]; G[n_]=(list(dict.fromkeys(list(g_[0])+l_)),)+tuple(g_[1:])
E_=pickle.load(open('build/effects.pkl','rb')); hid={}
if SEED is not None:
    random.seed(SEED); q=[n for n,v in K.items() if n[1]!=':' and n in E_ and not isinstance(E_[n],str)]; hid={n:K.pop(n) for n in random.sample(q,len(q)//10)}
TODO={int(v) for v in (hid.values() if SEED is not None else [k for k in E_ if isinstance(k,int) and k not in set(K.values())])}
TODO={t for t in TODO if t in E_ and not isinstance(E_[t],str)}
LN={}
def named(t,u):
    r=R[t]['name'] if SEED is None else ''
    if r.startswith('pc_') or not r: 
        a,b=(om(t),um(u)) if SEED is None else (None,None)
        return not a or not b or a==b or a not in FAMS or b not in FAMS
    if u not in LN: LN[u]=loose(und(u))
    return loose(r)==LN[u] if '<' in r else True
FAMS=set()
_eh={x for l in EH.values() for x in l}; _nc={x for v in sizes for x in _oc(v)} if len(sizes)<200000 else set()
EHO=_eh-_nc; print('only from clean-up',len(EHO),'of them open',len(EHO&TODO))
def closure(n,O):
    seen=[]; S=set(); st=[iter(G[n][0])]
    while st:
        c=next(st[-1],None)
        if c is None: st.pop(); continue
        if c in S or c not in G: continue
        S.add(c)
        if c in K:
            if K[c] in O: continue
        else: seen.append(c)
        if len(st)<14 and len(S)<4000: st.append(iter(G[c][0]))
    return seen
NEW={}; HOW={}
PX='??1?$_STLP_alloc_proxy@'; CD=re.compile(r'\?\?(1\?\$(vector|_Vector_base|_Rb_tree|_Rb_tree_base|map|set|multimap|multiset|list|_List_base)|0\?\$(_Vector_base|_Rb_tree_base))@')
EMPTY=None
def role(n,v,t,c):
    # an empty clean-up function: the allocator member of a container, or a temporary allocator
    if E_[t][3]!="(('end', 0),)": return c
    if CD.match(n): return {u for u in c if u.startswith(PX)}
    if MAPC.match(n):
        l=[x for x in EH.get(v,()) if x in E_ and not isinstance(E_[x],str) and E_[x][3]=="(('end', 0),)"]
        if len(l)==2:
            if t==l[1]: return {u for u in c if u.startswith(PX)}
            d={'??1'+u[3:] for u in G[n][0] if u.startswith('??0?$allocator@')}; d={u[:u.index('QAE@')]+'QAE@XZ' for u in d}
            return {u for u in c if u in d}
    return c
BASE=re.compile(r'\?\?[01]\?\$(_Vector_base|_Rb_tree_base|_List_base|_Deque_base)@'); MAPC=re.compile(r'\?\?0\?\$(map|set|multimap|multiset)@')
for rnd in range(10):
    own=set(K.values()); C={}; al2=collections.defaultdict(list)
    for n,v in list(K.items()):
        if n not in G: continue
        O=oc(v); T=[t for t in O if t in TODO and t not in own]
        if not T: continue
        by=collections.defaultdict(set)
        for u in closure(n,set(O)):
            e=E_.get(u)
            if e and not isinstance(e,str): by[e[0]].add(u)
        if any(t in EHO for t in T):
            be=collections.defaultdict(set)
            for u in closure(n,()):
                e=E_.get(u)
                if u.startswith('??1') and e and not isinstance(e,str): be[e[0]].add(u)
        for t in T:
            if t in EHO: c=role(n,v,t,{u for u in be.get(E_[t][0],()) if named(t,u)})
            else: c={u for u in by.get(E_[t][0],()) if named(t,u) and (t not in EHO or u.startswith('??1'))}
            al2[t].append(n)
            if t in C: C[t][0]&=c; C[t][1]+=1; C[t][2]|=c
            else: C[t]=[set(c),1,set(c)]
    ORD=collections.defaultdict(collections.Counter)
    for n,v in list(K.items()):
        if n not in G: continue
        O=oc(v); T=[t for t in O if t in TODO and t not in own]
        if not T: continue
        ts=collections.defaultdict(list)
        for t in T: ts[E_[t][0]].append(t)
        us=collections.defaultdict(list)
        for u in closure(n,set(O)):
            e=E_.get(u)
            if e and not isinstance(e,str) and e[0] in ts and (u.startswith('??1') or not all(t in EHO for t in ts[e[0]])) and not (E_[ts[e[0]][0]][3]=="(('end', 0),)" and all(t in EHO for t in ts[e[0]])): us[e[0]].append(u)
        for e,l in ts.items():
            if len(l)==len(us[e])>1:
                for t,u in zip(l,us[e]): ORD[t][u]+=1
    new={}
    for t,(c,k,al) in C.items():
        how='all'
        if len(c)>1:
            x={u for u in c if E_[u][1]==E_[t][1]}
            if len(x)==1: c=x; how='eax'
        if len(c)>1 and t in ORD:
            x=[u for u in ORD[t] if u in c]
            if len(x)==1 and len(ORD[t])==1: c=set(x); how='order'
        if len(c)==2 and t in EHO:                    # member of the container or temporary allocator
            q={u.split('@')[0]:u for u in c}
            if set(q)=={'??1?$_STLP_alloc_proxy','??1?$allocator'}:
                w={'p' if any(BASE.match(n) for n in al2[t]) else 'a' if all(MAPC.match(n) for n in al2[t]) else '-'}
                if w=={'p'}: c={q['??1?$_STLP_alloc_proxy']}; how='member'
                elif w=={'a'} and len(al2[t])==1 and EH.get(K[al2[t][0]],[0])[0]==t: c={q['??1?$allocator']}; how='temporary'
        if len(c)==1: new.setdefault(next(iter(c)),[]).append((t,k,how))
    acc={u:x[0] for u,x in new.items() if len(x)==1}
    print('round',rnd,'targets',len(C),'none',sum(not c for c,_,_ in C.values()),'several',sum(len(c)>1 for c,_,_ in C.values()),'accepted',len(acc),'shared',sum(len(x)>1 for x in new.values()))
    if not acc: break
    for u,(t,k,how) in acc.items(): NEW[u]=(t,k,how); K[u]=t
if SEED is not None:
    c=collections.Counter()
    def z(t): return 'tiny' if E_[t][2]<40 else 'small' if E_[t][2]<160 else 'big'
    for u,(t,k,how) in NEW.items():
        tr=next((n for n,v in hid.items() if v==t),None); c[z(t),how,min(k,3),'right' if tr==u else 'wrong']+=1
        if tr!=u and c['n']<16: c['n']+=1; print('%X %d %s %s\n    ours %s\n    true %s'%(t,k,how,E_[t][3][:90],und(u)[:130],und(tr or '')[:130]))
    for k,n in sorted(c.items(),key=str): print(k,n)
else:
    pickle.dump(NEW,open('build/efnew.pkl','wb')); print(len(NEW),collections.Counter(re.sub('_?[0-9A-F]{8}$','',R[t]['name'])[:36] if R[t]['name'].startswith('pc_') else 'typed' for t,k,h in NEW.values()).most_common(40))
if SEED is None:
    x=collections.Counter(); ex=collections.defaultdict(list); nm=lambda t: re.sub('_?[0-9A-F]{8}$','',R[t]['name'])[:34] if R[t]['name'].startswith('pc_') else 'typed'
    call=collections.defaultdict(list)
    for n,v in K.items():
        if n in G:
            for t in oc(v):
                if t in C: call[t].append(n)
    for t,(c,k,al) in C.items():
        if t in {y[0] for y in NEW.values()}: continue
        w='several' if len(c)>1 else 'none, some callers fit' if al else 'none'
        x[w,nm(t)]+=1; ex[w,nm(t)].append((t,sorted(c)[:4],call[t][:2]))
    pickle.dump((dict(ex)),open('build/efrest.pkl','wb'))
    for k,n in x.most_common(26):
        print(n,k)
        for t,c,cl in random.Random(1).sample(ex[k],min(2,len(ex[k]))): print('     %X callers %s | cand %s | %s'%(t,[und(z)[:70] for z in cl],[und(z)[:80] for z in c[:3]],E_[t][3][:200]))
