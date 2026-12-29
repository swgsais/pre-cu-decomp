# match by effect and callers. usage: match.py [seed]   with a seed: hide a tenth of the known pairs and count
import sys,pickle,collections,re,random
import os
SEED=int(sys.argv[1]) if len(sys.argv)>1 else None
src=open('tools/python/effectmatch/family_match.py').read(); src=src[src.index('sys.argv='):src.index('def lim(n)')]
a=src.index('HOLD=len'); b=src.index("sys.path.insert(0,'tools/python/effectmatch')"); src=src[:a]+"K={n:v for n,v in P.items() if v in sizes and n not in BAD}\n"+src[b:]
sys.argv=['x']; exec(src)
EH=pickle.load(open('build/ehcalls.pkl','rb'))
_oc=oc
DL=re.compile(r'deleting_destructor$|^pc_misc_scalar_deleting')
_o2={}
def oc(v):
    if v not in _o2:
        l=(list(_oc(v)) if v in sizes else [])+[x for x in EH.get(v,[]) if x in sizes]
        # p->~T() goes through the scalar deleting destructor with flag 0 in the target; ours calls ~T itself
        if not DL.search(R[v]['name']) if v in R else True:
            l=[y for x in l for y in ([x]+list(_oc(x)) if x in R and DL.search(R[x]['name']) else [x])]
        _o2[v]=list(dict.fromkeys(l))
    return _o2[v]
if os.path.exists('build/occache.pkl'): _oC=pickle.load(open('build/occache.pkl','rb'))
else:
    _oC={v:_oc(v) for v in sizes if v in R and R[v]['name']}; pickle.dump(_oC,open('build/occache.pkl','wb'))
_oc0=_oc
def _oc(v): return _oC[v] if v in _oC else _oc0(v)
GD=pickle.load(open('build/obd.pkl','rb'))
for n_,g_ in list(G.items()):
    if n_ in GD: G[n_]=(list(dict.fromkeys(list(GD[n_][0])+list(g_[0]))),)+tuple(g_[1:])
for n_,l_ in pickle.load(open('build/obdeh.pkl','rb')).items():
    if n_ in G: g_=G[n_]; G[n_]=(list(dict.fromkeys(list(g_[0])+l_)),)+tuple(g_[1:])
E_=pickle.load(open('build/effects.pkl','rb')); hid={}
import os
if SEED is None and os.path.exists('build/possum.pkl'):
    for v_,n_ in pickle.load(open('build/possum.pkl','rb')).items():
        if n_ not in K and v_ not in set(): K[n_]=v_
if SEED is not None:
    random.seed(SEED); q=[n for n,v in K.items() if n[1]!=':' and n in E_ and not isinstance(E_[n],str)]; hid={n:K.pop(n) for n in random.sample(q,len(q)//10)}
_kv=set(K.values()); TODO={int(v) for v in (hid.values() if SEED is not None else [k for k in E_ if isinstance(k,int) and k not in _kv])}
TODO={t for t in TODO if t in E_ and not isinstance(E_[t],str)}
LN=pickle.load(open('build/loose.pkl','rb')) if __import__('os').path.exists('build/loose.pkl') else {}; MN={}
REJ={(int(l.split()[0],16),l.split()[1]) for l in open('data/recomp/effect_reject.txt') if l.strip()}
G1=pickle.load(open('build/ob0.pkl','rb')); G1=G1 if isinstance(G1,dict) else G1[0]
def osize(t):
    if SEED is not None: return None
    r=R[t]['name']; m=re.match(r'pc_stl_(?:allocator|vector_base|vector|rbtree|deallocate)(\d+)_',r); return int(m[1]) if m else None
SZC={}
def usize(u):
    # element size that a deallocating function of ours uses, None when it is not plain
    if u not in SZC:
        z=set(); st=[u]; seen=set()
        for _ in range(4):
            nx=[]
            for x in st:
                if x in seen or x not in G1: continue
                seen.add(x)
                if '_node_alloc' in x: continue
                z|={v for v in G1[x][2]}; nx+=G1[x][0]
            if z: break
            st=nx
        z={1<<-v if v<0 else v for v in z}; SZC[u]=next(iter(z)) if len(z)==1 else None
    return SZC[u]
def sized(t,u):
    a=osize(t)
    if a is None: return True
    b=usize(u); return b is None or a==b
RC={}
def reach(n):
    if n not in RC:
        RC[n]=[u for u in closure(n,(),{}) if E_.get(u) and not isinstance(E_[u],str)]
    return [u for u in RC[n] if u not in K]
DD=re.compile(r"`(scalar|vector) deleting destructor'")
def undd(u): return DD.sub('deleting_destructor',und(u))
def fam(n):
    if re.match('pc_misc_scalar_deleting',n): return 'deleting_destructor'
    m=member(DD.sub('deleting_destructor',n)) if n.startswith('_STL::') else None
    if m: m=ALIAS.get(m,m); return 'deleting_destructor' if m.endswith('deleting_destructor') else m
    return family(n) if n.startswith('pc_stl_') else None
def retok(t,u):
    # a function that writes nothing and calls nothing is known by its return value alone; also for a void
    # one: 'xor eax, eax; ret' is never compiled from an empty destructor
    a,b=E_[t],E_[u]
    return a[1]==b[1] or "('st'" in a[3] or "'call'" in a[3]
import bisect
_OB=pickle.load(open('build/obsy.pkl','rb')); _OBS={k[k.index('/src/')+1:] if '/src/' in k and not k.startswith('src/') else k:frozenset(l) for k,l in _OB.items()}
_rg=sorted((x[1],k) for k,x in pickle.load(open('build/y34.pkl','rb'))[1].items()); _ra=[x[0] for x in _rg]
def objset(t):
    # the functions that our object of the same source file holds
    k=bisect.bisect_right(_ra,t)-1; return _OBS.get(_rg[k][1]) if k>=0 else None
import importlib.util as _iu
_sp=_iu.spec_from_file_location('dsc','tools/python/dealloc_size_check.py'); dsc=_iu.module_from_spec(_sp); _sp.loader.exec_module(dsc)
DU={}; DT={}
def dealloc_ok(t,u):
    # element size read from both bodies; a proxy hands over to the allocator that it calls
    if u not in DU:
        w=next((x for x in G1.get(u,((),))[0] if x.startswith('?deallocate@?$allocator@')),u) if u.startswith('?deallocate@?$_STLP') else u
        DU[u]=dsc.size(dsc.ob[w][0][:80]) if w in dsc.ob else None
    if t not in DT: DT[t]=dsc.size(dsc.im[t-0x400000:t-0x400000+80],t)
    return DU[u] is None or DT[t] is None or DU[u]==DT[t]
def named(t,u):
    if (t,u) in REJ: return False
    if u.startswith('?deallocate@') and not dealloc_ok(t,u): return False
    o=objset(t)
    if o is not None and u not in o: return False
    if not retok(t,u): return False
    if SEED is not None: return True
    if not sized(t,u): return False
    r=R[t]['name']; a=fam(r)
    if u not in MN: MN[u]=fam(undd(u)) or 'other:'+undd(u)[:200]
    b=MN[u]
    if a is None: return True if r.startswith('pc_') else loose(r)==loose(undd(u)) or '<' not in r and R[t]['area']!='stl'
    return a==b or a not in FAMS and r.startswith('pc_')
def exact(t,c):
    r=R[t]['name']
    if len(c)<2 or r.startswith('pc_') or SEED is not None: return c
    l=loose(r); x={u for u in c if LN.setdefault(u,loose(undd(u)))==l}
    return x if len(x)==1 else c
FAMS=set()
_eh={x for l in EH.values() for x in l}; _nc={x for v in sizes for x in _oc(v)} if len(sizes)<200000 else set()
EHO=_eh-_nc; print('only from clean-up',len(EHO),'of them open',len(EHO&TODO))
def closure(n,O,K=K):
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
    if CD.match(n) or n.startswith(('??1','??_G')): return {u for u in c if u.startswith(PX)}
    if MAPC.match(n):
        l=[x for x in EH.get(v,()) if x in E_ and not isinstance(E_[x],str) and E_[x][3]=="(('end', 0),)"]
        if len(l)==2:
            if t==l[1]: return {u for u in c if u.startswith(PX)}
            d={'??1'+u[3:] for u in G[n][0] if u.startswith('??0?$allocator@')}; d={u[:u.index('QAE@')]+'QAE@XZ' for u in d}
            return {u for u in c if u in d}
    return c
BASE=re.compile(r'\?\?[01]\?\$(_Vector_base|_Rb_tree_base|_List_base|_Deque_base)@'); MAPC=re.compile(r'\?\?0\?\$(map|set|multimap|multiset)@')
for rnd in range(10):
    VO={}; own=set(K.values()); C={}; al2=collections.defaultdict(list)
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
            for u in reach(n):
                e=E_.get(u)
                if u.startswith('??1') and e and not isinstance(e,str): be[e[0]].add(u)
        for t in T:
            if t in EHO: c=role(n,v,t,{u for u in be.get(E_[t][0],()) if named(t,u)})
            elif osize(t) or not any(named(t,u) for u in by.get(E_[t][0],())): c={u for u in reach(n) if E_[u][0]==E_[t][0] and named(t,u)}
            else: c={u for u in by.get(E_[t][0],()) if named(t,u) and (t not in EHO or u.startswith('??1'))}
            al2[t].append(n)
            if t in C: C[t][0]&=c; C[t][1]+=1; C[t][2]|=c
            else: C[t]=[set(c),1,set(c)]
            if c: VO[t]=VO[t]&c if t in VO else set(c)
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
    ME=collections.Counter(u for t in C for u in (C[t][0] or VO.get(t,())))
    for t,(c,k,al) in C.items():
        how='all'
        if not c and VO.get(t): c=VO[t]; how='most'
        if len(c)>1:
            x=[u for u in c if ME[u]==1]
            if len(x)==1 and all(ME[u]>=4 for u in c if u!=x[0]): c={x[0]}; how='only here'
            y=[u for u in c if ME[u]<=3]
            if 0<len(y)<len(c) and all(ME[u]>=20 for u in c if u not in y): c=set(y); how='only here'
        if len(c)==2 and SEED is None:
            a,b=sorted(c,key=lambda u:('?$_Rb_tree@' not in u[:24],u))
            ma,mb=a[1:].split('@')[0],b[1:].split('@')[0]
            if ma==mb and a.split('@')[1:2]==['?$_Rb_tree'] and b.split('@')[1:2][0] in('?$set','?$map','?$multimap','?$multiset'): c={a}; how='tree member'
            elif all(u.startswith('??1?$allocator@') for u in c):
                z=[u for u in c if u.startswith('??1?$allocator@U?$_Rb_tree_node@')]
                if len(z)==1: c=c-set(z); how='temporary'
        c0=c; c=exact(t,c)
        if len(c)<len(c0): how='name'
        if len(c)>1:
            x={u for u in c if E_[u][1]==E_[t][1]}
            if len(x)==1: c=x; how='eax'
        if len(c)>1:                                  # a wrapper and the function it wraps: the original has one of them
            x=[u for u in c if not any(w!=u and w in c for w in G[u][0])]
            if len(x)==1 and ME[x[0]]==1: c={x[0]}; how='wrapped'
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
TRIAL={}
if SEED is None:                                     # by name alone: same effect, or left to the side-by-side test
    own=set(K.values()); L=collections.defaultdict(list); T=collections.defaultdict(list)
    for u in E_:
        if isinstance(u,str) and u not in K and '_STL' in u and u in G: L[LN.setdefault(u,loose(undd(u)))].append(u)
    for t,r in R.items():
        if t in sizes and t not in own and r['status']!='reconstructed' and r['name'].startswith('_STL::'): T[loose(r['name'])].append(t)
    for n,ts in T.items():
        us=L.get(n,[])
        for t in ts:
            e=E_.get(t); d=e is not None and not isinstance(e,str)
            eq=[u for u in us if d and not isinstance(E_[u],str) and E_[u][0]==e[0]]
            if len(eq)==1 and sum(1 for x in ts if not isinstance(E_.get(x,''),str) and E_[x][0]==e[0])==1: NEW[eq[0]]=(t,0,'byname')
            elif len(us)==1 and len(ts)==1: TRIAL[us[0]]=(t,0,'trial')
    for u in list(TRIAL):
        if u in NEW: del TRIAL[u]
    print('by name',sum(h=='byname' for _,_,h in NEW.values()),'trial',len(TRIAL)); pickle.dump(TRIAL,open('build/eftrial.pkl','wb'))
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
    pickle.dump(LN,open('build/loose.pkl','wb'))
    done={y[0] for y in NEW.values()}
    for t,(c,k,al) in C.items():
        if t in done: continue
        w='several' if len(c)>1 else 'none, some callers fit' if al else 'none'
        x[w,nm(t)]+=1; ex[w,nm(t)].append((t,sorted(c)[:4],call[t][:2]))
    pickle.dump((dict(ex)),open('build/efrest.pkl','wb'))
    for k,n in x.most_common(26):
        print(n,k)
        for t,c,cl in random.Random(1).sample(ex[k],min(2,len(ex[k]))): print('     %X callers %s | cand %s | %s'%(t,[und(z)[:70] for z in cl],[und(z)[:80] for z in c[:3]],E_[t][3][:200]))
