# match originals with the uninlined build: intersection over the callers
import os
import sys,pickle,collections,re,csv,random
sys.argv=['x',os.environ['SWG_EXE'],'build/recomp_stl/Release/swgclient_recomp.lib','build/_x.tsv']+sys.argv[1:]
s=open('tools/python/hook_stl_pairs.py').read().replace("sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))","sys.path.insert(0,'tools/python')")
a=s.index("LC = {}; CODE = {}"); b=s.index("UM = {}"); s=s[:a]+s[b:s.index("def fits(n, v)")]
s=s.replace("ROLE = [","ROLE = [(r'vector_base\\d*_dtor','vecdtor'),(r'rbtree\\d*_clear','_Rb_tree::clear'),(r'rbtree\\d*_begin','begin'),(r'rbtree_empty_initialize|rbtree_init_empty','_Rb_tree::_M_empty_initialize'),(r'rbtree\\d*_base_ctor','_Rb_tree_base::_Rb_tree_base'),(r'rbtree\\d*_ctor','treector'),(r'allocator\\d+_deallocate','dealloc'),(r'pair_ptr_bool_ctor','pair::pair'),(r'construct','_Construct'),(r'vector_base_ctor','vecctor'),(r'vector\\d*_clear','vector::clear'),")
s=s.replace("def family(name):","""ALIAS.update({'vector::~vector':'vecdtor','_Vector_base::~_Vector_base':'vecdtor','allocator::deallocate':'dealloc','_STLP_alloc_proxy::deallocate':'dealloc','_Rb_tree::begin':'begin','map::begin':'begin','set::begin':'begin','map::clear':'_Rb_tree::clear','set::clear':'_Rb_tree::clear','_Rb_tree::_Rb_tree':'treector','map::map':'treector','set::set':'treector','_Vector_base::_Vector_base':'vecctor','vector::vector':'vecctor','map::erase':'_Rb_tree::erase','set::erase':'_Rb_tree::erase','_Rb_tree::_M_insert':'_Rb_tree::_M_insert','map::insert':'map::insert'})
def family(name):""",1)
exec(s)
G=pickle.load(open('build/ob0.pkl','rb'))
HOLD=len(sys.argv)>4
K={n:v for n,v in P.items() if v in sizes and n not in BAD}
hid={}
if HOLD:
    random.seed(int(sys.argv[4])); q=[n for n in K if '@_STL@@' in n and und(n).startswith('_STL::')]
    hid={n:K.pop(n) for n in random.sample(q,len(q)//10)}
sys.path.insert(0,'tools/python/effectmatch'); from container_anchors import anchors; AN=anchors(G); K.update(AN)
OF={}
def fo(v):
    if v not in OF: OF[v]=feat(obytes(v),v)
    return OF[v]
def lim(n): return n in G
nk={}
def ln(n):
    if n not in nk: nk[n]=loose(und(n))
    return nk[n]
def ok(t,u):
    ra,sa=fo(t); _,rb,sb,_=G[u]
    if ra and rb and tuple(sorted(ra))!=rb: return False
    r=R[t]['name']
    if '<' in r and not r.startswith('pc_') and loose(r)!=ln(u): return False
    m=re.match(r'pc_stl_[a-z_]*?(\d+)_',r)      # the role name gives the element or node size
    if m:
        z=int(m[1]); A={abs(x) for x in sb if x>0}; 
        if 'rbtree' in r and any(0x14<=x<=0x400 for x in A) and z not in A: return False
        if 'rbtree' not in r and z>8 and z&(z-1) and A-{0x80} and z not in A: return False
    return True
def closure(n,O,own):
    """functions of the caller that may be called directly: preorder, not below a callee that the original calls"""
    seen=[]; S=set(); st=[iter(G[n][0])]; d=0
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
NEW={}
for rnd in range(10):
    own={v for n,v in K.items() if n[1]!=':'}; C={}; 
    for n,v in list(K.items()):
        if n not in G: continue
        O=[t for t in oc(v)]
        T=[t for t in O if t not in own and t in sizes and om(t)]
        if not T: continue
        cl=closure(n,set(O),own); fam=collections.defaultdict(list)
        for u in cl:
            f=um(u)
            if f: fam[f].append(u)
        for t in T:
            c={u for u in fam.get(om(t),()) if ok(t,u)}
            if t in C: C[t][0]&=c; C[t][1]+=1
            else: C[t]=[c,1]
    new={}
    for t,(c,k) in C.items():
        if len(c)>1:      # wrappers with the same body: keep the outermost
            inner=set()
            for u in c:
                if G[u][3]<=16: inner|={x for x in G[u][0] if x in c}
            c=c-inner if c-inner else c
        if len(c)==1: new.setdefault(next(iter(c)),[]).append((t,k))
    acc={u:x[0] for u,x in new.items() if len(x)==1}
    print('round',rnd,'targets',len(C),'none',sum(not c for c,_ in C.values()),'accepted',len(acc),'shared',sum(len(x)>1 for x in new.values()))
    if not acc: break
    NEW.update(acc); K.update({u:t for u,(t,k) in acc.items()})
if HOLD:
    good=[n for n in NEW if n in hid and NEW[n][0]==hid[n]]; iv={v:n for n,v in hid.items()}
    bad=[n for n in NEW if NEW[n][0] in iv and iv[NEW[n][0]]!=n]
    print('hidden',len(hid),'right',len(good),'wrong',len(bad))
    for n in bad[:14]: print('%X'%NEW[n][0],NEW[n][1],ln(n)[:110],'##',ln(iv[NEW[n][0]])[:110])
else:
    pickle.dump(NEW,open('build/ob0new.pkl','wb')); print(len(NEW),collections.Counter(re.sub('_[0-9A-F]{8}$','',R[t]['name'])[:36] if R[t]['name'].startswith('pc_') else 'typed' for t,k in NEW.values()).most_common(50))
if not HOLD:
    SIB=collections.defaultdict(set)
    for n in G:
        if '@_STL@@' in n: SIB[und(n),G[n][1]].add(n)
    ov={u:t for u,(t,k) in NEW.items() if len(SIB[und(u),G[u][1]])>1}
    print('with overloads',len(ov),collections.Counter(um(u) for u in ov).most_common(40))
    pickle.dump({u:sorted(SIB[und(u),G[u][1]]) for u in ov},open('build/ob0ov.pkl','wb'))
    iv={v:n for n,v in K.items()}; v0=v1=0; ex=[]; BADT=set(); noc=0
    for u,(t,k) in NEW.items():
        O=oc(t); S=set(); st=[u]
        while st:
            c=st.pop()
            for x in (G[c][0] if c in G else ()):
                if x not in S and len(S)<3000: S.add(x); st.append(x)
        miss=[iv[o] for o in O if o in iv and iv[o] not in S]
        und_=[o for o in O if o not in iv]
        if not O: noc+=1
        # calls that ours cannot make, and a leaf original for a function that must call out
        if miss: v1+=1; BADT.add(t); ex.append((u,t,miss))
        else: v0+=1
    print('callees fit',v0,'do not',v1,'leaf originals',noc)
    c=collections.Counter((om(t),um(m[0]) or und(m[0])[:40]) for u,t,m in ex); print(c.most_common(30))
    pickle.dump((NEW,BADT),open('build/ob0new.pkl','wb'))
