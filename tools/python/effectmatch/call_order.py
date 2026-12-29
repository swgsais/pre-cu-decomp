# usage: call_order.py [effect]   (after call_env.py)
# matches by the order of calls. in a matched caller, the calls of one kind (same member name) are listed in order
# on both sides, ours with everything expanded that the original has no call for. equal count: position gives the pair.
import os,pickle,sys,re,collections
sys.path.insert(0,'tools/python')
from gen_hooks import undecorate,plain_ctor
K,KA,G,OC,R=pickle.load(open('build/callenv.pkl','rb'))
K={**KA,**K}
_u=[l.rstrip('\n').split('\t') for l in open('data/recomp/uninlined_pairs.tsv').readlines()[1:]]; _n={int(x[0],16):x[1] for x in _u}
K={u:v for u,v in K.items() if v not in _n or _n[v]==u}; K.update({u:v for v,u in _n.items()})
V=collections.defaultdict(set)
for u,v in K.items(): V[v].add(u)
FU,FR=pickle.load(open('build/callenv_kinds.pkl','rb')); fu=FU.get
import pefile
_im=pefile.PE(os.environ['SWG_EXE'],fast_load=True).get_memory_mapped_image()
def frame(v): return bytes(_im[v-0x400000:v-0x400000+5])==b'\x55\x8b\xec\x6a\xff'
DD=re.compile(r"`(scalar|vector) deleting destructor'")
def undd(u): return DD.sub('deleting_destructor',undecorate(u))
FO={}
def fo(v):
    if v not in FO:
        us=V.get(v); f=fu(next(iter(us))) if us else None
        if f is None:
            f=FR.get(v)
            if f and '_clear' in R[v][0] and R[v][0].startswith('pc_stl_rbtree') and frame(v): f='_Rb_tree::~_Rb_tree'
        FO[v]=f
    return FO[v]
if 'effect' in sys.argv:                # kind = same computed effect in place of same member name
    E=pickle.load(open('build/effects.pkl','rb'))
    def ek(x):
        e=E.get(x)
        return None if e is None or isinstance(e,str) else e[0]
    fu=fo=ek
def expand(n,O):
    # our calls in order; a call the original also makes (known pair) or of a wanted kind is kept, others are opened
    out=[]; S=set()
    def go(x,d):
        for c in G.get(x,()):
            if c in S: continue
            S.add(c)
            f=fu(c)
            if f: out.append((f,c))
            if c in K and K[c] in O: continue
            if d<7 and len(S)<4000: go(c,d+1)
    go(n,0); return out
# a tree function with an exception frame is the destructor, never clear()
def no(t,u): return u.startswith('?clear@?$_Rb_tree@') and frame(t)
votes=collections.defaultdict(collections.Counter); used=0
for n,v in K.items():
    if n not in G or v not in OC: continue
    A=collections.defaultdict(list); O=set(OC[v])
    for t in OC[v]:
        f=fo(t)
        if f: A[f].append(t)
    if not A: continue
    B=collections.defaultdict(list)
    for f,c in expand(n,O): B[f].append(c)
    for f,l in A.items():
        m=B.get(f,[])
        if len(m)!=len(l): continue
        ok=[K.get(u)==t if (t in V or u in K) else None for t,u in zip(l,m)]
        for i,(t,u) in enumerate(zip(l,m)):
            if no(t,u): continue
            rest=ok[:i]+ok[i+1:]
            if False in rest: votes[t][u,'weak']+=1
            else: votes[t][u,'good']+=1
pickle.dump({t:dict(c) for t,c in votes.items()},open('build/order_e.pkl' if 'effect' in sys.argv else 'build/order.pkl','wb'))
r=collections.Counter(); bad=[]
for t,c in votes.items():
    g={u:k for (u,q),k in c.items() if q=='good'}
    if not g: r['weak only']+=1; continue
    if len(g)>1: r['split',t in V]+=1; continue
    u=next(iter(g))
    if t in V: 
        x=u in V[t]; r['known',x]+=1
        if not x: bad.append((g[u],t,u))
    else: r['open: taken' if u in K else 'open: free']+=1
print(r)
for k,t,u in sorted(bad,key=lambda x:-x[0])[:25]: print(k,'%X'%t,'now',undd(next(iter(V[t])))[:110],'| order says',undd(u)[:110],'| which is',('%X'%K[u]) if u in K else 'free')
