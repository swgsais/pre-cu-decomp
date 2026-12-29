# candidates for library functions that the symbolic comparison cannot decide (loops, stack pops): callers + member name;
# the side-by-side run decides afterwards. usage: loop_candidates.py [seed]
import os,sys,re,pickle,collections,random
seed=int(sys.argv[1]) if len(sys.argv)>1 else None
sys.argv=['x']; s=open('tools/python/effectmatch/match.py').read(); s=s[:s.index("NEW={}; HOW={}")]; exec(s)
print('env ready',flush=True)
import pefile
_im=pefile.PE(os.environ['SWG_EXE'],fast_load=True).get_memory_mapped_image()
def frame(v): return bytes(_im[v-0x400000:v-0x400000+5])==b'\x55\x8b\xec\x6a\xff'      # push ebp; mov ebp, esp; push -1
def und1(t): e=E_.get(t); return e is None or isinstance(e,str)
P={l.split()[0]:l.split()[1] for l in open('build/hooks/pairs.txt')}; used=set(P.values())
TG={}
for v,r in R.items():
    if r['status']=='named' and und1(v) and (r['name'].startswith('_STL::') or r['name'].startswith('pc_stl_')):
        f=fam(r['name']); 
        if f and r['name'].startswith('pc_stl_rbtree') and '_clear' in r['name'] and frame(v): f='_Rb_tree::~_Rb_tree'
        if f: TG[v]=f
truth={}
if seed is not None:
    # hidden known pairs of the same kind
    L=[(n,v) for n,v in K.items() if v in R and und1(v) and fam(undd(n)) and R[v]['name'].startswith('_STL::')]
    random.seed(seed); H=random.sample(L,min(500,len(L)//5)); truth={v:n for n,v in H}; TG={v:fam(undd(n)) for n,v in H}
    for n,v in H: K.pop(n)
hid=set(truth.values())
print('targets',len(TG),collections.Counter(TG.values()).most_common(12),flush=True)
FU={}
def fu(u):
    if u not in FU: FU[u]=fam(undd(u))
    return FU[u]
RC2={}; callers=collections.defaultdict(list)
for n,v in K.items():
    if n in G:
        for t in set(oc(v))|set(EH.get(v,())):
            if t in TG: callers[t].append(n)
need={n for l in callers.values() for n in l}; kk=K.copy(); K.clear()
for n in need: RC2[n]={u for u in closure(n,()) if fu(u) is not None}
K.update(kk); print('with callers',len(callers),flush=True)
C={}
for t,l in callers.items():
    c=None
    for n in l:
        x={u for u in RC2[n] if fu(u)==TG[t] and u not in K and (u not in used or u in hid) and (t,u) not in REJ}
        c=x if c is None else c&x
    nm=R[t]['name']
    if seed is None and nm.startswith('_STL::') and '<' in nm and len(c)>1:
        lo=loose(nm); y={u for u in c if LN.setdefault(u,loose(undd(u)))==lo}
        if y: c=y
    C[t]=(c,len(l))
print('candidates per target',sorted(collections.Counter(min(len(c),9) for c,_ in C.values()).items()))
if seed is not None:
    pickle.dump((C,truth),open('build/efloop_s.pkl','wb'))
    print('one candidate: right',sum(len(c)==1 and truth[t] in c for t,(c,_) in C.items()),'wrong',sum(len(c)==1 and truth[t] not in c for t,(c,_) in C.items()),'| several: contains the right one',sum(len(c)>1 and truth[t] in c for t,(c,_) in C.items()),'missing',sum(len(c)>1 and truth[t] not in c for t,(c,_) in C.items()))
else: pickle.dump(C,open('build/efloop.pkl','wb')); print('distinct symbols',len({u for c,_ in C.values() if len(c)<=8 for u in c}))
z=[t for t,(c,_) in C.items() if not c]; print('none',len(z),collections.Counter(TG[t] for t in z).most_common(14))
random.seed(3)
for t in random.sample(z,min(12,len(z))): print('%X'%t,TG[t],R[t]['name'][:90],'| callers',[undd(n)[:90] for n in callers[t][:2]])
