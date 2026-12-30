# usage: cleanup_partners.py   (after cleanup_blocks.py)   -> build/cleanup_partners.pkl
# partner for each open empty function from the clean-up blocks that use it
import pickle,sys,re,csv
AR_=sys.argv[1:]; sys.argv=['x']
exec(open('tools/python/effectmatch/position.py').read())
s_=open('tools/python/effectmatch/match.py').read(); exec(s_[s_.index('def closure('):s_.index('NEW={}; HOW={}')])
sys.path.insert(0,'tools/python'); from gen_hooks import undecorate as U
Z=pickle.load(open('build/cleanup_blocks.pkl','rb')); NM={int(r['va'],16):r for r in csv.DictReader(open('symbols/functions.csv',encoding='utf-8'))}
A=dict(K)
for l in open('data/recomp/uninlined_pairs.tsv').read().split('\n')[1:]:
    if l: a_,b_=l.split('\t')[:2]; A[b_]=int(a_,16)
BY=collections.defaultdict(set)
for n,v in A.items(): BY[v].add(n)
CL={}
def reach(n):
    if n not in CL: CL[n]=set(closure(n,(),{}))
    return CL[n]
def kind(f):
    if 'add ecx, 8' in f or '[esi + 8]' in f: return 'V'      # third member of a vector base
    if re.search(r'lea ecx, \[ebp',f): return 'A?'
    return 'T'                                                  # the tree or list header itself
res={}; c=collections.Counter()
for v,L in Z.items():
    cand=None; ks=set(); used=0
    for a,o,f in L:
        k=kind(f); ks.add(k)
        ow=[n for n in BY.get(o,()) if n in G]
        if not ow: continue
        s=set()
        for n in ow: s|={x for x in reach(n) if x.startswith(('??1?$_STLP_alloc_proxy@','??1?$allocator@')) or (x.startswith('??1') and 'STL' not in x)}
        used+=1; cand=s if cand is None else cand&s
    cand=cand or set()
    P=lambda x:x.startswith('??1?$_STLP_alloc_proxy@'); Q=lambda x:x.startswith('??1?$allocator@')
    if 'V' in ks or 'T' in ks: cand={x for x in cand if P(x)}
    if 'V' in ks: cand={x for x in cand if '_Rb_tree_node' not in x and '_List_node' not in x}
    if 'T' in ks and 'V' not in ks: t={x for x in cand if '_node@' in x}; cand=t or cand
    if ks=={'A?'}: t={x for x in cand if Q(x)}; cand=t or cand
    free={x for x in cand if x not in A}
    res[v]=(free,cand,ks,used); c['one' if len(free)==1 else 'none' if not free else 'many']+=1
print(c)
for v,(f,cd,ks,u) in res.items(): print('%X'%v,''.join(sorted(ks)),'owners',u,'free',len(f),'all',len(cd),[(U(x) or x).replace('_STL::','')[:120] for x in sorted(f)][:4])
pickle.dump(res,open('build/cleanup_partners.pkl','wb'))
