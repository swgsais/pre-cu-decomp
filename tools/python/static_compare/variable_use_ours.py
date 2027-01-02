# variables our live functions touch and the originals of the same functions never do (f496.pkl); per variable
import pickle,collections,re
R=pickle.load(open('build/variable_use.pkl','rb')); live={l.strip().upper() for l in open('build/_livel.txt')}; N={}
for p in ('data/recomp/global_map.tsv','data/recomp/global_manual.tsv'):
    for l in open(p):
        q=l.rstrip('\n').split('\t')
        if len(q)>2 and q[1].startswith('0x'): N[int(q[1],16)]=(q[0],q[-1])
import bisect
S=sorted((int(v,16),int(s,16)) for a,s,v in (l.split() for l in open('build/hooks/bind.txt'))); SA=[x[0] for x in S]
def var(a):
    i=bisect.bisect_right(SA,a)-1
    return S[i][0] if i>=0 and a<S[i][0]+max(S[i][1],1) else a
U=collections.defaultdict(lambda:[set(),set(),set()])
for v,o,c in R:
    if '%08X'%v not in live: continue
    so={r[0] for r in o}; sv={var(a) for a in so}; sc={r[0] for r in c}
    for a in {var(x) for x in sc}:
        U[a][1 if a in sv else 0].add(v)
    for a in sv-{var(x) for x in sc}: U[a][2].add(v)
n=0
for a,(no,yes,mis) in sorted(U.items()):
    if no and not yes and a in N:
        n+=1; print('%08X ours %d [%s] orig-only %d [%s] %s | %s'%(a,len(no),' '.join('%X'%x for x in sorted(no)[:4]),len(mis),' '.join('%X'%x for x in sorted(mis)[:3]),re.sub(r'@\?A0x\w+','@?A',N[a][0])[:70],N[a][1][:70]))
print(n)
