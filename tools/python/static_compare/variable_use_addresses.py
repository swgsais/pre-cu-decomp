# exact addresses: in live functions, addresses only the copy uses next to one only the original uses (within 16 bytes), per address
import os
import pickle,collections,re
exec(open(os.path.join(os.path.dirname(os.path.abspath(__file__)),'variable_use_ours.py')).read().split("U=collections")[0])
H=collections.defaultdict(list); T=collections.Counter()
for v,o,c in R:
    if '%08X'%v not in live: continue
    so={r[0] for r in o}; sc={r[0] for r in c}
    for a in so&sc: T[a]+=1
    for a in sc-so:
        near=[b for b in so-sc if abs(a-b)<=16]
        if near: H[a].append((v,near))
n=0
for a,L in sorted(H.items()):
    b=var(a); q=N.get(b,('?','?')); n+=1
    print('%08X +%X agree %d, other %d: %s | %s | %s'%(a,a-b,T[a],len(L),' '.join('%X:%s'%(v,','.join('%X'%x for x in near[:3])) for v,near in L[:4]),re.sub(r'@\?A0x\w+','@?A',q[0])[:60],q[1][:60]))
print(n)
