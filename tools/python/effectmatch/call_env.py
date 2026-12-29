# matched pairs, ordered call lists of both sides and the member name of every function, saved for call_order.py (about 11 minutes)
import sys
sys.argv=['x']; s=open('tools/python/effectmatch/loop_candidates.py').read(); s=s[:s.index("print('env ready'")]; exec(s)
import pickle,time
P={l.split()[0]:l.split()[1] for l in open('build/hooks/pairs.txt')}
KA={u:int(v,16) for v,u in P.items()}
OC={v:oc(v) for v in set(KA.values())|set(K.values())}
OC={v:l for v,l in OC.items() if l}
pickle.dump((K,KA,{n:g[0] for n,g in G.items()},OC,{v:(r['name'],r['status']) for v,r in R.items()}),open('build/callenv.pkl','wb')); pickle.dump(({u:fam(undd(u)) for u in G},{v:fam(r['name']) for v,r in R.items()}),open('build/callenv_kinds.pkl','wb'))
print(len(K),len(KA),len(OC),flush=True)
