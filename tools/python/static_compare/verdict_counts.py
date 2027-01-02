# verdict counts of test results, and exact differences beyond the tolerant run of the same mode: NAME[:TOLERANT]...
import os
import sys
exec(open(os.path.join(os.path.dirname(os.path.abspath(__file__)),'verdict_changes.py')).read().split("a,b=(L(")[0])
for a in sys.argv[1:]:
    n,_,t=a.partition(':'); A=L('build/dt/%s.tsv'%n); c={}
    for v in A: c[V(A[v])]=c.get(V(A[v]),0)+1
    print(n,c, 'beyond %s: %d'%(t,sum(V(A[v])=='diff' and V(L_[v] if v in L_ else None)!='diff' for L_ in [L('build/dt/%s.tsv'%t)] for v in A)) if t else '')
