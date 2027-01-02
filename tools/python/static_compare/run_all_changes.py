# addresses whose rows are new (or gone) between two runs of chkall.py: TAG1 TAG2 [name...]
import sys,os,re
A,B=('build/chk/'+x for x in sys.argv[1:3]); W=sys.argv[3:]
def load(d,n):
    f=d+'/%s.txt'%n if os.path.exists(d+'/%s.txt'%n) else d+'/%s.out'%n
    R={}
    if not os.path.exists(f): return None
    for l in open(f,encoding='utf-8',errors='replace'):
        m=re.search(r'\b(?:0x)?(0?0?[0-9A-Fa-f]{6,8})\b',l[:60])
        if m: R.setdefault(m[1].upper().zfill(8),[]).append(l.rstrip())
    return R
for n in sorted({x.rsplit('.',1)[0] for x in os.listdir(B) if x.endswith('.out')}):
    if W and n not in W: continue
    a,b=load(A,n),load(B,n)
    if a is None or b is None: print(n,'missing'); continue
    new=[v for v in b if v not in a]; gone=[v for v in a if v not in b]
    print('## %s: %d -> %d functions, new %d, gone %d'%(n,len(a),len(b),len(new),len(gone)))
    if W or len(new)<=8:
        for v in new: print('\n'.join('  + '+l[:230] for l in b[v][:2]))
