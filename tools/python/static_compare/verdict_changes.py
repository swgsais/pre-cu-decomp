import sys,collections
K='va decided same memory pop one_faults eax_differs detail fillings active one_takes'.split()
def L(p): return {l.split('\t')[0]:dict(zip(K,l.rstrip('\n').split('\t'))) for l in open(p)}
def V(r): return None if r is None else ('same' if r['decided']!='0' and r['decided']==r['same'] else 'und' if r['decided']=='0' else 'diff')
a,b=(L('build/dt/%s.tsv'%x) for x in sys.argv[1:3])
c=collections.Counter(); rows=[]
for v in sorted(set(a)|set(b)):
    x,y=V(a.get(v)),V(b.get(v)); c[(x,y)]+=1
    if x!=y: rows.append((v,x,y,(b.get(v) or {}).get('detail','')[:70]))
print(dict(c)); N={l[2:10].upper():l[11:].strip() for l in open('build/hooks/pairs.txt')}
n=int(sys.argv[3]) if len(sys.argv)>3 else 40
for r in rows[:n]: print(*r,'|',N.get(r[0].upper().zfill(8),'')[:60])
