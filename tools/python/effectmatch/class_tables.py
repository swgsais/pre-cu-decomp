# usage: class_tables.py   -> build/class_tables.pkl
# open functions that sit in a table with run-time type data: class, slot
import os,struct,csv,re,collections,bisect,pickle
d=open(os.environ['SWG_EXE'],'rb').read()
pe=struct.unpack_from('<I',d,60)[0]; ns=struct.unpack_from('<H',d,pe+6)[0]; so=pe+24+struct.unpack_from('<H',d,pe+20)[0]
S=[(s[2]+0x400000,s[1],s[4],s[3]) for s in (struct.unpack_from('<8sIIII',d,so+40*i) for i in range(ns))]
def off(v):
    for a,vs,r,rs in S:
        if a<=v<a+rs: return r+v-a
def dw(v):
    o=off(v); return struct.unpack_from('<I',d,o)[0] if o is not None and o+4<=len(d) else None
F=list(csv.DictReader(open('symbols/functions.csv',encoding='utf-8'))); nm={int(r['va'],16):r for r in F}; OP={v for v,r in nm.items() if r['status']=='named'}
rd=[s for s in S if s[0]==0x15DC000][0]
W=struct.unpack_from('<%dI'%(rd[3]//4),d,rd[2])
def tdn(col):
    if dw(col)!=0: return None
    t=dw(col+12)
    if not t or off(t) is None: return None
    o=off(t)+8; e=d.find(b'\0',o,o+900); s=d[o:e]
    return (s.decode('latin1'),dw(col+4)) if s.startswith(b'.?A') else None
hits=collections.defaultdict(list)
for i,w in enumerate(W):
    if w in OP:
        j=i
        while j>0 and W[j-1] in nm: j-=1
        n=tdn(W[j-1]) if off(W[j-1]) else None
        # a table without type data before it: step back over functions only
        hits[w].append((n,i-j,rd[0]+4*j))
c=collections.Counter(bool([1 for h in l if h[0]]) for l in hits.values()); print('open in .rdata',len(hits),c)
for w,l in sorted(hits.items()):
    a=[h for h in l if h[0]]
    print('%X %s | %s'%(w,nm[w]['name'][:44],[(h[0][0][:80],h[0][1],h[1]) if h[0] else ('-',h[1],'%X'%h[2]) for h in (a or l)][:2]),len(l))
pickle.dump(dict(hits),open('build/class_tables.pkl','wb'))
