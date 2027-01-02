# variables with a start-up routine of their own in the original that are NOT bound: compare the start value with the variable of the same name in the copy
import os
import sys,re,struct,collections
sys.argv=['x']; exec(open(os.path.join(os.path.dirname(os.path.abspath(__file__)),'start_texts.py')).read().split("n=0; bad=0;")[0])
bound=[]; 
for l in open('build/hooks/bind.txt'):
    a,s,v=(int(x,16) for x in l.split()); bound.append((v,s,a))
bound.sort(); BV=[b[0] for b in bound]; ours=set(a for v,s,a in bound)
def isb(v):
    i=bisect.bisect_right(BV,v)-1
    return i>=0 and v<bound[i][0]+max(bound[i][1],1)
S=collections.defaultdict(set)
for l in open('build/recomp_stl/Release/swgrecomp.map',encoding='latin1'):
    m=re.match(r'\s*([0-9a-f]{4}):[0-9a-f]{8}\s+(\?\S+)\s+([0-9a-f]{8})\s',l)
    if not m: continue
    q=re.match(r'\?([^?@]+@(?:(?:[^?@]+|\?A0x\w+)@)*)@[23]',m[2])
    if not q: continue
    k='::'.join(x for x in reversed(q[1].rstrip('@').split('@')) if not x.startswith('?A')); S[k].add(int(m[3],16)-0x10000000)
G=collections.defaultdict(list)
for l in open('build/gnames.tsv',encoding='utf-8'):
    a,b=l.rstrip('\n').split('\t')[:2]; G[b].append(int(a,16))
c0=collections.Counter(); out=[]
for k,A in sorted(G.items()):
    A.sort()
    if isb(A[0]): c0['bound']+=1; continue
    if k not in S: c0['no name in the copy']+=1; continue
    c0['compare']+=1; best=None
    for r in S[k]:
        x=o[A[0]-0x15DC000:A[0]-0x15DC000+(A[-1]-A[0]+4 if A[-1]-A[0]<64 else 4)]; y=c[r-0x1000:r-0x1000+len(x)]; L=[]
        for i in range(0,len(x)-3,4):
            p,q=struct.unpack_from('<I',x,i)[0],struct.unpack_from('<I',y,i)[0]
            if p==q: continue
            if p>0x400000 and q>0x400000 and i+8<=len(x):
                lp,lq=(struct.unpack_from('<I',z,i+4)[0]-w for z,w in ((x,p),(y,q)))
                if 0<=lp<8192 and 0<=lq<8192:
                    t,u=rd(p,lp) or b'',rd(q,lq) or b''
                    if t!=u: L.append('+%X "%s"/"%s"'%(i,t[:50].replace(b'\0',b'').decode('latin1'),u[:50].replace(b'\0',b'').decode('latin1')))
                    continue
            pt=lambda w:0x401000<=w<0x10000000 or 0x50000000<=w<0x60000000
            if pt(p) and pt(q): continue
            L.append('+%X %X/%X'%(i,p,q))
        if best is None or len(L)<len(best): best=L
    if best: out.append('%08X %s %s'%(A[0],k,' '.join(best[:5])))
print('\n'.join(out)); print(c0,len(out),file=sys.stderr)
for k,A in sorted(G.items()):
    if not isb(A[0]) and k not in S: print('NONAME %08X %s'%(min(A),k))
