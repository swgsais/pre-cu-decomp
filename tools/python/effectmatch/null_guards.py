# null_guards.py EXE DLL MAP PAIRS
# calls whose object pointer is tested for null on one side only. `ours+`: only our version tests, `original+`: only the target.
# Per call: 2 tested right before, 1 some other null test near, 0 none. Hits with loops or inlined helpers are noise.
import re,bisect,csv,pefile,capstone,sys
e=pefile.PE(sys.argv[1],fast_load=True).get_memory_mapped_image()
d=pefile.PE(sys.argv[2],fast_load=True);b=d.OPTIONAL_HEADER.ImageBase;dm=d.get_memory_mapped_image()
A={}
for l in open(sys.argv[3],encoding='latin1'):
    m=re.match(r'\s*0001:[0-9a-f]{8}\s+(\S+)\s+([0-9a-f]{8})\s',l)
    if m: A.setdefault(m[1],int(m[2],16))
N={int(r[0],16):r[1] for r in list(csv.reader(open('symbols/functions.csv',encoding='utf-8')))[1:]}
S=sorted(set(A.values())); V=sorted(N)
P={int(l.split()[0],16):l.split()[1] for l in open(sys.argv[4])}
RP={}
for v,t in P.items():
    if t in A: RP.setdefault(A[t],set()).add(v)
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); R=('eax','ebx','ecx','edx','esi','edi'); HEX=re.compile(r'0x[0-9a-f]+$')
SKIP=re.compile('operator (delete|new)|alloc|MemoryBlockManager::Mem|^_STL')
def calls(side,a):
    m,ba,L=(e,0x400000,V) if side else (dm,b,S)
    i=bisect.bisect_right(L,a)
    if i>=len(L) or L[i]-a>12000 or L[i]<=a: return {}
    X=list(md.disasm(bytes(m[a-ba:L[i]-ba]),a)); w={}; zero=set(); G=[]
    for j,x in enumerate(X):
        o=[q.strip() for q in x.op_str.split(',')]; n=x.mnemonic; t=None
        if n=='xor' and len(o)==2 and o[0]==o[1]: zero.add(o[0])
        elif n=='pop' or (len(o)==2 and n in('mov','lea','add','sub','and','or','movzx','imul') and o[0] in zero): zero.discard(o[0])
        if n=='test' and o[0]==o[1] and o[0] in R: t=o[0]
        elif n=='cmp' and len(o)==2 and (o[1]=='0' or o[1] in zero) and (o[0] in R or 'dword' in o[0]): t=o[0]
        if t:
            for y in X[j+1:j+4]:
                if y.mnemonic in('je','jne') and HEX.match(y.op_str): G.append((y.address,int(y.op_str,16),y.mnemonic,j,t)); break
                if y.mnemonic in('test','cmp','call'): break
        if n!='call': continue
        if HEX.match(x.op_str):
            q=int(x.op_str,16); key=(min(RP[A[P[q]]]) if P.get(q) in A else None) if side else (min(RP[q]) if q in RP else None)
        else:
            k=re.match(r'dword ptr \[e.x \+ (0x[0-9a-f]+|\d+)\]$',x.op_str); key='slot '+k[1] if k else None
        if key is None: continue
        this={'ecx'}
        for y in reversed(X[max(0,j-8):j]):
            if y.mnemonic=='call': break
            oo=[q.strip() for q in y.op_str.split(',')]
            if y.mnemonic=='mov' and oo[0]=='ecx': this.add(oo[1]); break
        near=any(j-jj<=40 for p,q,c,jj,tt in G)
        w.setdefault(key,[]).append(2 if any(p<x.address<q and j-jj<=8 and c=='je' and tt in this for p,q,c,jj,tt in G) else int(near))
    return w
for v in V:
    t=P.get(v)
    if t not in A or N[v].startswith('_STL'): continue
    o=calls(1,v); c=calls(0,A[t]); r=[]
    for k in o:
        name=k if isinstance(k,str) else N.get(k,'')
        if k not in c or len(o[k])!=len(c[k]) or SKIP.search(name): continue
        for tag,x,y in(('ours+',c[k],o[k]),('original+',o[k],c[k])):
            if x.count(2)>y.count(2) and y.count(0)>x.count(0): r.append('%s %s %s/%s'%(tag,name[:50],o[k],c[k]))
    if r: print('%08X %s | %s'%(v,N[v][:64],' ; '.join(r[:4])))
