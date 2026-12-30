"""Settle functions that the difference test cannot run, through a tested function with the same code.

Usage: twin_proof.py UNDECIDED.tsv OUT.tsv RESULT.tsv...   ($SWG_EXE names the original program)

UNDECIDED.tsv and RESULT.tsv are result files of difftest.py. A function of the first file is settled when
a function that was tested as equal has the same code on both sides: the same original body and the same
body of ours, apart from addresses. The addresses that change must change together: a call of the original
and a call of ours that differ from the tested function have to be a known pair, or the two callees have to
be the same code again. Class tables and other data are only checked for changing on both sides, so those
rows are marked "PROVED data" and rest on the class table map. Exception tables are not compared.
"""
import re,sys,pefile,capstone,os,csv,bisect,collections,glob
from capstone.x86 import *
d=pefile.PE('build/recomp_stl/Release/swgrecomp.dll',fast_load=True);b=d.OPTIONAL_HEADER.ImageBase; dm=d.get_memory_mapped_image()
e=pefile.PE(os.environ['SWG_EXE'],fast_load=True);em=e.get_memory_mapped_image()
A={};N={}
for l in open('build/recomp_stl/Release/swgrecomp.map',encoding='latin1'):
    m=re.match(r'\s*[0-9a-f]{4}:[0-9a-f]{8}\s+(\S+)\s+([0-9a-f]{8})\s',l)
    if m: A.setdefault(m[1],int(m[2],16)); N.setdefault(int(m[2],16),m[1])
dt=d.sections[0]; dlo=b+dt.VirtualAddress; dhi=dlo+dt.Misc_VirtualSize
S=sorted(a for a in N if dlo<=a<dhi); F=sorted(int(r[0],16) for r in csv.reader(open('symbols/functions.csv',encoding='utf-8')) if r[0].startswith('0x'))
P={}
for l in open('build/hooks/pairs.txt'):
    v,s=l.split()[:2]
    if s in A: P[int(v,16)]=A[s]
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); md.detail=True
def norm(mem,base,size,L,va,lo,hi):
    i=bisect.bisect_right(L,va); n=min((L[i] if i<len(L) else hi)-va,6000); raw=bytes(mem[va-base:va-base+n]).rstrip(b'\x90\xcc')
    if raw and n>len(raw): raw+=b'\xcc'*0
    T=[];R=[]; end=va+n
    for k,x in enumerate(md.disasm(bytes(mem[va-base:va-base+n]),va)):
        if x.address>=va+len(raw)+4: break
        if x.mnemonic in('nop','int3'): continue
        s=x.mnemonic+' '+x.op_str
        for o in x.operands:
            v=None
            if o.type==X86_OP_IMM: v=o.imm&0xffffffff
            elif o.type==X86_OP_MEM: v=o.mem.disp&0xffffffff
            if v is None or not(base+0x1000<=v<base+size): continue
            h=[q for q in (hex(v),str(v)) if q in s]
            if not h: continue
            if va<=v<end and x.group(capstone.CS_GRP_JUMP): s=s.replace(h[0],'+%x'%(v-va)); continue
            s=s.replace(h[0],'@'); 
            kind='c' if x.group(capstone.CS_GRP_CALL) or x.group(capstone.CS_GRP_JUMP) else 'e' if x.mnemonic=='push' and k<8 and lo<=v<hi else 'd'
            R.append((kind,v))
        T.append(s)
    return tuple(T),R
def O(va): return norm(em,0x400000,len(em),F,va,0x401000,0x15dbc9d)
def C(va): return norm(dm,b,len(dm),S,P[va],dlo,dhi)
Rz={}
for f in sys.argv[3:]:
    for l in open(f):
        r=l.rstrip('\n').split('\t')
        if len(r)<10 or not r[1].isdigit(): continue
        k=int(r[0],16); q=(int(r[1]),int(r[2]))
        if q[0] or k not in Rz: 
            if k in Rz and Rz[k][0] and Rz[k][1]<Rz[k][0]: continue
            Rz[k]=q
U=[int(l.split('\t')[0],16) for l in open(sys.argv[1]) if l.split('\t')[1]=='0']
ok=[v for v,(p,q) in Rz.items() if p>=2 and p==q and v in P]
print('tested the same',len(ok),'undecided',len(U))
hz=collections.defaultdict(list)
UO={v:(O(v),C(v)) for v in U if v in P}
sig={len(x[0][0]) for x in UO.values()}
for v in ok:
    i=bisect.bisect_right(F,v)
    t=O(v)
    if len(t[0]) in sig: hz[t[0]].append((v,t))
res=collections.Counter(); out=[]
import functools
def eq(side,x,y,dep=0):
    if x==y: return True
    mem,base,L,lo,hi=(em,0x400000,F,0x401000,0x15dbc9d) if side=='o' else (dm,b,S,dlo,dhi)
    if dep>5: return False
    if not(lo<=x<hi and lo<=y<hi): return False
    if x not in SO[side] or y not in SO[side]: return False
    return _eq(side,x,y,dep)
@functools.lru_cache(None)
def _eq(side,x,y,dep):
    mem,base,L,lo,hi=(em,0x400000,F,0x401000,0x15dbc9d) if side=='o' else (dm,b,S,dlo,dhi)
    p=norm(mem,base,len(mem),L,x,lo,hi); q=norm(mem,base,len(mem),L,y,lo,hi)
    if p[0]!=q[0] or not p[0]: return False
    return all(i[1]==j[1] or i[0]==j[0]=='e' or (i[0]==j[0]=='c' and (i[1]==x and j[1]==y or eq(side,i[1],j[1],dep+1))) for i,j in zip(p[1],q[1]))
SO={'o':set(F),'c':set(S)}
def data(m,ba,v): return bytes(m[v-ba:v-ba+8])
for v,(o,c) in UO.items():
    best='no twin'
    for w,to in hz.get(o[0],[]):
        tc=C(w)
        if tc[0]!=c[0]: best='ours differs' if best=='no twin' else best; continue
        bad=[]
        ro=[(x,y) for x,y in zip(o[1],to[1]) if x[1]!=y[1] and x[0]!='e']; rc=[(x,y) for x,y in zip(c[1],tc[1]) if x[1]!=y[1] and x[0]!='e']
        for x,y in rc:
            if x[0]=='c':
                if not any(P.get(p[1])==x[1] and P.get(q[1])==y[1] for p,q in ro): bad+=[] if eq('c',x[1],y[1]) else [('c',x[1],y[1])]
            elif not any(p[0]!='c' for p,q in ro): bad.append(('d',x[1],y[1]))
        for p,q in ro:
            if p[0]=='c' and not any(P.get(p[1])==x[1] and P.get(q[1])==y[1] for x,y in rc): bad+=[] if eq('o',p[1],q[1]) else [('o',p[1],q[1])]
        if not bad: best='PROVED'+(' data' if any(p[0]=='d' for p,q in ro) else ''); out.append((v,w,best)); break
        best='refs differ'; B=bad
    res[best]+=1
    if best=='refs differ': out.append((v,0,' '.join('%s:%X/%X'%x for x in B[:4])))
    elif best in('no twin','ours differs'): out.append((v,0,best))
print(res)
with open(sys.argv[2],'w') as h:
    for v,w,x in out: h.write('%08X\t%08X\t%s\t%s\n'%(v,w,x,N.get(P.get(v),'')[:150]))
