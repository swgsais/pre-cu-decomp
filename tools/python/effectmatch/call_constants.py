# call_constants.py EXE DLL MAP PAIRS
# constants above 4 that one side pushes for a call and the other side does not hold, not even in the functions it calls (two
# levels deep). Most hits are inlining, folded sums and sizes given to `operator delete`. Read the rest: they are real slips.
import re,bisect,csv,functools,pefile,capstone,sys
e=pefile.PE(sys.argv[1],fast_load=True).get_memory_mapped_image()
d=pefile.PE(sys.argv[2],fast_load=True);b=d.OPTIONAL_HEADER.ImageBase;dm=d.get_memory_mapped_image()
A={}
for l in open(sys.argv[3],encoding='latin1'):
    m=re.match(r'\s*0001:[0-9a-f]{8}\s+(\S+)\s+([0-9a-f]{8})\s',l)
    if m: A.setdefault(m[1],int(m[2],16))
N={int(r[0],16):r[1] for r in list(csv.reader(open('symbols/functions.csv',encoding='utf-8')))[1:]}
S=sorted(set(A.values())); V=sorted(N)
P={int(l.split()[0],16):l.split()[1] for l in open(sys.argv[4])}
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); IM=re.compile(r'-?(0x)?[0-9a-f]+$')
@functools.lru_cache(None)
def constants(side,a):
    m,ba,L=(e,0x400000,V) if side else (dm,b,S)
    i=bisect.bisect_right(L,a)
    if i>=len(L) or L[i]-a>6000 or L[i]<=a: return frozenset(),frozenset(),frozenset()
    pushed=set(); every=set(); calls=set()
    for x in md.disasm(bytes(m[a-ba:L[i]-ba]),a):
        im=[int(o,16)&0xffffffff for o in (q.strip() for q in x.op_str.split(',')) if IM.match(o)]
        if x.mnemonic=='call' and im: calls.add(im[0]); continue
        if x.mnemonic[0]=='j': continue
        every.update(im)
        if x.mnemonic=='push': pushed.update(im)
    return frozenset(pushed),frozenset(every),frozenset(calls)
@functools.lru_cache(None)
def deep(side,a,n):
    r=set(constants(side,a)[1])
    if n:
        for c in constants(side,a)[2]: r|=deep(side,c,n-1)
    return frozenset(r)
ok=lambda x:4<x<0x400000
for v in V:
    s=P.get(v)
    if s not in A: continue
    o=constants(1,v); c=constants(0,A[s])
    if not o[1] or not c[1]: continue
    x=[hex(k) for k in sorted(o[0]) if ok(k) and k not in deep(0,A[s],2)]; y=[hex(k) for k in sorted(c[0]) if ok(k) and k not in deep(1,v,2)]
    if x or y: print('%08X %s original %s ours %s'%(v,N[v][:80],x[:9],y[:9]))
