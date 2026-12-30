# unpaired_callees.py DLL MAP PAIRS OPEN
# OPEN: one line per open function, "va name caller,caller,..." (hex)
# open rows: for every rebuilt caller, the functions our version calls that have no original partner
import re,bisect,pefile,capstone,sys
d=pefile.PE(sys.argv[1],fast_load=True);b=d.OPTIONAL_HEADER.ImageBase; mem=d.get_memory_mapped_image()
A={};N={}
for l in open(sys.argv[2],encoding='latin1'):
    m=re.match(r'\s*0001:[0-9a-f]{8}\s+(\S+)\s+([0-9a-f]{8})\s',l)
    if m: A.setdefault(m[1],int(m[2],16)); N.setdefault(int(m[2],16),[]).append(m[1])
S=sorted(N); P={}
for l in open(sys.argv[3]):
    p=l.split(); P[int(p[0],16)]=p[1]
used=set(P.values()); md=capstone.Cs(0+capstone.CS_ARCH_X86,capstone.CS_MODE_32)
def callees(v):
    s=P.get(v)
    if s not in A: return None
    a=A[s];i=bisect.bisect_right(S,a); o=[]
    for x in md.disasm(bytes(mem[a-b:S[i]-b]),a):
        if x.mnemonic in('call','jmp') and x.op_str.startswith('0x'):
            t=int(x.op_str,16)
            if t in N and not any(n in used for n in N[t]) and N[t][0] not in o: o.append(N[t][0])
    return o
for l in open(sys.argv[4]):
    va,name,callers=l.split(None,2)[0],' '.join(l.split()[1:-1]),l.split()[-1]
    print('##',va,name[:110]); seen=set()
    for c in callers.split(',')[:5]:
        r=callees(int(c,16)); print('   from',c,'NOT PAIRED' if r is None else '')
        for x in r or []:
            if x not in seen: seen.add(x); print('        ',x[:210])
