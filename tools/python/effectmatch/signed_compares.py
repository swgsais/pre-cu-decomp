# signed_compares.py EXE DLL MAP PAIRS
# functions with equally many ordered compares on both sides, but another number of signed ones. Read each hit: a compiler may
# turn the two halves of a range check into one unsigned compare.
import re,struct,bisect,csv,pefile,capstone,sys
e=pefile.PE(sys.argv[1],fast_load=True).get_memory_mapped_image()
d=pefile.PE(sys.argv[2],fast_load=True);b=d.OPTIONAL_HEADER.ImageBase;dm=d.get_memory_mapped_image()
A={}
for l in open(sys.argv[3],encoding='latin1'):
    m=re.match(r'\s*0001:[0-9a-f]{8}\s+(\S+)\s+([0-9a-f]{8})\s',l)
    if m: A.setdefault(m[1],int(m[2],16))
S=sorted(set(A.values())); V=sorted(int(r[0],16) for r in list(csv.reader(open('symbols/functions.csv',encoding='utf-8')))[1:])
P={int(l.split()[0],16):l.split()[1] for l in open(sys.argv[4])}
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32)
def c(m,ba,L,a):
    n=L[bisect.bisect_right(L,a)]; s=u=0; p=''; one=None
    for x in md.disasm(bytes(m[a-ba:n-ba]),a):
        k=x.mnemonic
        if p[:3] in('cmp','tes','sub','dec') :
            if k[0]=='j' and k in('jl','jle','jg','jge') or k in('cmovl','cmovg','cmovle','cmovge','setl','setle','setg','setge'): s+=1
            if k in('jb','jbe','ja','jae','cmovb','cmova','cmovbe','cmovae','setb','setbe','seta','setae') or k=='sbb' and p=='cmp' and not one: u+=1
        if k=='cmp': one=re.search(r', (1|0xffffffff)$',x.op_str)   # cmp x, 1 / sbb is a test for zero
        if k not in('mov','pop','push','lea'): p=k                     # these keep the flags
    return s,u
for v,s in P.items():
    if s not in A: continue
    o=c(e,0x400000,V,v);r=c(dm,b,S,A[s])
    if sum(o)==sum(r) and o!=r: print('%08X'%v,'original',o,'ours',r,s[:110])
