# load_signs.py EXE DLL MAP PAIRS
# functions that widen small values signed on one side and unsigned on the other, or divide signed against unsigned.
# "ours signed, original none" is mostly a helper that the newer compiler built in.
import collections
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
def g(m,ba,L,a):
    n=L[bisect.bisect_right(L,a)]; q=collections.Counter()
    for x in md.disasm(bytes(m[a-ba:n-ba]),a):
        k=x.mnemonic
        if k in('movsx','movzx'): q[('signed ' if k=='movsx' else 'unsigned ')+('byte' if 'byte' in x.op_str or re.search(r', [abcd][lh]$',x.op_str) else 'word')]+=1
        elif k in('idiv','div'): q[k]+=1
        elif k=='mul': q['div']+=1                            # division by a constant: high half of a product
        elif k=='imul' and ',' not in x.op_str: q['idiv']+=1
    return q
for v,s in P.items():
    if s not in A: continue
    o=g(e,0x400000,V,v);r=g(dm,b,S,A[s])
    for t in('byte','word'):
        if o['signed '+t] and not r['signed '+t] and r['unsigned '+t]: print('%08X'%v,'original signed, ours unsigned',t,s[:110])
        if r['signed '+t] and not o['signed '+t]: print('%08X'%v,'ours signed, original none',t,s[:110])
    if o['idiv'] and not r['idiv'] and r['div'] and not o['div'] or o['div'] and not r['div'] and r['idiv'] and not o['idiv']: print('%08X'%v,'signed against unsigned division',s[:110])
