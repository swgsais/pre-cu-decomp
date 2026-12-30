# ctype_args.py EXE DLL MAP PAIRS
# how the argument of tolower, isspace and the like is widened before the call: functions where the original has a way that ours lacks.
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
K=('tolower','toupper','isspace','isalpha','isdigit','isalnum','isxdigit','ispunct','isupper','islower','towlower','towupper','iswspace','iswalpha','iswdigit')
CN={int(r[0],16):r[1] for r in list(csv.reader(open('symbols/functions.csv',encoding='utf-8')))[1:] if r[1].lstrip('_') in K}
R={}
for l in open(sys.argv[3],encoding='latin1'):
    p=l.split()
    if len(p)>2 and p[0][:5]=='0001:' and p[1].lstrip('_') in K: R[int(p[2],16)]=p[1]
def f(m,ba,L,a,T):
    n=L[bisect.bisect_right(L,a)]; X=list(md.disasm(bytes(m[a-ba:n-ba]),a)); w=set()
    for i,x in enumerate(X):
        if x.mnemonic!='call' or not re.match(r'0x[0-9a-f]+$',x.op_str) or int(x.op_str,16) not in T: continue
        for y in reversed(X[max(0,i-7):i]):
            if y.mnemonic in('movsx','movzx'):
                w.add((T[int(x.op_str,16)].lstrip('_'),y.mnemonic+(' word' if re.search(r'(?<!d)word ptr|, [a-d]x$|, [sd]i$',y.op_str) else ' byte'))); break
    return w
for v,s in P.items():
    if s not in A: continue
    o=f(e,0x400000,V,v,CN)
    if o:
        r=f(dm,b,S,A[s],R)
        if o-r: print('%08X'%v,'only original',sorted(o-r),'only ours',sorted(r-o),s[:90])
