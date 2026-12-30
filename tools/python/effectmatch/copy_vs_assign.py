# copy_vs_assign.py EXE
# live pairs whose original assigns to existing objects while the name says it constructs, or the reverse
import sys,re,csv,pefile,capstone,bisect
m=pefile.PE(sys.argv[1],fast_load=True).get_memory_mapped_image(); md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32)
R={int(r[0],16):r[1] for r in list(csv.reader(open('symbols/functions.csv',encoding='utf-8')))[1:]}; S=sorted(R)
P={int(l.split()[0],16):l.split()[1] for l in open('build/hooks/pairs.txt')}
live={int(x,16) for x in open('data/recomp/hook_allow.txt').read().split()}
C=re.compile(r'(__)?uninitialized_copy|_Construct|(__)?uninitialized_fill|_Param_Construct'); A=re.compile(r'\?\?\$(__)?copy(_backward|_ptrs|_aux)?@|\?\?\$(__)?fill(_n)?@|\?\?4')
def calls(v):
    i=bisect.bisect_right(S,v); e=min(S[i],v+0x1000); o=set()
    for x in md.disasm(m[v-0x400000:e-0x400000],v):
        if x.mnemonic in('call','jmp') and x.op_str.startswith('0x'):
            t=int(x.op_str,16)
            if not v<=t<e and t in R: o.add(R[t].replace('_STL::',''))
    return o
n=0
for v,s in sorted(P.items()):
    if v not in live: continue
    c,a=C.match(s[3:]) or C.match(s[1:]),A.match(s)
    if not(c or a): continue
    n+=1; k=calls(v)
    asg=[x for x in k if re.search(r'_M_deallocate_block|::assign|::operator=$|::erase$|_M_range_assign|^copy<',x)]
    con=[x for x in k if re.search(r'uninitialized_|_Construct|^(_STL::)?_Param',x)]
    if c and asg: print('C?',hex(v),R[v][:110],asg[:3])
    if a and con and not asg and not s.startswith('??4'): print('A?',hex(v),R[v][:110],con[:3])
print(n)
