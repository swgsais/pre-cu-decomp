# live functions with at least two x87 additions or multiplications in the original -> build/float_functions.txt
import os
import pefile,re,bisect
q=pefile.PE(os.environ['SWG_EXE'],fast_load=True); im=bytes(q.get_memory_mapped_image()); B=q.OPTIONAL_HEADER.ImageBase
sz={}
for l in open('data/target/functions.csv').read().split('\n')[1:]:
    c=l.split(',')
    if len(c)>1: sz[int(c[0],16)]=int(c[1])
import capstone
md=capstone.Cs(3,4); md.skipdata=True; out=[]
for l in open('build/_livel.txt'):
    v=int(l.split()[0],16); n=sz.get(v,0); b=im[v-B:v-B+n]
    if sum(b.count(bytes([c])) for c in (0xd8,0xdc,0xde))<2: continue
    k=0
    for a,s,m,o in md.disasm_lite(b,v):
        if m in('fadd','faddp','fsub','fsubp','fsubr','fsubrp','fmul','fmulp','fiadd','fisub','fimul'): k+=1
        if k>1: break
    if k>1: out.append('%08X'%v)
open('build/float_functions.txt','w').write('\n'.join(out)+'\n'); print(len(out))
