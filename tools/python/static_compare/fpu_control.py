# every fldcw / _controlfp-like control word load in the exe's code, with the function it lies in
import os
import sys,re
sys.path.insert(0,'build')
import pefile,bisect,csv
pe=pefile.PE(os.environ['SWG_EXE'],fast_load=True); im=pe.get_memory_mapped_image()
rows=[l.split(',')[:2] for l in open('data/target/functions.csv')][1:]
va=sorted((int(a,16),int(s)) for a,s in rows); st=[a for a,_ in va]
nm={}
for l in open('symbols/functions.csv',encoding='utf-8'):
    p=l.split(',',2); 
    if p[0].startswith('0x'): nm[int(p[0],16)]=p[1]
t=im[0x1000:0x15DBC9D-0x400000]
from capstone import *
md=Cs(CS_ARCH_X86,CS_MODE_32)
for m in re.finditer(rb'\xd9[\x28-\x2f\x68-\x6f\xa8-\xaf]',t):
    a=m.start()+0x401000
    i=bisect.bisect_right(st,a)-1; f,s=va[i]
    if a>=f+s: continue
    for ins in md.disasm(im[f-0x400000:f+s-0x400000],f):
        if ins.address==a:
            print('%08X %s in %08X %s'%(a,ins.op_str,f,nm.get(f))); break
        if ins.address>a: break
