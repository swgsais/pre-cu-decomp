# who touches a global of the original: python tools/python/static_compare/global_users.py HEXVA...
import sys,pefile,struct,bisect,capstone,os
pe=pefile.PE(os.environ['SWG_EXE'],fast_load=True); im=pe.get_memory_mapped_image(); md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32)
F=sorted(int(l.split(',')[0],16) for l in open('data/target/functions.csv') if l.startswith('0x'))
N={}
for l in open('symbols/functions.csv',encoding='utf-8'):
    p=l.split(',',3)
    if l[:2]=='0x': N[int(p[0],16)]=p[1]
for h in sys.argv[1:]:
    v=int(h,16); pat=struct.pack('<I',v); i=im.find(pat,0x1000,0x11DD000); print('==',h)
    while i>=0:
        a=i+0x400000; f=F[bisect.bisect_right(F,a)-1]
        for x in md.disasm(im[f-0x400000:f-0x400000+20000],f):
            if x.address<=a<x.address+x.size: print('  %X %s %s in %X %s'%(x.address,x.mnemonic,x.op_str,f,N.get(f,'?')[:80])); break
            if x.address>a: break
        i=im.find(pat,i+1,0x11DD000)
