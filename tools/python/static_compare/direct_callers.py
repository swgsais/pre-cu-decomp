# direct callers (original, from the exe) of addresses: names and count
import os,re,struct,sys,pefile,bisect
from ovl import load
P0,O,P=load()
im=bytes(pefile.PE(os.environ['SWG_EXE'],fast_load=True).get_memory_mapped_image())
S=sorted(P0)
for h in sys.argv[1:]:
    t=int(h,16); R={}
    for m in re.finditer(b'[\xe8\xe9]',im[0x1000:0x11DBC9D]):
        a=0x401000+m.start(); d=struct.unpack('<i',im[a-0x400000+1:a-0x400000+5])[0]
        if a+5+d==t:
            i=bisect.bisect_right(S,a)-1; R[S[i]]=R.get(S[i],0)+1
    print(h,P0.get(t,'?')[:60],len(R))
    for f,n in R.items(): print('   %08X %d %s'%(f,n,P0[f][:110]))
