# raw byte search of the exe for texts (partial allowed): address and the surrounding text
import os
import sys,pefile
pe=pefile.PE(os.environ['SWG_EXE'],fast_load=True); im=pe.get_memory_mapped_image()
for t in sys.argv[1:]:
    for enc in ('latin1','utf-16le'):
        b=t.encode(enc); i=im.find(b); n=0
        while i>=0 and n<4:
            s=im[i:i+90]; e=s.find(b'\0' if enc=='latin1' else b'\0\0\0'); print('%-28s %s %08X %r'%(t,enc[:5],i+0x400000,s[:e if e>0 else 90])); n+=1; i=im.find(b,i+1)
        if not n and enc=='latin1': print('%-28s absent (narrow)'%t)
