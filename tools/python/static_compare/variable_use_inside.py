# rows of f499/f501/f497 whose "other" address is really named inside the original function (size from data/target/functions.csv)
import re,csv,struct
size={int(r['va'],16):int(r['size']) for r in csv.DictReader(open('data/target/functions.csv'))}
import os
exe=open(os.environ['SWG_EXE'],'rb').read()
import pefile
pe=pefile.PE(data=exe,fast_load=True); T=[s for s in pe.sections if s.Name.startswith(b'.text')][0]
def body(va): o=va-0x400000-T.VirtualAddress+T.PointerToRawData; return exe[o:o+size.get(va,0)]
n=k=0
for l in open('build/variable_use_addresses.txt'):
    n+=1; keep=[]
    for f,a in re.findall(r'\b([0-9A-F]{6,8}):([0-9A-F]{6,8})\b',l):
        if struct.pack('<I',int(a,16)) in body(int(f,16)): keep.append(f+':'+a)
    if keep: k+=1; print(' '.join(keep),'|',l.strip()[:190])
print(n,k)
