"""List functions whose rebuilt body calls the throw function directly while the original body does not. Needs $SWG_EXE."""
import re,pefile,struct,csv,bisect
d=pefile.PE('build/recomp_stl/Release/swgrecomp.dll',fast_load=True);b=d.OPTIONAL_HEADER.ImageBase;dm=d.get_memory_mapped_image()
A={};N={}
for l in open('build/recomp_stl/Release/swgrecomp.map',encoding='latin1'):
    m=re.match(r'\s*[0-9a-f]{4}:[0-9a-f]{8}\s+(\S+)\s+([0-9a-f]{8})\s',l)
    if m: A.setdefault(m[1],int(m[2],16)); N.setdefault(int(m[2],16),m[1])
thr=[A[s] for s in A if s.startswith('__CxxThrowException')]; print('throw',[hex(x) for x in thr])
t=d.sections[0]; lo=b+t.VirtualAddress; hi=lo+t.Misc_VirtualSize; S=sorted(a for a in N if lo<=a<hi)
raw=bytes(dm[lo-b:hi-b]); ours={}
for i in range(len(raw)-5):
    if raw[i]==0xE8 and lo+i+5+struct.unpack_from('<i',raw,i+1)[0] in thr:
        f=S[bisect.bisect_right(S,lo+i)-1]; ours[f]=ours.get(f,0)+1
import os
e=pefile.PE(os.environ['SWG_EXE'],fast_load=True);em=e.get_memory_mapped_image()
F=sorted({int(r[0],16) for r in csv.reader(open('symbols/functions.csv',encoding='utf-8')) if r[0].startswith('0x')})
o=bytes(em[0x1000:0x11DBC9D+0x1000]); org={}
for i in range(len(o)-5):
    if o[i]==0xE8 and 0x401000+i+5+struct.unpack_from('<i',o,i+1)[0] in (0x131EC55,):
        f=F[bisect.bisect_right(F,0x401000+i)-1]; org[f]=org.get(f,0)+1
live={int(x,16) for x in open('data/recomp/hook_allow.txt').read().split()}
print('ours',len(ours),'original',len(org)); P={}
for l in open('build/hooks/pairs.txt'):
    v,s=l.split()[:2]
    if s in A: P.setdefault(A[s],[]).append(int(v,16))
n=0
for f in sorted(ours):
    vs=P.get(f,[])
    if any(v in org for v in vs): continue
    n+=1; print(','.join('%08X%s'%(v,'' if v in live else '-') for v in vs) or 'nopair',ours[f],N[f][:110])
print(n)
