# usage: cleanup_blocks.py   -> build/cleanup_blocks.pkl
# open empty functions: the clean-up block that uses them, the object it cleans, and the function that owns the block
import struct,csv,re,collections,bisect,pickle,capstone
src=open('tools/python/effectmatch/class_tables.py').read(); exec(src[:src.index('hits=')])
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32)
T0,T1=0x401000,0x15DBC9D; tx=d[off(T0):off(T0)+T1-T0]
import re as _re
# handler push: push imm32 followed by mov eax, fs:[0]
OWN={}
VAS=sorted(nm)
for m in _re.finditer(rb'\x68(....)\x64\xa1\x00\x00\x00\x00',tx,_re.S):
    h=struct.unpack('<I',m.group(1))[0]; a=T0+m.start(); OWN[h]=VAS[bisect.bisect_right(VAS,a)-1]
HS=sorted(OWN)
E={v for v in OP if nm[v]['name'].startswith('pc_misc_empty')}
SI=collections.defaultdict(list)
for m in _re.finditer(rb'[\xe8\xe9]',tx):
    o=m.start(); a=T0+o
    if o+5>len(tx): break
    t=(a+5+struct.unpack_from('<i',tx,o+1)[0])&0xffffffff
    if t in E: SI[t].append(a)
c=collections.Counter(); out={}
for v in sorted(E):
    L=[]
    for a in SI[v]:
        i=bisect.bisect_left(HS,a); h=HS[i] if i<len(HS) else 0
        ow=OWN.get(h) if h-a<0x400 else VAS[bisect.bisect_right(VAS,a)-1]
        b=tx[a-T0-8:a-T0]; f='?'
        for k in (8,7,6,5,4,3):
            ins=list(md.disasm(b[8-k:],a-k))
            if ins and sum(x.size for x in ins)==k and any('ecx' in x.op_str for x in ins): f='; '.join(x.mnemonic+' '+x.op_str for x in ins[-2:])
        L.append((a,ow,f))
    out[v]=L; s={nm[o]['status'] for _,o,_ in L if o}; c[','.join(sorted(s)) or 'nosite']+=1
print(len(E),c); pickle.dump(out,open('build/cleanup_blocks.pkl','wb'))
for v,L in out.items():
    for a,o,f in L[:2]: print('%X'%v,len(L),'| %X'%a,f[-60:],'| %X'%(o or 0),nm[o]['status'][:5] if o else '',nm[o]['name'][:150] if o else '')
