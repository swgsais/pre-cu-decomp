# original functions that divide by (or multiply with) a float global filled at start-up: fdiv/fdivr first, counts by value
import re,sys,capstone,pefile,os,collections
import numpy as np
md=capstone.Cs(3,4)
RT={int(l.split()[0],16):float(l.split()[1]) for l in open('build/float_globals.tsv')}
em=bytes(pefile.PE(os.environ['SWG_EXE'],fast_load=True).get_memory_mapped_image()); eb=0x400000
live=[l.strip().upper() for l in open('build/_livel.txt')]
N={l[2:10].upper():l[11:].strip() for l in open('build/hooks/pairs.txt')}
C=collections.Counter(); L=[]
for v in live:
    a=int(v,16); far=a
    for x in md.disasm(em[a-eb:a-eb+9000],a):
        o=x.mnemonic
        if o in('fdiv','fdivr','fidiv'):
            m=re.search(r'\[0x([0-9a-f]{6,8})\]',x.op_str)
            if m and int(m[1],16) in RT: L.append((v,x.address,o,RT[int(m[1],16)])); C[(o,round(RT[int(m[1],16)],5))]+=1
        if o[0]=='j' and x.op_str.startswith('0x') and a<=int(x.op_str,16)<a+9000: far=max(far,int(x.op_str,16))
        if (o.startswith('ret') or o=='jmp') and x.address>=far or o=='int3': break
print(C)
for v,a,o,r in L: print(v,'%X'%a,o,'%.9g'%r,N.get(v,'')[:80])
