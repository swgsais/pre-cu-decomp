#!/usr/bin/env python3
"""Compare the immediate constants of a rebuilt function with those of its original.

usage: hook_const_check.py <original-exe> <swgclient_recomp.lib> <out.tsv>   (run from the repository root)

Needs build/hooks/pairs.txt, data/target/functions.csv and data/recomp/pair_bad.txt.

Observed per paired function: the constants that instructions carry (comparisons, pushed arguments,
stored values), without addresses, stack adjustments, shifts and jump targets. An enumerator that a
later version inserted moves all later values by one; no other check sees that, because the code has
the same shape.

  only_ours      constants the original function does not have
  only_original  constants the rebuilt function does not have

The verdict is `shifted` (fail) when both functions have the same number of instructions and their
constants differ, `different` when the sizes are close and both lists have entries.
"""
import sys,os,struct,collections,csv,pefile,capstone
from capstone import x86 as X
sys.path.insert(0,os.path.dirname(os.path.abspath(__file__))); import hook_safety as H
EXE,LIB,OUT=sys.argv[1:4]
pe=pefile.PE(EXE,fast_load=True); base=pe.OPTIONAL_HEADER.ImageBase; end=base+pe.OPTIONAL_HEADER.SizeOfImage+0x1000000
sizes={int(r['va'],16):int(r['size']) for r in csv.DictReader(open('data/target/functions.csv',encoding='utf-8'))}
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); md.detail=True
SKIP={X.X86_INS_SHL,X.X86_INS_SHR,X.X86_INS_SAR,X.X86_INS_RET,X.X86_INS_LEA}
def scan(code,va,reloc):
    C=collections.Counter(); n=0
    for i in md.disasm(code,va):
        if i.id==X.X86_INS_INT3: break
        n+=1
        if i.id in SKIP or X.X86_GRP_JUMP in i.groups or X.X86_GRP_CALL in i.groups: continue
        ops=i.operands
        if not ops or ops[-1].type!=X.X86_OP_IMM: continue
        o=i.address-va
        if any(o<=r<o+i.size and r==o+i.size-4 for r in reloc): continue
        if ops[0].type==X.X86_OP_REG and ops[0].reg in (X.X86_REG_ESP,): continue
        v=ops[-1].imm&0xffffffff
        if ops[0].size==1: v&=0xff
        elif ops[0].size==2: v&=0xffff
        if base<=v<end and not reloc: continue
        if v in (0,1,0xffffffff,0xff): continue
        # the state number of the exception frame
        if ops[0].type==X.X86_OP_MEM and ops[0].mem.base==X.X86_REG_EBP and ops[0].mem.disp==-4: continue
        C[v]+=1
    return C,n
bad=set(open('data/recomp/pair_bad.txt').read().split()); P={}
for l in open('build/hooks/pairs.txt'):
    a,n=l.split()[:2]
    if n not in bad: P[n]=int(a,16)
rows=[]; verd=collections.Counter(); seen=set()
for m,body in H.members(LIB):
    p=H.parse_obj(body)
    if not p: continue
    secs,syms=p
    nsec=struct.unpack_from('<H',body,2)[0]; optsz=struct.unpack_from('<H',body,16)[0]
    raw=[struct.unpack_from('<8sIIIIIIHHI',body,20+optsz+i*40) for i in range(nsec)]
    for s in syms:
        if not s or s[2]<=0 or s[4]!=2 or s[0] in seen or s[0] not in P: continue
        va=P[s[0]]
        if va not in sizes: continue
        _,vs,sva,rawsz,rawptr,relptr,_,nrel,_,ch=raw[s[2]-1]
        if not ch&0x20 or s[1]: continue
        seen.add(s[0])
        rel=set(struct.unpack_from('<I',body,relptr+r*10)[0] for r in range(nrel))
        A,na=scan(body[rawptr:rawptr+rawsz],0,rel|{-1}); O,no=scan(pe.get_data(va-base,sizes[va]),va,())
        a=A-O; o=O-A
        v='same'
        if a or o:
            v='shifted' if na==no else 'different' if a and o and abs(na-no)<=max(3,no*.08) else 'noise'
        verd[v]+=1
        if v in('shifted','different'):
            f=lambda c:' '.join('%X%s'%(k,'*%d'%n if n>1 else '') for k,n in sorted(c.items())[:14])
            rows.append((va,v,na,no,f(a),f(o),s[0]))
with open(OUT,'w') as f:
    f.write('va\tverdict\tours_instr\torig_instr\tonly_ours\tonly_original\tsymbol\n')
    for r in sorted(rows): f.write('%08X\t%s\t%d\t%d\t%s\t%s\t%s\n'%r)
print(dict(verd))
