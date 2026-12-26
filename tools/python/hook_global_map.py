#!/usr/bin/env python3
"""Map data symbols of the rebuilt library to their addresses in the original executable.

usage: hook_global_map.py <original-exe> <swgclient_recomp.lib> <out.tsv>   (run from the repository root)

Needs build/hooks/pairs.txt (gen_hooks.py --pairs-only) and data/target/functions.csv.
Observed per paired function: the ordered distinct absolute addresses in writable data that the
original uses, and the ordered distinct (symbol, addend) data relocations of the rebuilt copy.
A vote is strong when, after removing symbols that are already mapped, exactly one unknown is
left on each side. A symbol is mapped when it has two or more strong votes and at least 80% of
them agree. Rows are inferred, not observed: see docs/findings/2026-12-26-data-binding.md.
"""
import sys,struct,collections,csv,pefile,capstone
from capstone import x86 as X
import os; sys.path.insert(0,os.path.dirname(os.path.abspath(__file__))); import hook_safety as H
EXE,LIB,OUT=sys.argv[1:4]
pe=pefile.PE(EXE,fast_load=True); base=pe.OPTIONAL_HEADER.ImageBase
W=[(base+s.VirtualAddress,base+s.VirtualAddress+max(s.Misc_VirtualSize,s.SizeOfRawData)) for s in pe.sections if s.Characteristics&0x80000000 and not s.Characteristics&0x20]
inw=lambda v:any(a<=v<b for a,b in W)
sizes={int(r['va'],16):int(r['size']) for r in csv.DictReader(open('data/target/functions.csv',encoding='utf-8'))}
P={l.split()[1]:int(l.split()[0],16) for l in open('build/hooks/pairs.txt')}
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); md.detail=True
def orig(va):
    out=[]
    for ins in md.disasm(pe.get_data(va-base,sizes[va]),va):
        if ins.id==X.X86_INS_INT3: break
        for o in ins.operands:
            v=o.imm&0xffffffff if o.type==X.X86_OP_IMM else (o.mem.disp&0xffffffff if o.type==X.X86_OP_MEM else None)
            if v is not None and inw(v) and v not in out: out.append(v)
    return out
# library: function section -> ordered data relocations
F={}; ddef=set(); allobj=0
for mname,body in H.members(LIB):
    p=H.parse_obj(body)
    if not p: continue
    secs,syms=p
    nsec=struct.unpack_from('<H',body,2)[0]; optsz=struct.unpack_from('<H',body,16)[0]
    raw=[struct.unpack_from('<8sIIIIIIHHI',body,20+optsz+i*40) for i in range(nsec)]
    code={}
    for s in syms:
        if not s: continue
        name,value,sect,typ,cls=s
        if sect>0 and cls==2:
            ch=raw[sect-1][9]
            if ch&0x20: code[sect]=name
            elif ch&0x80000000: ddef.add(name)
    for sect,name in code.items():
        if name not in P: continue
        _,vs,va,rawsz,rawptr,relptr,_,nrel,_,ch=raw[sect-1]
        rl=[]
        for r in range(nrel):
            off,sx,typ=struct.unpack_from('<IIH',body,relptr+r*10)
            s=syms[sx]
            if s is None or typ!=6: continue
            add=struct.unpack_from('<i',body,rawptr+off)[0]
            rl.append((off,s[0],s[2],add))
        F[name]=sorted(rl)
def isdata(n,sect):
    if not n.startswith('?') or n.startswith(('??_C@','??_7','??_R','??_8','??_E','??_G')): return False
    return n in ddef or (sect<=0 and H.is_undefined_data(n))
PAIRS=[]
for name,rl in F.items():
    va=P[name]
    if va not in sizes: continue
    U=[]
    for off,n,sect,add in rl:
        if isdata(n,sect) and (n,add) not in U: U.append((n,add))
    O=orig(va)
    if U or O: PAIRS.append((va,name,O,U))
print('paired functions with data refs',len(PAIRS))
M={}; votes=collections.defaultdict(collections.Counter); weak=collections.defaultdict(collections.Counter)
for rnd in range(8):
    new=0
    for va,name,O,U in PAIRS:
        o=list(O); u=[]
        for n,add in U:
            if n in M:
                t=M[n]+add
                if t in o: o.remove(t)
            else: u.append((n,add))
        syms={n for n,_ in u}
        if len(syms)==1 and len(o)==len(u)==1:
            votes[u[0][0]][o[0]-u[0][1]]+=1
        elif rnd==0 and len(o)==len(u) and len(u)>1:
            for (n,add),v in zip(u,o): weak[n][v-add]+=1
    for n,c in votes.items():
        if n in M: continue
        (v,k),=c.most_common(1)
        if k>=2 and k>=0.8*sum(c.values()): M[n]=v; new+=1
    print('round',rnd,'mapped',len(M),'new',new)
    if not new: break
one=0
with open(OUT,'w',newline='\n') as f:
    f.write('symbol\tva\tstrong\tother_strong\tweak_agree\n')
    for n,v in sorted(M.items(),key=lambda x:x[1]):
        f.write('%s\t0x%08X\t%d\t%d\t%d\n'%(n,v,votes[n][v],sum(votes[n].values())-votes[n][v],weak[n][v]))
    for n,c in votes.items():
        if n in M: continue
        (v,k),=c.most_common(1)
        if k==1 and len(c)==1 and weak[n][v]>=1: f.write('%s\t0x%08X\t1\t0\t%d\n'%(n,v,weak[n][v])); one+=1
print('mapped strong',len(M),'single vote with weak support',one,'symbols with any vote',len(votes),'distinct data symbols',len({n for _,_,_,U in PAIRS for n,_ in U}))
dup=collections.Counter(M.values()); print('addresses claimed by 2+ symbols',sum(1 for v,k in dup.items() if k>1))
