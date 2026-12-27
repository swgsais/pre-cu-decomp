#!/usr/bin/env python3
"""Pair overloaded functions with their originals by argument bytes.

usage: hook_overload_pairs.py <original-exe> <swgclient_recomp.lib> <libsyms.txt> <out.tsv>
       (run from the repository root)

gen_hooks.py cannot pair a registry name that has several rows or several library symbols
(overloads share one undecorated name). This looks at each such group: when the group has as
many reconstructed rows as library symbols, every function on both sides returns with a single
`ret N`, and all N differ within the group, row and symbol with the same N are one function.
Groups that do not match completely are left out. Rows are inferred from argument bytes only.
"""
import sys,struct,collections,csv,re,ctypes,pefile,capstone
from capstone import x86 as X
import os; sys.path.insert(0,os.path.dirname(os.path.abspath(__file__))); import hook_safety as H
dh=ctypes.WinDLL('dbghelp')
def und(s):
    b=ctypes.create_string_buffer(4096); return b.value.decode('latin1') if dh.UnDecorateSymbolName(s.encode(),b,4096,0x1000) else None
EXE,LIB,SYMS,OUT=sys.argv[1:5]
pe=pefile.PE(EXE,fast_load=True); base=pe.OPTIONAL_HEADER.ImageBase
sizes={int(r['va'],16):int(r['size']) for r in csv.DictReader(open('data/target/functions.csv',encoding='utf-8'))}
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); md.detail=True
def rets(code,va):
    out=set()
    for ins in md.disasm(code,va):
        if ins.id==X.X86_INS_INT3: break
        if ins.id==X.X86_INS_RET: out.add(ins.operands[0].imm if ins.operands else 0)
    return out
import os; sys.path.insert(0,os.path.dirname(os.path.abspath(__file__))); from gen_hooks import plain_ctor
nkey=lambda n:n.replace(' ','').replace('unsignedshort','char16_t')   # as in gen_hooks.py
rows=list(csv.DictReader(open('symbols/functions.csv',encoding='utf-8')))
reg=collections.defaultdict(list)
for r in rows:
    if r['status']=='reconstructed': reg[nkey(r['name'])].append(int(r['va'],16))
syms=[l.split()[1] for l in open(SYMS) if re.match(r'\s+[0-9A-F]{5,8} \?',l)]
by=collections.defaultdict(set)
for s in set(syms):
    n=und(s)
    if n: by[nkey(plain_ctor(n))].add(s)
amb={n for n,v in reg.items() if n in by and (len(v)>1 or len(by[n])>1)}
want={s for n in amb for s in by[n]}
print('ambiguous names',len(amb),'rows',sum(len(reg[n]) for n in amb),'symbols',len(want))
lret={}
for mname,body in H.members(LIB):
    p=H.parse_obj(body)
    if not p: continue
    secs,sy=p
    nsec=struct.unpack_from('<H',body,2)[0]; optsz=struct.unpack_from('<H',body,16)[0]
    raw=[struct.unpack_from('<8sIIIIIIHHI',body,20+optsz+i*40) for i in range(nsec)]
    for s in sy:
        if not s: continue
        name,value,sect,typ,cls=s
        if sect>0 and cls==2 and name in want and raw[sect-1][9]&0x20 and name not in lret:
            _,vs,va,rawsz,rawptr,*_=raw[sect-1]
            lret[name]=rets(body[rawptr+value:rawptr+rawsz],0)
res=collections.Counter(); out=[]
for n in amb:
    O={va:rets(pe.get_data(va-base,sizes[va]),va) for va in reg[n] if va in sizes}
    L={s:lret.get(s) for s in by[n]}
    if len(O)!=len(reg[n]) or any(v is None for v in L.values()): res['missing code']+=1; continue
    if any(len(v)!=1 for v in O.values()) or any(len(v)!=1 for v in L.values()): res['no single ret']+=1; continue
    o={va:next(iter(v)) for va,v in O.items()}; l={s:next(iter(v)) for s,v in L.items()}
    co=collections.Counter(o.values()); cl=collections.Counter(l.values())
    if len(o)==len(l) and all(v==1 for v in co.values()) and co==cl:
        for va,r in o.items(): out.append((va,[s for s,x in l.items() if x==r][0],n,r))
        res['matched']+=1
    else: res['not matched']+=1
print(dict(res),'pairs',len(out))
with open(OUT,'w',newline='\n',encoding='utf-8') as f:
    f.write('va\tsymbol\tevidence\n')
    for va,s,n,r in sorted(out): f.write('0x%08X\t%s\tonly member of its name group with ret %d\n'%(va,s,r))
