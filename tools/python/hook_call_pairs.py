#!/usr/bin/env python3
"""Pair rebuilt functions with their originals by the calls that paired functions make.

usage: hook_call_pairs.py <original-exe> <swgclient_recomp.lib> <out.tsv>   (run from the repository root)

Needs build/hooks/pairs.txt (gen_hooks.py --pairs-only) and data/target/functions.csv.
Observed per paired function: the ordered distinct targets of its direct calls and tail jumps in
the original, and the ordered distinct C++ symbols its rebuilt copy calls. Both orders are split
at the callees that are already paired; a stretch with the same number of unknowns on both
sides gives one vote per position. A symbol is paired with an address when two or more votes
name it and at least 80% of its votes agree (one vote is enough when the registry already gives
that address the same name), the address starts a function that belongs to no
other pair, and both functions remove the same number of argument bytes.

The registry is then asked about the address. Same name there: the vote confirms the name, and
the row can be hooked when it is `reconstructed` (kind `hook`), else calls are only sent to the
original (kind `reverse`). No row or an unnamed row: kind `reverse`. Another name: dropped.
Symbols the library does not define get kind `bind` (the call goes to the original).
Rows are inferred from call sites; pairs listed in an earlier <out.tsv> are worked out again.
"""
import sys,os,struct,collections,csv,ctypes,pefile,capstone
from capstone import x86 as X
sys.path.insert(0,os.path.dirname(os.path.abspath(__file__))); import hook_safety as H
EXE,LIB,OUT=sys.argv[1:4]
dh=ctypes.WinDLL('dbghelp')
def und(s):
    b=ctypes.create_string_buffer(4096); return b.value.decode('latin1') if dh.UnDecorateSymbolName(s.encode(),b,4096,0x1000) else s
nkey=lambda n:n.replace(' ','').replace('unsignedshort','char16_t')   # as in gen_hooks.py
pe=pefile.PE(EXE,fast_load=True); base=pe.OPTIONAL_HEADER.ImageBase
sizes={int(r['va'],16):int(r['size']) for r in csv.DictReader(open('data/target/functions.csv',encoding='utf-8'))}
old=set()
if os.path.exists(OUT):
    old={l.split('\t')[1] for l in open(OUT,encoding='utf-8').read().splitlines()[1:]}
P={l.split()[1]:int(l.split()[0],16) for l in open('build/hooks/pairs.txt') if l.split()[1] not in old}
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); md.detail=True
def ocalls(va):
    out=[]; end=va+sizes[va]
    for ins in md.disasm(pe.get_data(va-base,sizes[va]),va):
        if ins.id==X.X86_INS_INT3: break
        if ins.id in (X.X86_INS_CALL,X.X86_INS_JMP) and ins.operands and ins.operands[0].type==X.X86_OP_IMM:
            t=ins.operands[0].imm&0xffffffff
            if (ins.id==X.X86_INS_CALL or not va<=t<end) and t not in out: out.append(t)
    return out
def rets(code,va):
    out=set()
    for ins in md.disasm(code,va):
        if ins.id==X.X86_INS_INT3: break
        if ins.id==X.X86_INS_RET: out.add(ins.operands[0].imm if ins.operands else 0)
    return out
F={}; defined=set(); CODE={}
for mname,body in H.members(LIB):
    p=H.parse_obj(body)
    if not p: continue
    secs,syms=p
    nsec=struct.unpack_from('<H',body,2)[0]; optsz=struct.unpack_from('<H',body,16)[0]
    raw=[struct.unpack_from('<8sIIIIIIHHI',body,20+optsz+i*40) for i in range(nsec)]
    for s in syms:
        if not s: continue
        name,value,sect,typ,cls=s
        if not (sect>0 and cls==2 and raw[sect-1][9]&0x20): continue
        _,vs,va,rawsz,rawptr,relptr,_,nrel,_,ch=raw[sect-1]
        defined.add(name)
        if name not in P:
            CODE.setdefault(name,body[rawptr+value:rawptr+rawsz])
        elif name not in F:
            rl=[]
            for r in range(nrel):
                off,sx,t=struct.unpack_from('<IIH',body,relptr+r*10)
                if t==0x14 and syms[sx] is not None:        # REL32: a call or a tail jump
                    rl.append((off,syms[sx][0] if syms[sx][4]==2 else None))
            seq=[]
            for off,n2 in sorted(rl):
                if n2 is None: seq.append(('static',mname,off))      # a file-local callee keeps its place
                elif n2.startswith('?') and n2 not in seq: seq.append(n2)
            F[name]=seq
PAIRS=[(P[n],n,ocalls(P[n]),seq) for n,seq in F.items() if P[n] in sizes and seq]
print('paired functions with calls',len(PAIRS))
K=dict(P)
def known(n): return isinstance(n,str) and n in K
def stretches(O,U):
    oi={v:i for i,v in enumerate(O)}; keep=[]; last=-1
    for j,n in enumerate(U):
        i=oi.get(K[n]) if known(n) else None
        if i is not None and i>last: keep.append((j,i)); last=i
    pj=pi=-1
    for j,i in keep+[(len(U),len(O))]:
        us=U[pj+1:j]; os_=O[pi+1:i]
        if us and len(us)==len(os_) and not any(known(n) for n in us): yield os_,us
        pj,pi=j,i
def retok(n,v):
    if n not in CODE: return True
    a=rets(CODE[n],0); b=rets(pe.get_data(v-base,sizes[v]),v)
    return not a or not b or a==b
R={int(r['va'],16):r for r in csv.DictReader(open('symbols/functions.csv',encoding='utf-8'))}
NEW={}; rej=collections.Counter()
for rnd in range(8):
    own=set(K.values()); votes=collections.defaultdict(collections.Counter)
    for va,name,O,U in PAIRS:
        for os_,us in stretches(O,U):
            for n,v in zip(us,os_):
                if isinstance(n,str): votes[n][v]+=1
    new={}
    for n,c in votes.items():
        (v,k),=c.most_common(1)
        if v not in sizes: continue
        if k<2 or k<0.8*sum(c.values()):
            # one vote is enough when the registry already gives that address the same name
            if not (len(c)==1 and v in R and nkey(R[v]['name'])==nkey(und(n))): continue
        if v in own: rej['address belongs to another pair']+=1
        elif not retok(n,v): rej['argument bytes differ']+=1
        else: new[n]=(v,k,sum(c.values()))
    d=collections.Counter(t[0] for t in new.values())
    rej['two symbols, one address']+=sum(1 for t in new.values() if d[t[0]]>1)
    new={n:t for n,t in new.items() if d[t[0]]==1}
    print('round',rnd,'accepted',len(new))
    if not new: break
    NEW.update(new); K.update({n:t[0] for n,t in new.items()})
kinds=collections.Counter(); rows=[]
for n,(v,k,t) in NEW.items():
    r=R.get(v); ev='%d of %d call-site votes'%(k,t)
    if r is None: kind='reverse'; ev+='; no registry row'
    elif nkey(r['name'])==nkey(und(n)):
        kind='hook' if r['status']=='reconstructed' else 'reverse'; ev+='; registry has the same name'
    elif r['name'].startswith(('pc_','FUN_','sub_')): kind='reverse'; ev+='; registry row is unnamed'
    else: rej['registry has another name']+=1; continue
    if n not in defined: kind='bind'
    kinds[kind]+=1; rows.append((v,n,kind,ev))
with open(OUT,'w',newline='\n',encoding='utf-8') as f:
    f.write('va\tsymbol\tkind\tevidence\n')
    for v,n,kind,ev in sorted(rows): f.write('0x%08X\t%s\t%s\t%s\n'%(v,n,kind,ev))
print('pairs',len(rows),dict(kinds),'dropped',dict(rej))
