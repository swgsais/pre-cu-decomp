#!/usr/bin/env python3
"""Map data symbols of the rebuilt library to their addresses in the original executable.

usage: hook_global_map.py <original-exe> <swgclient_recomp.lib> <out.tsv>   (run from the repository root)

Needs build/hooks/pairs.txt (gen_hooks.py --pairs-only) and data/target/functions.csv.
Observed per paired function: the ordered distinct absolute addresses in writable data that the
original uses, and the ordered distinct (symbol, addend) data relocations of the rebuilt copy.
A vote is strong when, after removing symbols that are already mapped, exactly one unknown is
left on each side. A symbol is mapped when it has two or more strong votes and at least 80% of
them agree. A second stage maps a symbol to the one address that at least 90% of the paired
functions using it also use (three or more users, no other address in more than half of them);
it also looks at read-only data, where constants live. A third stage splits both orders at the
symbols that are already mapped and compares the stretches in between: a stretch with the same
number of unknowns on both sides gives one vote per position. Two agreeing votes map a symbol
(80% rule as above); a single vote does when nothing contradicts it and the symbol was the only
unknown in its stretch. A vote only counts when both functions use the symbol the same way:
taken by address or as a memory operand, the same operand sizes, as a float or not, written or
not. In every stage the original's addresses that hold text are left out (this compiler kept
string literals in writable data), and a mapping is dropped when the initial values rule it
out: ours zero and the original not, or two different values on a single vote. Dropped rows go
to <out>_rejected.tsv.
Rows are inferred, not observed: see docs/findings/2026-12-26-data-binding.md.
"""
import sys,struct,collections,csv,pefile,capstone
from capstone import x86 as X
import os; sys.path.insert(0,os.path.dirname(os.path.abspath(__file__))); import hook_safety as H
EXE,LIB,OUT=sys.argv[1:4]
pe=pefile.PE(EXE,fast_load=True); base=pe.OPTIONAL_HEADER.ImageBase
W=[(base+s.VirtualAddress,base+s.VirtualAddress+max(s.Misc_VirtualSize,s.SizeOfRawData)) for s in pe.sections if s.Characteristics&0x80000000 and not s.Characteristics&0x20]
inw=lambda v:any(a<=v<b for a,b in W)
D=[(base+s.VirtualAddress,base+s.VirtualAddress+max(s.Misc_VirtualSize,s.SizeOfRawData)) for s in pe.sections if not s.Characteristics&0x20]
ind=lambda v:any(a<=v<b for a,b in D)
sizes={int(r['va'],16):int(r['size']) for r in csv.DictReader(open('data/target/functions.csv',encoding='utf-8'))}
P={l.split()[1]:int(l.split()[0],16) for l in open('build/hooks/pairs.txt')}
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); md.detail=True
IMG=[(base+s.VirtualAddress,max(s.Misc_VirtualSize,s.SizeOfRawData),s.get_data()[:s.SizeOfRawData]) for s in pe.sections]
def obytes(va,n):
    """n bytes of the original image at va as the file initialises them (zero past the raw data)"""
    for a,size,raw in IMG:
        if a<=va<a+size:
            b=raw[va-a:va-a+n]; return b+b'\0'*(n-len(b))
    return b'\0'*n
PRINT=set(range(0x20,0x7f))|{9,10,13}
_txt={}
def istext(va):
    """True when the original holds a string literal here. This compiler kept string literals in
    writable data, so the original uses their addresses like those of variables; the rebuilt
    code names them `??_C@` and they are no data symbols."""
    r=_txt.get(va)
    if r is None:
        b=obytes(va,64); k=0
        while k<len(b) and b[k] in PRINT: k+=1
        r=k>=4 or (k==3 and b[3]==0)
        if not r:
            k=0
            while 2*k+1<len(b) and b[2*k] in PRINT and b[2*k+1]==0: k+=1
            r=k>=3
        _txt[va]=r
    return r
OSIG={}     # (function va, address) -> how the function uses it, see adduse()
def isflt(ins):
    m=ins.mnemonic
    return (m[0]=='f' and not m.startswith('fx')) or m.startswith('cvt') or (m.endswith(('ss','sd','ps','pd')) and m!='lss')
def adduse(d,key,ins,o):
    """Add one use to d[key] = [kinds, memory operand sizes, used as a float, written]."""
    u=d.setdefault(key,[set(),set(),False,False])
    if o.type==X.X86_OP_IMM: u[0].add('imm')
    else:
        u[0].add('mem'); u[1].add(o.size)
        if isflt(ins): u[2]=True
        if o.access&2: u[3]=True
def orig(va,inw=inw):
    out=[]
    for ins in md.disasm(pe.get_data(va-base,sizes[va]),va):
        if ins.id==X.X86_INS_INT3: break
        for o in ins.operands:
            v=o.imm&0xffffffff if o.type==X.X86_OP_IMM else (o.mem.disp&0xffffffff if o.type==X.X86_OP_MEM else None)
            if v is not None and inw(v) and not istext(v):
                if v not in out: out.append(v)
                adduse(OSIG,(va,v),ins,o)
    return out
def libsig(code,at):
    """uses of each (symbol, addend) in a rebuilt function; `at`: relocation offset -> (symbol, addend)"""
    out={}
    for ins in md.disasm(code,0):
        e=ins.encoding
        if e.disp_offset and ins.address+e.disp_offset in at:
            for o in ins.operands:
                if o.type==X.X86_OP_MEM: adduse(out,at[ins.address+e.disp_offset],ins,o); break
        if e.imm_offset and ins.address+e.imm_offset in at:
            for o in ins.operands:
                if o.type==X.X86_OP_IMM: adduse(out,at[ins.address+e.imm_offset],ins,o); break
    return out
# library: function section -> ordered data relocations
import re
TSIZE={'_N':1,'D':1,'E':1,'C':1,'F':2,'G':2,'H':4,'I':4,'J':4,'K':4,'M':4,'N':8,'_J':8,'_K':8,'W4':4,'P':4,'Q':4}
def tsize(name):
    """size of a variable of a built-in type, from its decorated name; None for classes"""
    m=re.search(r'@@[0-3](_N|_J|_K|W4|[CDEFGHIJKMNPQ])',name)
    return TSIZE[m.group(1)] if m else None
REJ={}
def badvalue(n,v,multi):
    """Why the initial value at v rules the mapping out, or None. `multi`: two or more votes."""
    if istext(v): return 'the original holds text there'
    if n not in LINIT: return None
    lb,rel=LINIT[n]; ob=obytes(v,len(lb)); idx=[i for i in range(len(lb)) if i not in rel]
    if not idx: return None
    lz=all(lb[i]==0 for i in idx); oz=all(ob[i]==0 for i in idx)
    if lz and not oz: return 'ours starts as zero, the original does not'
    if not lz and not oz and any(lb[i]!=ob[i] for i in idx) and not multi: return 'different initial value and a single vote'
    if not lz and oz and not multi and tsize(n): return 'ours starts non-zero, the original as zero, and a single vote'
    return None
F={}; ddef=set(); allobj=0; LSIG={}; LINIT={}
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
            if not ch&0x20 and name not in LINIT:
                _,_,_,rawsz,rawptr,relptr,_,nrel,_,_=raw[sect-1]
                nxt=min([x[1] for x in syms if x and x[2]==sect and x[1]>value]+[rawsz])
                size=max(1,min(tsize(name) or nxt-value,nxt-value,16))
                if ch&0x80 or rawptr==0: LINIT[name]=(b'\0'*size,frozenset())
                else:
                    rel=set()
                    for r in range(nrel):
                        off=struct.unpack_from('<I',body,relptr+r*10)[0]
                        rel|={off-value+k for k in range(4)}
                    LINIT[name]=(body[rawptr+value:rawptr+value+size],frozenset(rel))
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
        if rl:
            start=[v for nm,v,sc,_,cl in (x for x in syms if x) if nm==name and sc==sect][0]
            LSIG[name]=libsig(body[rawptr+start:rawptr+rawsz],{off-start:(n,add) for off,n,_,add in rl})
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
        if k>=2 and k>=0.8*sum(c.values()):
            w=badvalue(n,v,True)
            if w: REJ[n]=(v,w)
            else: M[n]=v; new+=1
    print('round',rnd,'mapped',len(M),'new',new)
    if not new: break
# Second stage, for symbols the first stage left out (constants in read-only data, symbols that
# never stand alone): the address that nearly every paired function using the symbol also uses.
use=collections.defaultdict(list)
for va,name,O,U in PAIRS:
    todo={(n,add) for n,add in U if n not in M}
    if not todo: continue
    taken={M[n]+add for n,add in U if n in M}
    oa=[v for v in orig(va,ind) if v not in taken]
    for n,add in todo: use[n].append({v-add for v in oa})
M2={}
claimed=set(M.values())
for n,sets in use.items():
    if len(sets)<3: continue
    c=collections.Counter(v for s in sets for v in s)
    top=c.most_common(2)
    if not top: continue
    if top[0][1]>=0.9*len(sets) and (len(top)==1 or top[1][1]<=0.5*len(sets)) and top[0][0] not in claimed:
        w=badvalue(n,top[0][0],False)
        if w: REJ[n]=(top[0][0],w)
        else: M2[n]=(top[0][0],top[0][1],len(sets))
d2=collections.Counter(v for v,_,_ in M2.values())
M2={n:t for n,t in M2.items() if d2[t[0]]==1}
print('second stage mapped',len(M2))
# Third stage: stretches between mapped symbols.
K=dict(M); K.update({n:t[0] for n,t in M2.items()})
mp=os.path.join(os.path.dirname(OUT) or '.','global_manual.tsv')
if os.path.exists(mp):
    for l in open(mp,encoding='utf-8').read().splitlines()[1:]:
        c=l.split('\t')
        if len(c)>1 and c[1].startswith('0x'): K.setdefault(c[0],int(c[1],16))
taken=set(K.values()); M3={}
def stretches(O,U):
    oi={v:i for i,v in enumerate(O)}; keep=[]; last=-1
    for j,(n,add) in enumerate(U):
        i=oi.get(K[n]+add) if n in K else None
        if i is not None and i>last: keep.append((j,i)); last=i
    pj=pi=-1
    for j,i in keep+[(len(U),len(O))]:
        us=U[pj+1:j]; os_=[v for v in O[pi+1:i] if v not in taken]
        if us and len(us)==len(os_) and all(n not in K for n,_ in us): yield os_,us
        pj,pi=j,i
def samesig(name,va,n,add,v):
    a=LSIG.get(name,{}).get((n,add)); b=OSIG.get((va,v))
    return a is not None and b is not None and a==b
for rnd in range(8):
    v3=collections.defaultdict(collections.Counter); alone=set()
    for va,name,O,U in PAIRS:
        for os_,us in stretches(O,U):
            for (n,add),v in zip(us,os_):
                if samesig(name,va,n,add,v):
                    v3[n][v-add]+=1
                    if len(us)==1: alone.add((n,v-add))
                else: v3[n][None]+=1
    new={}
    for n,c in v3.items():
        (v,k),=c.most_common(1)
        if v is None: continue
        if k>=2 and k>=0.8*sum(c.values()): new[n]=(v,'%d of %d stretch votes'%(k,sum(c.values())),True)
        elif k==1 and len(c)==1 and (n,v) in alone: new[n]=(v,'one vote, the only unknown between mapped symbols',False)
    d=collections.Counter(t[0] for t in new.values())
    new={n:t for n,t in new.items() if d[t[0]]==1 and t[0] not in taken}
    for n,(v,why,multi) in list(new.items()):
        w=badvalue(n,v,multi)
        if w: REJ[n]=(v,w); del new[n]
    print('third stage round',rnd,'new',len(new))
    if not new: break
    M3.update({n:t[:2] for n,t in new.items()}); K.update({n:t[0] for n,t in new.items()}); taken|={t[0] for t in new.values()}
one=0
with open(OUT,'w',newline='\n') as f:
    f.write('symbol\tva\tstrong\tother_strong\tweak_agree\n')
    for n,v in sorted(M.items(),key=lambda x:x[1]):
        f.write('%s\t0x%08X\t%d\t%d\t%d\n'%(n,v,votes[n][v],sum(votes[n].values())-votes[n][v],weak[n][v]))
    for n,c in votes.items():
        if n in M: continue
        (v,k),=c.most_common(1)
        if k==1 and len(c)==1 and weak[n][v]>=1 and n not in M2 and n not in M3 and v not in taken and not badvalue(n,v,False): f.write('%s\t0x%08X\t1\t0\t%d\n'%(n,v,weak[n][v])); one+=1
    for n,(v,k,t) in sorted(M2.items(),key=lambda x:x[1]):
        f.write('%s\t0x%08X\t%d\t0\tshared by %d of %d users\n'%(n,v,max(k,2),k,t))
    for n,(v,why) in sorted(M3.items(),key=lambda x:x[1]):
        f.write('%s\t0x%08X\t2\t0\t%s\n'%(n,v,why))
print('mapped strong',len(M),'single vote with weak support',one,'symbols with any vote',len(votes),'distinct data symbols',len({n for _,_,_,U in PAIRS for n,_ in U}))
with open(os.path.splitext(OUT)[0]+'_rejected.tsv','w',newline='\n') as f:
    f.write('symbol\tva\treason\n')
    for n,(v,w) in sorted(REJ.items()):
        if n not in K: f.write('%s\t0x%08X\t%s\n'%(n,v,w))
print('rejected by initial value',sum(1 for n in REJ if n not in K))
dup=collections.Counter(M.values()); print('addresses claimed by 2+ symbols',sum(1 for v,k in dup.items() if k>1))
