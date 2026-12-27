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
A guard stage runs before the third: the flag word that guards a function's local statics
(`?$S<n>@...`, one bit per static, compiled with /Zc:threadSafeInit- as the original was) maps to
the original's flag word when both functions hold the same number of such words in the same
order and test and set the same bits in each. The statics of such a function then map by their
position in it on a single vote.
Rows are inferred, not observed: see docs/findings/2026-12-26-data-binding.md.
"""
import sys,struct,collections,csv,pefile,capstone,re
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
    if ins.id==X.X86_INS_LEA: u[0].add('imm')     # lea takes the address, like a constant does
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
TSIZE={'_N':1,'D':1,'E':1,'C':1,'F':2,'G':2,'H':4,'I':4,'J':4,'K':4,'M':4,'N':8,'_J':8,'_K':8,'W4':4,'P':4,'Q':4}
def tsize(name):
    """size of a variable of a built-in type, from its decorated name; None for classes"""
    m=re.search(r'@@[0-3](_N|_J|_K|W4|[CDEFGHIJKMNPQ])',name)
    return TSIZE[m.group(1)] if m else None
REJ={}
def badvalue(n,v,multi):
    """Why the initial value at v rules the mapping out, or None. `multi`: two or more votes."""
    if istext(v): return 'the original holds text there'
    if re.match(rb'\.[?PAH_MNKJI]',obytes(v+8,2)): return 'a type descriptor of the original'
    if v==0x01908090: return 'the empty string every default text points to'
    if n not in LINIT: return None
    lb,rel=LINIT[n]; ob=obytes(v,len(lb)); idx=[i for i in range(len(lb)) if i not in rel]
    if not idx: return None
    lz=all(lb[i]==0 for i in idx); oz=all(ob[i]==0 for i in idx)
    if lz and not oz: return 'ours starts as zero, the original does not'
    if not lz and not oz and any(lb[i]!=ob[i] for i in idx) and not multi: return 'different initial value and a single vote'
    if not lz and oz and not multi and tsize(n): return 'ours starts non-zero, the original as zero, and a single vote'
    return None
F={}; ddef=set(); allobj=0; LSIG={}; LINIT={}; SDEF=collections.Counter()
TEXT={}   # string literal symbol (`??_C@...`) -> its bytes, for the text-anchor stage
GRE=re.compile(r'^\?\$S\d+@'); LCODE={}   # LCODE: functions that use a local-static guard word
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
        # File-private data (storage class 3: anonymous namespaces, statics of a function) counts too,
        # as long as its decorated name is defined in one object only (checked after the loop).
        if sect>0 and name.startswith('??_C@') and name not in TEXT:
            TEXT[name]=body[raw[sect-1][4]+value:raw[sect-1][4]+raw[sect-1][3]]
        priv=sect>0 and cls==3 and name.startswith('?') and not raw[sect-1][9]&0x20 and raw[sect-1][9]&0x80000000
        if priv: SDEF[name]+=1
        if sect>0 and (cls==2 or priv):
            ch=raw[sect-1][9]
            if ch&0x20: code[sect]=name
            elif ch&0x80000000 and not priv: ddef.add(name)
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
            if any(GRE.match(n) for _,n,_,_ in rl):
                LCODE[name]=(body[rawptr+start:rawptr+rawsz],{off-start:(n,add) for off,n,_,add in rl if GRE.match(n)})
ddef|={n for n,k in SDEF.items() if k==1 and n not in ddef}
print('file-private data symbols',sum(1 for k in SDEF.values() if k==1),'ambiguous',sum(1 for k in SDEF.values() if k>1))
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
# Guard stage: the flag words of local statics.
HI={X.X86_REG_AH,X.X86_REG_BH,X.X86_REG_CH,X.X86_REG_DH}
FLOW={capstone.CS_GRP_JUMP,capstone.CS_GRP_CALL,capstone.CS_GRP_RET}
def bitop(ins,shift=0,consts={}):
    """the single bit a `test` or `or` works on, else None. The bit is an immediate, or sits in a
    register loaded with a constant just before (`mov al, 1` / `test al, cl` / `or dl, al`)."""
    if ins.id not in (X.X86_INS_TEST,X.X86_INS_OR) or len(ins.operands)!=2: return None
    a,b=ins.operands
    if b.type==X.X86_OP_IMM: m=b.imm&0xffffffff; r=a
    elif b.type==X.X86_OP_REG and b.reg in consts: m=consts[b.reg]; r=b
    elif a.type==X.X86_OP_REG and a.reg in consts and b.type==X.X86_OP_REG and ins.id==X.X86_INS_TEST: m=consts[a.reg]; r=a
    else: return None
    if r.type==X.X86_OP_REG and r.reg in HI: m<<=8
    m<<=shift
    return (ins.id==X.X86_INS_TEST,m) if m and m&(m-1)==0 else None
def guards(seq):
    """seq: [(instruction, key or None)], key names the flag word the instruction refers to (with
    a byte offset). Ordered {word: (bits tested, bits set)}."""
    out={}; cs=[]; cur={}
    for ins,key in seq:           # registers that hold a constant before each instruction
        cs.append(dict(cur))
        if FLOW.intersection(ins.groups):
            if ins.id==X.X86_INS_JMP or not capstone.CS_GRP_JUMP in ins.groups: cur={}   # a conditional jump falls through with the registers as they are
        elif ins.operands and ins.operands[0].type==X.X86_OP_REG and ins.id not in (X.X86_INS_TEST,X.X86_INS_CMP,X.X86_INS_PUSH):
            o=ins.operands
            if ins.id==X.X86_INS_MOV and o[1].type==X.X86_OP_IMM: cur[o[0].reg]=o[1].imm&0xffffffff
            else: cur.pop(o[0].reg,None)
    for i,(ins,key) in enumerate(seq):
        if key is None: continue
        word,off=key; t=out.setdefault(word,(set(),set()))
        b=bitop(ins,8*off,cs[i])
        if b: t[0 if b[0] else 1].add(b[1]); continue
        if ins.id!=X.X86_INS_MOV or len(ins.operands)!=2: t[0].add(None); continue   # used some other way
        if ins.operands[0].type==X.X86_OP_REG:      # read: a test follows before the next branch
            for j in range(i+1,min(i+9,len(seq))):
                a=seq[j][0]; b=bitop(a,8*off,cs[j])
                if b and b[0] and a.operands[0].type==X.X86_OP_REG: t[0].add(b[1])
                if FLOW.intersection(a.groups): break
        elif ins.operands[0].type==X.X86_OP_MEM:    # write: an or came before it
            for j in range(i-1,max(-1,i-9),-1):
                a=seq[j][0]
                if FLOW.intersection(a.groups): break
                b=bitop(a,8*off,cs[j])
                if b and not b[0] and a.operands[0].type==X.X86_OP_REG: t[1].add(b[1]); break
    return out
def oguards(va):
    seq=[]
    for ins in md.disasm(pe.get_data(va-base,sizes[va]),va):
        if ins.id==X.X86_INS_INT3: break
        key=None
        for o in ins.operands:
            if o.type==X.X86_OP_MEM and o.mem.base==0 and o.mem.index==0 and inw(o.mem.disp&0xffffffff): key=(o.mem.disp&0xffffffff,0)
        seq.append((ins,key))
    g=guards(seq)
    return [(w,frozenset(t)) for w,(t,r) in g.items() if t and t==r and None not in t]
def lguards(name):
    code,at=LCODE[name]; seq=[]
    for ins in md.disasm(code,0):
        e=ins.encoding; key=None
        if e.disp_offset and ins.address+e.disp_offset in at:
            n,add=at[ins.address+e.disp_offset]
            if 0<=add<4: key=(n,add)
        seq.append((ins,key))
    return [(w,frozenset(t)) for w,(t,r) in guards(seq).items() if t and t==r and None not in t],len({n for n,_ in at.values()})
gv=collections.defaultdict(collections.Counter); GOK=set(); gseen=0
for va,name,O,U in PAIRS:
    if name not in LCODE: continue
    gseen+=1
    lg,nwords=lguards(name); og=oguards(va)
    if os.environ.get('GDBG') and os.environ['GDBG'] in name: print('GDBG',name[:60],hex(va),nwords,[(n[:12],sorted(t)) for n,t in lg],[(hex(v),sorted(t)) for v,t in og])
    if len(lg)!=nwords or len(lg)!=len(og) or any(a[1]!=b[1] for a,b in zip(lg,og)): continue
    GOK.add(name)
    for (n,_),(v,_) in zip(lg,og): gv[n][v]+=1
MG={}
for n,c in gv.items():
    if len(c)==1 and not badvalue(n,next(iter(c)),False): MG[n]=next(iter(c))
dg=collections.Counter(MG.values()); known=set(M.values())|{t[0] for t in M2.values()}
MG={n:v for n,v in MG.items() if dg[v]==1 and v not in known}
print('guard stage: functions with a guard word',gseen,'agreeing',len(GOK),'guard words mapped',len(MG))
# Constants placed by their text (hook_text_map.py) are certain: a vote that says otherwise goes.
TX={}; tp=os.path.join(os.path.dirname(OUT) or '.','text_map.tsv')
if os.path.exists(tp):
    for l in open(tp,encoding='utf-8').read().splitlines()[1:]:
        c=l.split('\t'); TX[c[0]]=int(c[1],16)
_tv=set(TX.values())
M={n:v for n,v in M.items() if n not in TX and v not in _tv}
M2={n:t for n,t in M2.items() if n not in TX and t[0] not in _tv}
MG={n:v for n,v in MG.items() if n not in TX and v not in _tv}
# Third stage: stretches between mapped symbols.
K=dict(TX); K.update(M); K.update({n:t[0] for n,t in M2.items()}); K.update(MG)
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
    v3=collections.defaultdict(collections.Counter); alone=set(); own=set()
    for va,name,O,U in PAIRS:
        for os_,us in stretches(O,U):
            for (n,add),v in zip(us,os_):
                if samesig(name,va,n,add,v):
                    v3[n][v-add]+=1
                    if len(us)==1: alone.add((n,v-add))
                    if name in GOK and '??'+name[1:] in n: own.add((n,v-add))
                else: v3[n][None]+=1
    new={}
    for n,c in v3.items():
        (v,k),=c.most_common(1)
        if v is None: continue
        if k>=2 and k>=0.8*sum(c.values()): new[n]=(v,'%d of %d stretch votes'%(k,sum(c.values())),True)
        elif k==1 and len(c)==1 and (n,v) in alone: new[n]=(v,'one vote, the only unknown between mapped symbols',False)
        elif k==1 and len(c)==1 and (n,v) in own: new[n]=(v,'one vote by position in its own function, whose guard bits agree',False)
    d=collections.Counter(t[0] for t in new.values())
    new={n:t for n,t in new.items() if d[t[0]]==1 and t[0] not in taken}
    for n,(v,why,multi) in list(new.items()):
        w=badvalue(n,v,multi)
        if w: REJ[n]=(v,w); del new[n]
    print('third stage round',rnd,'new',len(new))
    if not new: break
    M3.update({n:t[:2] for n,t in new.items()}); K.update({n:t[0] for n,t in new.items()}); taken|={t[0] for t in new.values()}
# Text-anchor stage: a string literal is the same text on both sides, so a literal that a function
# uses once marks the same place in the original and in the rebuilt copy. Between two such places
# (or a place and a mapped symbol) the unknown variables are compared as in the third stage. This
# places the variables of functions that register many options by name, where every call passes one
# variable and its name (CuiPreferences::install 0x0090FA10: about 80 calls).
import difflib
def tkey(b,wide):
    if wide:
        k=0
        while k+1<len(b) and (b[k] or b[k+1]): k+=2
        return bytes(b[:k+2])
    k=b.find(b'\0'); return bytes(b[:k+1] if k>=0 else b)
def oseq(va):
    out=[]; seen=set()
    for ins in md.disasm(pe.get_data(va-base,sizes[va]),va):
        if ins.id==X.X86_INS_INT3: break
        for o in ins.operands:
            v=o.imm&0xffffffff if o.type==X.X86_OP_IMM else (o.mem.disp&0xffffffff if o.type==X.X86_OP_MEM else None)
            if v is None or v in seen or not ind(v): continue
            if istext(v):
                b=obytes(v,512); seen.add(v); out.append(('T',tkey(b,len(b)>3 and b[1]==0 and b[3]==0),v))
            elif inw(v): seen.add(v); out.append(('V',v,v))
    return out
def lseq(name):
    out=[]; seen=set()
    for off,n,sect,add in F[name]:
        if (n,add) in seen: continue
        if n.startswith('??_C@'):
            if n in TEXT and add==0: seen.add((n,add)); out.append(('T',tkey(TEXT[n],n.startswith('??_C@_1')),None))
        elif isdata(n,sect): seen.add((n,add)); out.append(('V',(n,add),None))
    return out
SEQ={}
M4={}
EV4={}   # (symbol, address) -> [(function, text before, text after, unknowns in the stretch)], for review
for rnd in range(8):
    v4=collections.defaultdict(collections.Counter); alone4=set()
    for va,name,O,U in PAIRS:
        if name not in SEQ: SEQ[name]=(oseq(va),lseq(name))
        A,B=SEQ[name]
        ta=collections.Counter(k for t,k,_ in A if t=='T'); tb=collections.Counter(k for t,k,_ in B if t=='T')
        ka={K[n]+add for t,(k),_ in B if t=='V' for n,add in [k] if n in K}
        ia=[('T',k) if t=='T' and ta[k]==1 and tb[k]==1 else ('K',k) if t=='V' and k in ka else ('a',i) for i,(t,k,_) in enumerate(A)]
        ib=[('T',k) if t=='T' and ta[k]==1 and tb[k]==1 else ('K',K[k[0]]+k[1]) if t=='V' and k[0] in K else ('b',j) for j,(t,k,_) in enumerate(B)]
        if not any(x[0]=='T' for x in ia): continue
        match=[(-1,-1,'K')]
        for i,j,n in difflib.SequenceMatcher(None,ia,ib,autojunk=False).get_matching_blocks():
            for d in range(n): match.append((i+d,j+d,ia[i+d][0]))
        match.append((len(A),len(B),'K'))
        for (i0,j0,k0),(i1,j1,k1) in zip(match,match[1:]):
            if k0!='T' and k1!='T': continue                    # no text on either side: the third stage's case
            os_=[k for t,k,_ in A[i0+1:i1] if t=='V' and k not in taken and k not in ka]
            us=[k for t,k,_ in B[j0+1:j1] if t=='V' and k[0] not in K]
            if not us or len(us)!=len(os_): continue
            for (n,add),v in zip(us,os_):
                if samesig(name,va,n,add,v):
                    v4[n][v-add]+=1
                    if len(us)==1: alone4.add((n,v-add))
                    EV4.setdefault((n,v-add),[]).append((va,A[i0][1] if k0=='T' else b'',A[i1][1] if k1=='T' else b'',len(us)))
                else: v4[n][None]+=1
    new={}
    for n,c in v4.items():
        (v,k),=c.most_common(1)
        if v is None: continue
        if k>=2 and k>=0.8*sum(c.values()): new[n]=(v,'%d of %d votes between text anchors'%(k,sum(c.values())),True)
        elif k==1 and len(c)==1 and (n,v) in alone4: new[n]=(v,'one vote, the only unknown next to a string literal both functions use once',False)
    d=collections.Counter(t[0] for t in new.values())
    new={n:t for n,t in new.items() if d[t[0]]==1 and t[0] not in taken}
    for n,(v,why,multi) in list(new.items()):
        w=badvalue(n,v,multi)
        if w: REJ[n]=(v,w); del new[n]
    print('text-anchor stage round',rnd,'new',len(new))
    if not new: break
    M4.update({n:t[:2] for n,t in new.items()}); K.update({n:t[0] for n,t in new.items()}); taken|={t[0] for t in new.values()}
if os.environ.get('GM_ANCHOR_DUMP'):
    def show(b):
        t=b.decode('utf-16-le','replace') if len(b)>3 and b[1]==0 else b.decode('latin1')
        return t.rstrip('\0').replace('\t',' ').replace('\n',' ')[:60]
    with open(os.environ['GM_ANCHOR_DUMP'],'w',encoding='utf-8',newline='\n') as f:
        for n,(v,why) in sorted(M4.items(),key=lambda x:x[1]):
            for va,t0,t1,k in EV4.get((n,v),[]):
                f.write('%s\t0x%08X\t0x%08X\t%d\t%s\t%s\n'%(n,v,va,k,show(t0),show(t1)))
if os.environ.get('GM_STATE_DUMP'):
    import pickle
    pickle.dump({'pairs':PAIRS,'lsig':LSIG,'osig':OSIG,'known':K,'taken':taken,'linit':LINIT},open(os.environ['GM_STATE_DUMP'],'wb'))
# Declaration order stage and elimination stage, see hook_data_order.py and hook_data_match.py. GM_LINES names the symbol-to-line list.
M5={}
LINES=os.environ.get('GM_LINES','build/lines.tsv')
if os.path.exists(LINES):
    import hook_data_order as DO
    import hook_data_match as DM
    import hook_joint_match as JM
    IM={}; ip=os.path.join(os.path.dirname(OUT) or '.','init_map.tsv')
    if os.path.exists(ip):
        for l in open(ip,encoding='utf-8').read().splitlines()[1:]: c=l.split('\t'); IM[c[0]]=int(c[1],16)
    ORD=DO.Order(DO.groups(LIB,LINES),PAIRS,LSIG,OSIG)
    for turn in range(6):       # elimination and declaration order feed each other
        got=DO.run(ORD,K,taken,badvalue)
        for step in (0,1):
            M5.update(got); K.update({n:t[0] for n,t in got.items()}); taken|={t[0] for t in got.values()}
            if not step: got=DM.run(ORD,PAIRS,LSIG,OSIG,K,taken,badvalue)
        if got: continue
        got=JM.run(PAIRS,LSIG,OSIG,dict(IM,**K),badvalue,IM)   # hook_joint_match.py: all users of a variable at once
        got={n:t for n,t in got.items() if n not in IM}
        M5.update(got); K.update({n:t[0] for n,t in got.items()}); taken|={t[0] for t in got.values()}
        if not got: break
# A hand-placed symbol keeps its hand-placed address, and one address goes to one symbol:
# the bind step drops every symbol of a shared address, so a weak wrong vote would unbind
# a strong right one. Keep the claimant with at least three times the votes, else none.
MAN={}
if os.path.exists(mp):
    for l in open(mp,encoding='utf-8').read().splitlines()[1:]:
        c=l.split('\t')
        if len(c)>1 and c[1].startswith('0x'): MAN[c[0]]=int(c[1],16)
DROP={n for n,v in M.items() if n in MAN and MAN[n]!=v}
byaddr=collections.defaultdict(list)
for n,v in M.items():
    if n not in DROP: byaddr[v].append(n)
for v,ns in byaddr.items():
    if len(ns)>1:
        ns.sort(key=lambda n:-votes[n][v])
        DROP.update(ns[1:] if votes[ns[0]][v]>=3*votes[ns[1]][v] else ns)
print('dropped: hand-placed elsewhere or weaker claimant of a shared address',len(DROP))
for n in DROP: del M[n]
one=0
with open(OUT,'w',newline='\n') as f:
    f.write('symbol\tva\tstrong\tother_strong\tweak_agree\n')
    for n,v in sorted(M.items(),key=lambda x:x[1]):
        f.write('%s\t0x%08X\t%d\t%d\t%d\n'%(n,v,votes[n][v],sum(votes[n].values())-votes[n][v],weak[n][v]))
    for n,c in votes.items():
        if n in M: continue
        (v,k),=c.most_common(1)
        if k==1 and len(c)==1 and weak[n][v]>=1 and n not in M2 and n not in M3 and n not in M4 and n not in M5 and v not in taken and not badvalue(n,v,False): f.write('%s\t0x%08X\t1\t0\t%d\n'%(n,v,weak[n][v])); one+=1
    for n,(v,k,t) in sorted(M2.items(),key=lambda x:x[1]):
        f.write('%s\t0x%08X\t%d\t0\tshared by %d of %d users\n'%(n,v,max(k,2),k,t))
    for n,v in sorted(MG.items(),key=lambda x:x[1]):
        f.write('%s\t0x%08X\t2\t0\tguard word: same count, order and bits as the original function\n'%(n,v))
    for n,(v,why) in sorted(M3.items(),key=lambda x:x[1]):
        f.write('%s\t0x%08X\t2\t0\t%s\n'%(n,v,why))
    for n,(v,why) in sorted(M4.items(),key=lambda x:x[1]):
        f.write('%s\t0x%08X\t2\t0\t%s\n'%(n,v,why))
    for n,(v,why) in sorted(M5.items(),key=lambda x:x[1]):
        f.write('%s\t0x%08X\t2\t0\t%s\n'%(n,v,why))
print('mapped strong',len(M),'single vote with weak support',one,'symbols with any vote',len(votes),'distinct data symbols',len({n for _,_,_,U in PAIRS for n,_ in U}))
with open(os.path.splitext(OUT)[0]+'_rejected.tsv','w',newline='\n') as f:
    f.write('symbol\tva\treason\n')
    for n,(v,w) in sorted(REJ.items()):
        if n not in K: f.write('%s\t0x%08X\t%s\n'%(n,v,w))
print('rejected by initial value',sum(1 for n in REJ if n not in K))
dup=collections.Counter(M.values()); print('addresses claimed by 2+ symbols',sum(1 for v,k in dup.items() if k>1))
if os.environ.get('GM_WHY_DUMP'):
    # one more stretch pass with everything placed: why is each remaining candidate not taken?
    v5=collections.defaultdict(collections.Counter); ev=collections.defaultdict(list)
    for va,name,O,U in PAIRS:
        for os_,us in stretches(O,U):
            for (n,add),v in zip(us,os_):
                ok=samesig(name,va,n,add,v)
                v5[n][v-add if ok else None]+=1
                ev[n].append((va,v-add,len(us),ok,LSIG.get(name,{}).get((n,add)),OSIG.get((va,v))))
    cand=collections.Counter()
    for n,c in v5.items():
        for v in c:
            if v is not None: cand[v]+=1
    with open(os.environ['GM_WHY_DUMP'],'w',encoding='utf-8',newline='\n') as f:
        for n,c in sorted(v5.items()):
            good={v:k for v,k in c.items() if v is not None}
            if not good: why='signature differs'
            elif len(good)>1: why='addresses disagree'
            elif None in c: why='signature differs in another function'
            elif cand[next(iter(good))]>1: why='address wanted by two symbols'
            elif badvalue(n,next(iter(good)),sum(good.values())>1): why='initial value: '+badvalue(n,next(iter(good)),sum(good.values())>1)
            else: why='single vote in a stretch of several'
            f.write('%s\t%s\t%s\t%s\n'%(n,why,' '.join('%08X*%d'%(v,k) for v,k in good.items()),' ; '.join('%08X>%08X k%d %s L%s O%s'%(a,b,k,'ok' if ok else 'SIG',[sorted(x) if isinstance(x,set) else x for x in (l or [])],[sorted(x) if isinstance(x,set) else x for x in (o or [])]) for a,b,k,ok,l,o in ev[n][:3])))
if os.environ.get('GM_LEFT_DUMP'):
    # what is still unplaced, per paired function: for review and for the hand-placement work lists
    with open(os.environ['GM_LEFT_DUMP'],'w',encoding='utf-8',newline='\n') as f:
        for va,name,O,U in PAIRS:
            u=[(n,add) for n,add in U if n not in K]
            if not u: continue
            kn={K[n]+add for n,add in U if n in K}
            o=[v for v in O if v not in kn and v not in taken]
            f.write('0x%08X\t%s\t%d\t%d\t%s\t%s\n'%(va,name,len(u),len(o),' '.join('%s%+d'%(n,add) if add else n for n,add in u),' '.join('%08X'%v for v in o)))
