#!/usr/bin/env python3
"""Compare the text literals a rebuilt function uses with those of its original.

usage: hook_text_check.py <original-exe> <swgclient_recomp.lib> <out.tsv>   (run from the repository root)

Needs build/hooks/pairs.txt, data/target/functions.csv and data/recomp/pair_bad.txt.

Observed per paired function: every text an instruction points at, directly or through a pointer
variable. For the original these are operands that land in its data sections, for the rebuilt copy
the relocations of the object file.

  absent   a text of the rebuilt copy that does not occur anywhere in the original executable
  extra    a text of the rebuilt copy that the original function and its callees do not use
  missing  a text of the original that the rebuilt copy and its callees do not use

The verdict `shifted` (fail) is given for an absent text: the function was taken from another
version, or carries an addition. `different` marks the other two. They are weaker, because the
compilers inline differently.
"""
import sys,os,struct,collections,csv,pefile,capstone,re
from capstone import x86 as X
sys.path.insert(0,os.path.dirname(os.path.abspath(__file__))); import hook_safety as H
EXE,LIB,OUT=sys.argv[1:4]
MINLEN=4
pe=pefile.PE(EXE,fast_load=True); base=pe.OPTIONAL_HEADER.ImageBase
sizes={int(r['va'],16):int(r['size']) for r in csv.DictReader(open('data/target/functions.csv',encoding='utf-8'))}
image=open(EXE,'rb').read()
DATA=[(base+s.VirtualAddress,s.get_data()) for s in pe.sections if not s.Characteristics&0x20 and not s.Name.startswith((b'.rsrc',b'.reloc'))]
def text(b,o):
    e=b.find(b'\0',o,o+600)
    if e<0 or e-o<MINLEN: return None
    t=b[o:e]
    return t.decode('latin1') if all(32<=c<127 or c in (9,10,13) for c in t) else None
def odat(a):
    for lo,d in DATA:
        if lo<=a<lo+len(d): return d,a-lo
    return None
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); md.detail=True
def atext(a,ind):
    r=odat(a)
    if not r: return None
    if ind:
        if r[1]+4>len(r[0]): return None
        r=odat(struct.unpack_from('<I',r[0],r[1])[0])
        if not r: return None
    elif r[1] and r[0][r[1]-1]: return None      # inside a longer text
    return text(*r)
memo={}
def ofun(va):
    if va in memo: return memo[va]
    T=set(); C=set(); n=sizes.get(va,0)
    if n:
        for ins in md.disasm(pe.get_data(va-base,n),va):
            if ins.id==X.X86_INS_INT3: break
            for op in ins.operands:
                if op.type==X.X86_OP_IMM:
                    v=op.imm&0xffffffff
                    if ins.id in (X.X86_INS_CALL,X.X86_INS_JMP): C.add(v); continue
                    t=atext(v,False)
                    if t: T.add(t)
                elif op.type==X.X86_OP_MEM:
                    v=op.mem.disp&0xffffffff
                    t=atext(v,op.mem.base==0 and op.mem.index==0)
                    if t: T.add(t)
    memo[va]=(T,C); return memo[va]
bad=set(open('data/recomp/pair_bad.txt').read().split()); P={}
for l in open('build/hooks/pairs.txt'):
    a,n=l.split()[:2]
    if n not in bad: P[n]=int(a,16)
# our side: every code section with its texts and callees
SEC={}; DEF={}; EXT={}; PEND=[]
oid=0
for mname,body in H.members(LIB):
    p=H.parse_obj(body)
    if not p: continue
    secs,syms=p
    nsec=struct.unpack_from('<H',body,2)[0]; optsz=struct.unpack_from('<H',body,16)[0]
    raw=[struct.unpack_from('<8sIIIIIIHHI',body,20+optsz+i*40) for i in range(nsec)]
    def rels(si):
        _,vs,va,rawsz,rawptr,relptr,_,nrel,_,ch=raw[si]
        for r in range(nrel):
            off,sx,t=struct.unpack_from('<IIH',body,relptr+r*10)
            yield off,sx,t,(struct.unpack_from('<i',body,rawptr+off)[0] if rawptr else 0)
    def sdat(si): return body[raw[si][4]:raw[si][4]+raw[si][3]]
    def at(si,o):
        if raw[si][9]&0x20 or not raw[si][4]: return set()
        T=set(); t=text(sdat(si),o)
        if t: T.add(t)
        for off,sx,ty,add in ptr(si):
            if off==o and ty==6 and syms[sx] and syms[sx][2]>0:
                s=syms[sx]
                if not raw[s[2]-1][9]&0x20 and raw[s[2]-1][4]:
                    t=text(sdat(s[2]-1),s[1]+add)
                    if t: T.add(t)
        return T
    pc={}
    def ptr(si):
        if si not in pc: pc[si]=list(rels(si))
        return pc[si]
    for s in syms:
        if s and s[2]>0 and s[4]==2 and not raw[s[2]-1][9]&0x20 and s[0] not in EXT:
            t=at(s[2]-1,s[1])
            if t: EXT[s[0]]=t
    for si in range(nsec):
        if not raw[si][9]&0x20: continue
        T=set(); C=set(); E=set()
        for off,sx,ty,add in rels(si):
            s=syms[sx]
            if s is None: continue
            if ty==0x14: C.add(s[0] if s[4]==2 else (oid,s[2]-1))
            elif ty==6:
                if s[2]>0: T|=at(s[2]-1,s[1]+add)
                else: E.add(s[0])
        SEC[(oid,si)]=(T,C,E)
    for s in syms:
        if s and s[2]>0 and s[4]==2 and raw[s[2]-1][9]&0x20: DEF.setdefault(s[0],(oid,s[2]-1))
    oid+=1
def mine(k):
    T,C,E=SEC.get(k,(set(),set(),set())); R=set(T)
    for e in E: R|=EXT.get(e,set())
    return R,C
def key(c): return c if isinstance(c,tuple) else DEF.get(c)
rows=[]; verd=collections.Counter()
inexe={}
def present(t):
    if t not in inexe: inexe[t]=t.encode('latin1') in image
    return inexe[t]
for n,k in DEF.items():
    va=P.get(n)
    if va is None or va not in sizes: continue
    A,C=mine(k); O,OC=ofun(va)
    AA=set(A); OO=set(O)
    for c in C:
        kc=key(c)
        if kc:
            t,c2=mine(kc); AA|=t
            if c not in P:                              # our own helper: one level more
                A|=t
                for d in c2:
                    if key(d): AA|=mine(key(d))[0]
    for c in OC: OO|=ofun(c)[0]
    absent=sorted(t for t in A if not present(t)); extra=sorted(t for t in A-OO if present(t)); missing=sorted(O-AA)
    v='shifted' if absent else 'different' if extra or missing else 'same' if O or A else 'none'
    verd[v]+=1
    rows.append((v,va,n,len(absent),len(extra),len(missing),repr(absent[:12]),repr(extra[:12]),repr(missing[:12])))
with open(OUT,'w',newline='\n',encoding='utf-8') as f:
    f.write('verdict\tva\tsymbol\tabsent\textra\tmissing\tabsent_list\textra_list\tmissing_list\n')
    for r in sorted(rows,key=lambda r:r[1]): f.write('%s\t0x%08X\t%s\t%d\t%d\t%d\t%s\t%s\t%s\n'%r)
print('text checked',len(rows),dict(verd))
