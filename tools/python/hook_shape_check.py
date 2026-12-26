#!/usr/bin/env python3
"""Compare which functions a rebuilt function calls with what its original calls.

usage: hook_shape_check.py <original-exe> <swgclient_recomp.lib> <out.tsv>   (run from the repository root)

Needs build/hooks/pairs.txt, data/target/functions.csv and symbols/functions.csv.

Observed per paired function: the targets of the direct calls and tail jumps of the original, and
the symbols its rebuilt copy calls. Library templates, the C runtime and operator new/delete are
left out on both sides: the two compilers place those calls differently.

  extra    a paired callee of the rebuilt copy that the original does not call
  missing  a paired callee of the original that the rebuilt copy does not call

A difference is excused when inlining explains it: the callee is small (<= SMALL bytes), or the
other side calls something the callee itself calls. What is left is counted. The verdict
`shifted` (fail) is given when at least MINDIFF differences are left and they are at least half
of the callees compared. It is inferred: a different call list suggests a different body, it
does not prove one.
"""
import sys,os,struct,collections,csv,ctypes,pefile,capstone
from capstone import x86 as X
sys.path.insert(0,os.path.dirname(os.path.abspath(__file__))); import hook_safety as H
EXE,LIB,OUT=sys.argv[1:4]
SMALL=48; MINDIFF=2
dh=ctypes.WinDLL('dbghelp')
def und(s):
    b=ctypes.create_string_buffer(4096); return b.value.decode('latin1') if dh.UnDecorateSymbolName(s.encode(),b,4096,0x1000) else s
pe=pefile.PE(EXE,fast_load=True); base=pe.OPTIONAL_HEADER.ImageBase
sizes={int(r['va'],16):int(r['size']) for r in csv.DictReader(open('data/target/functions.csv',encoding='utf-8'))}
R={int(r['va'],16):r for r in csv.DictReader(open('symbols/functions.csv',encoding='utf-8'))}
bad=set(open('data/recomp/pair_bad.txt').read().split())
P={}
for l in open('build/hooks/pairs.txt'):
    a,n=l.split()[:2]
    if n not in bad: P[n]=int(a,16)
ADDR=collections.defaultdict(set)
for n,a in P.items(): ADDR[a].add(n)
def libname(n):
    return H.STD_MARK in n or '@_STL@@' in n or not n.startswith('?') or n.startswith(('??2@','??3@','??_U@','??_V@'))
def libaddr(a):
    r=R.get(a)
    if r and (r['name'].startswith(('pc_stl_','_STL::','operator ','pc_crt_','_')) or r['area'] in ('crt','stlport')): return True
    return any(libname(n) for n in ADDR.get(a,()))
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); md.detail=True
memo={}
def ocalls(va):
    if va in memo: return memo[va]
    out=set(); end=va+sizes.get(va,0)
    if va in sizes:
        for ins in md.disasm(pe.get_data(va-base,sizes[va]),va):
            if ins.id==X.X86_INS_INT3: break
            if ins.id in (X.X86_INS_CALL,X.X86_INS_JMP) and ins.operands and ins.operands[0].type==X.X86_OP_IMM:
                t=ins.operands[0].imm&0xffffffff
                if ins.id==X.X86_INS_CALL or not va<=t<end: out.add(t)
    memo[va]=out; return out
F={}
for mname,body in H.members(LIB):
    p=H.parse_obj(body)
    if not p: continue
    secs,syms=p
    nsec=struct.unpack_from('<H',body,2)[0]; optsz=struct.unpack_from('<H',body,16)[0]
    raw=[struct.unpack_from('<8sIIIIIIHHI',body,20+optsz+i*40) for i in range(nsec)]
    for s in syms:
        if not s: continue
        name,value,sect,typ,cls=s
        if not (sect>0 and cls==2 and raw[sect-1][9]&0x20) or name not in P or name in F: continue
        _,vs,va,rawsz,rawptr,relptr,_,nrel,_,ch=raw[sect-1]
        c=set(); unp=0
        for r in range(nrel):
            off,sx,t=struct.unpack_from('<IIH',body,relptr+r*10)
            if t==0x14 and syms[sx] is not None:
                n2=syms[sx][0]
                if syms[sx][4]!=2 or libname(n2): continue
                if n2 in P: c.add(P[n2])
                elif n2!=name: unp+=1
        F[name]=(c,unp)
rows=[]; verd=collections.Counter()
for n,(A,unp) in F.items():
    va=P[n]
    if va not in sizes: continue
    O={t for t in ocalls(va) if t!=va and not libaddr(t)}
    A={a for a in A if a!=va and not libaddr(a)}
    Opaired={t for t in O if t in ADDR}
    extra=[]; missing=[]
    for e in A-O:
        if sizes.get(e,0)<=SMALL: continue
        if ocalls(e)&O: continue                      # the original inlined e
        extra.append(e)
    for m in Opaired-A:
        if sizes.get(m,0)<=SMALL: continue
        if ocalls(m)&A: continue                      # our compiler inlined m
        missing.append(m)
    total=len(A|Opaired); d=len(extra)+len(missing)
    v='none' if total==0 else 'shifted' if d>=MINDIFF and 2*d>=total else 'different' if d else 'same'
    verd[v]+=1
    rows.append((v,va,n,total,len(extra),len(missing),unp,' '.join('%08X'%x for x in sorted(extra)[:6]),' '.join('%08X'%x for x in sorted(missing)[:6])))
with open(OUT,'w',newline='\n',encoding='utf-8') as f:
    f.write('verdict\tva\tsymbol\tcallees\textra\tmissing\tunpaired\textra_list\tmissing_list\n')
    for r in sorted(rows,key=lambda r:r[1]): f.write('%s\t0x%08X\t%s\t%d\t%d\t%d\t%d\t%s\t%s\n'%r)
print('shape checked',len(rows),dict(verd))
