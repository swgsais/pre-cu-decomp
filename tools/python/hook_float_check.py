#!/usr/bin/env python3
"""Compare the floating point constants of a rebuilt function with those of its original.

usage: hook_float_check.py <original-exe> <swgclient_recomp.lib> <out.tsv>   (run from the repository root)

Needs build/hooks/pairs.txt, data/target/functions.csv and data/recomp/pair_bad.txt.

Observed per paired function: the values that instructions read from constant memory and the immediate
values that look like floats. Zero, one, the sign and absolute-value masks and integer powers used by
conversions are left out. Verdicts: `swapped` when each side has values the other lacks (a changed
default or limit), `only_ours` and `only_original` otherwise.
"""
import sys,os,struct,collections,csv,re,math,pefile,capstone
from capstone import x86 as X
sys.path.insert(0,os.path.dirname(os.path.abspath(__file__))); import hook_safety as H
EXE,LIB,OUT=sys.argv[1:4]
pe=pefile.PE(EXE,fast_load=True); base=pe.OPTIONAL_HEADER.ImageBase; img=pe.get_memory_mapped_image()
RD=[(base+s.VirtualAddress,base+s.VirtualAddress+s.Misc_VirtualSize) for s in pe.sections if s.Name.startswith(b'.rdata')]
sizes={int(r['va'],16):int(r['size']) for r in csv.DictReader(open('data/target/functions.csv',encoding='utf-8'))}
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); md.detail=True
SKIP={0.0,1.0,-1.0,4294967296.0,2147483648.0,-2147483648.0,0.5,2.0}
def norm(v): return None if v!=v or math.isinf(v) or v in SKIP or not 1e-9<abs(v)<1e12 else float('%.5g'%v)
def f32(b): return norm(struct.unpack('<f',b)[0])
def f64(b): return norm(struct.unpack('<d',b)[0])
def imm(i):
    ops=i.operands
    if not ops or ops[-1].type!=X.X86_OP_IMM or i.id not in (X.X86_INS_MOV,X.X86_INS_PUSH) : return None
    v=ops[-1].imm&0xffffffff
    if v<0x30000000 or 0x7f000000<=v<0xb0000000 or v>=0xff000000: return None
    if v&0xff and (v>>24) not in range(0x36,0x4a) and (v>>24) not in range(0xb6,0xca): return None
    if all(0x20<=(v>>s)&0xff<0x7f for s in (0,8,16,24)): return None   # a tag
    return f32(struct.pack('<I',v))
def orig(va,n):
    R=set()
    for i in md.disasm(bytes(img[va-base:va-base+n]),va):
        v=imm(i)
        if v is not None: R.add(v)
        for o in i.operands:
            if o.type==X.X86_OP_MEM and not o.mem.base and not o.mem.index and (i.mnemonic[0]=='f' or i.id in (X.X86_INS_MOV,X.X86_INS_PUSH)) and o.size in (4,8):
                a=o.mem.disp&0xffffffff
                if any(l<=a<h for l,h in RD):
                    b=bytes(img[a-base:a-base+8]); v=f64(b) if o.size==8 else f32(b[:4]) if i.mnemonic[:2]!='fi' else None
                    if v is not None: R.add(v)
    return R
def real(n):
    m=re.match(r'__(?:real|xmm)@([0-9a-f]+)$',n)
    if not m: return []
    h=m[1]; b=bytes.fromhex(h)[::-1]
    if len(b)==4: return [f32(b)]
    if len(b)==8: return [f64(b)]
    return [f32(b[k:k+4]) for k in range(0,len(b),4)]
bad=set(open('data/recomp/pair_bad.txt').read().split()); P={}
for l in open('build/hooks/pairs.txt'):
    a,n=l.split()[:2]
    if n not in bad: P[n]=int(a,16)
rows=[]; verd=collections.Counter(); seen=set()
for m,body in H.members(LIB):
    p=H.parse_obj(body)
    if not p: continue
    syms=p[1]; nsec=struct.unpack_from('<H',body,2)[0]; optsz=struct.unpack_from('<H',body,16)[0]
    raw=[struct.unpack_from('<8sIIIIIIHHI',body,20+optsz+i*40) for i in range(nsec)]
    for s in syms:
        if not s or s[2]<=0 or s[4]!=2 or s[1] or s[0] in seen or s[0] not in P or P[s[0]] not in sizes: continue
        r=raw[s[2]-1]
        if not r[9]&0x20: continue
        seen.add(s[0]); va=P[s[0]]; rel=set(); A=set()
        for q in range(r[7]):
            ro,si,ty=struct.unpack_from('<IIH',body,r[5]+q*10); rel.add(ro)
            if syms[si]: A|={v for v in real(syms[si][0]) if v is not None}
        for i in md.disasm(body[r[4]:r[4]+r[3]],0):
            if any(i.address<=x<i.address+i.size for x in rel) and i.id==X.X86_INS_PUSH: continue
            if i.size>4 and (i.address+i.size-4) in rel: continue
            v=imm(i)
            if v is not None: A.add(v)
        O=orig(va,sizes[va])
        # negated and reciprocal forms are the optimiser's choice
        a={v for v in A-O if -v not in O and norm(1/v) not in O}; o={v for v in O-A if -v not in A and norm(1/v) not in A}
        v='same' if not a and not o else 'swapped' if a and o else 'only_ours' if a else 'only_original'
        verd[v]+=1
        if v!='same': rows.append((va,v,' '.join('%g'%x for x in sorted(a)[:12]),' '.join('%g'%x for x in sorted(o)[:12]),s[0]))
with open(OUT,'w') as f:
    f.write('va\tverdict\tonly_ours\tonly_original\tsymbol\n')
    for r in sorted(rows): f.write('%08X\t%s\t%s\t%s\t%s\n'%r)
print(dict(verd))
