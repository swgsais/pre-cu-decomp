"""List the fields that only one side writes in each constructor.

Usage: ctor_fields.py OUT.tsv   ($SWG_EXE names the original program)

Columns: address, symbol, offsets only ours writes, offsets only the original writes. Fields near a sub-object
that is handed to another function are left out. Most rows are not mistakes: the newer compiler clears `T()`,
builds base constructors in, and joins small writes. A row is a reason to read the two bodies, nothing more.
"""
import sys,re,bisect,pefile,capstone,os,csv
from capstone.x86 import *
d=pefile.PE('build/recomp_stl/Release/swgrecomp.dll',fast_load=True);b=d.OPTIONAL_HEADER.ImageBase; dm=d.get_memory_mapped_image()
e=pefile.PE(os.environ['SWG_EXE'],fast_load=True);em=e.get_memory_mapped_image()
A={};N={}
for l in open('build/recomp_stl/Release/swgrecomp.map',encoding='latin1'):
    m=re.match(r'\s*0001:[0-9a-f]{8}\s+(\S+)\s+([0-9a-f]{8})\s',l)
    if m: A.setdefault(m[1],int(m[2],16)); N.setdefault(int(m[2],16),m[1])
S=sorted(N); F=sorted(int(r[0],16) for r in csv.reader(open('symbols/functions.csv',encoding='utf-8')) if r[0].startswith('0x'))
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); md.detail=True
W={'movups':16,'movaps':16,'movdqu':16,'movdqa':16,'movq':8,'movlpd':8,'movsd':8,'movlps':8,'movss':4,'movd':4}
def fam(r):
    n=md.reg_name(r); return {'al':'eax','ah':'eax','ax':'eax','bl':'ebx','bh':'ebx','bx':'ebx','cl':'ecx','ch':'ecx','cx':'ecx','dl':'edx','dh':'edx','dx':'edx','si':'esi','di':'edi','bp':'ebp'}.get(n,n)
def look(mem,base,va,n):
    al={'ecx':0}; sl={}; const={}; w=set(); passed=set(); pushed=None
    for x in md.disasm(bytes(mem[va-base:va-base+n]),va):
        ops=x.operands; m=x.mnemonic
        if m=='call':
            if 'ecx' in al: passed.add(al['ecx'])
            for r in ('eax','ecx','edx'): al.pop(r,None); const.pop(r,None)
            continue
        if m.startswith('rep stos') and 'edi' in al:
            c=const.get('ecx'); u=4 if m.endswith('d') else 1
            if c is None: passed.add(al['edi'])
            else: w|=set(range(al['edi'],al['edi']+c*u))
            al.pop('edi',None); const.pop('ecx',None); continue
        if m.startswith('rep') : al.pop('edi',None); al.pop('esi',None); continue
        if m=='push':
            pushed=ops[0].imm if ops[0].type==X86_OP_IMM else None
            if ops[0].type==X86_OP_REG and fam(ops[0].reg) in al: passed.add(al[fam(ops[0].reg)])
            continue
        if not ops: continue
        o=ops[0]
        if o.type==X86_OP_MEM and m not in('cmp','test','push','fld','fcomp','call','jmp','comiss','ucomiss'):
            r=md.reg_name(o.mem.base) if o.mem.base else ''
            if r in al and not o.mem.index:
                off=al[r]+o.mem.disp; w|=set(range(off,off+W.get(m,o.size)))
                if m=='mov' and ops[1].type==X86_OP_REG and fam(ops[1].reg) in al: pass
            elif r in('ebp','esp') and m=='mov' and ops[1].type==X86_OP_REG:
                k=(r,o.mem.disp); s=fam(ops[1].reg)
                if r=='ebp':
                    if s in al: sl[k]=al[s]
                    else: sl.pop(k,None)
        elif o.type==X86_OP_REG and m not in('cmp','test'):
            r=fam(o.reg); new=None; c=None
            if m=='mov':
                q=ops[1]
                if q.type==X86_OP_REG: new=al.get(fam(q.reg)); c=const.get(fam(q.reg))
                elif q.type==X86_OP_MEM and q.mem.base and md.reg_name(q.mem.base)=='ebp': new=sl.get(('ebp',q.mem.disp))
                elif q.type==X86_OP_IMM: c=q.imm
            elif m=='lea' and ops[1].mem.base and not ops[1].mem.index and md.reg_name(ops[1].mem.base) in al: new=al[md.reg_name(ops[1].mem.base)]+ops[1].mem.disp
            elif m=='add' and r in al and ops[1].type==X86_OP_IMM: new=al[r]+ops[1].imm
            elif m=='pop': c=pushed
            elif m=='xor' and len(ops)>1 and ops[1].type==X86_OP_REG and ops[1].reg==o.reg: c=0
            if m in W or r.startswith('xmm'): continue
            al.pop(r,None); const.pop(r,None)
            if new is not None: al[r]=new
            if c is not None: const[r]=c
    return w,passed
out=[]; n=0
for l in open('build/hooks/pairs.txt'):
    p=l.split(); va=int(p[0],16); s=p[1]
    if not s.startswith('??0') or '_STL@@' in s.split('@@')[0]+'@@' or s not in A: continue
    n+=1; i=bisect.bisect_right(F,va); a=A[s]; j=bisect.bisect_right(S,a)
    ow,op=look(em,0x400000,va,min(F[i]-va,6000)); cw,cp=look(dm,b,a,min(S[j]-a,8000))
    def only(x,y,yp): 
        z=sorted(k for k in x-y if k>=0 and not any(q and q<=k<q+12 for q in yp)); r=[]
        for k in z:
            if not r or k//4*4!=r[-1]: r.append(k//4*4)
        return r
    X=only(cw,ow,op); Y=only(ow,cw,cp)
    if X or Y: out.append((va,s,X,Y))
print(n,len(out))
with open(sys.argv[1],'w') as f:
    for va,s,X,Y in out: f.write('%08X\t%s\t%s\t%s\n'%(va,s[:70],' '.join('%X'%k for k in X),' '.join('%X'%k for k in Y)))
