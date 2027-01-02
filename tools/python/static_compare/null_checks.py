# null checks that only one side makes. Each check is named by where the value comes from: a field, a call result, an argument, a global.
# usage: EXE DLL MAP PAIRS
import re,sys,struct,concurrent.futures
import capstone,pefile
from capstone import x86
EXE,DLL,MAP,PAIRS=sys.argv[1:5]
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); md.detail=True
def load(p):
    pe=pefile.PE(p,fast_load=True); im=bytes(pe.get_memory_mapped_image()); b=pe.OPTIONAL_HEADER.ImageBase; s=pe.sections[0]
    return im,b,b+s.VirtualAddress,b+s.VirtualAddress+s.Misc_VirtualSize
G=[load(EXE),load(DLL)]
at={}; name=[{},{}]
for l in open(MAP,errors='replace'):
    k=re.match(r'\s*[0-9a-f]{4}:[0-9a-f]{8}\s+(\S+)\s+([0-9a-f]{8})',l)
    if k: at.setdefault(k[1],int(k[2],16)); name[1].setdefault(int(k[2],16),k[1])
P=[]
for l in open(PAIRS):
    p=l.split()
    if len(p)>1: name[0].setdefault(int(p[0],16),p[1]); P.append((int(p[0],16),p[1]))
R4={x86.X86_REG_EAX:0,x86.X86_REG_ECX:1,x86.X86_REG_EDX:2,x86.X86_REG_EBX:3,x86.X86_REG_ESI:6,x86.X86_REG_EDI:7}
SUB={}
for i,n in ((0,'A'),(1,'C'),(2,'D'),(3,'B')):
    for s in('X','L','H'): SUB[getattr(x86,'X86_REG_'+n+s)]=i
SUB[x86.X86_REG_SI]=6; SUB[x86.X86_REG_DI]=7
STK=(x86.X86_REG_EBP,x86.X86_REG_ESP)
memo=[{},{}]
def walk(w,f):
    if f in memo[w]: return memo[w][f]
    im,base,lo,hi=G[w]; seen=set(); K={}; C=set(); D={}; todo=[(f,{1:('this',)},0)]; ebp=False
    def origin(o,r,x):
        if o.type==x86.X86_OP_REG: return r.get(R4.get(o.reg,-1))
        if o.type==x86.X86_OP_MEM and o.size==4:
            m=o.mem; d=m.disp&0xffffffff
            if m.base==x86.X86_REG_EBP and m.index==0 and ebpf: return r.get(('s',m.disp)) or (('P',(m.disp-8)//4) if m.disp>=8 else None)
            if m.base==x86.X86_REG_ESP: return r.get(('e',m.disp)) 
            if m.base==0 and m.index==0: return ('G',)
            if m.base and m.index==0: return ('F',m.disp)
            if m.index: return ('I',m.disp)
        return None
    ebpf=True
    while todo:
        a,r,_=todo.pop(); r=dict(r); last=None
        while a not in seen and lo<=a<hi and len(seen)<8000:
            seen.add(a); x=next(md.disasm(im[a-base:a-base+16],a),None)
            if x is None: break
            op=x.mnemonic; o=x.operands; nx=a+x.size
            for k in o:
                if k.type==x86.X86_OP_MEM and k.mem.base in R4 and op!='lea':
                    q=r.get(R4[k.mem.base])
                    if q: D.setdefault(q,a)
            if op=='call' and r.get(1): D.setdefault(r[1],a)
            if op in('test','cmp') and len(o)==2:
                last=None
                if op=='test' and o[0].type==x86.X86_OP_REG and o[1].type==x86.X86_OP_REG and o[0].reg==o[1].reg and o[0].size==4: last=origin(o[0],r,x)
                elif op=='cmp' and o[0].size==4 and o[1].type==x86.X86_OP_IMM and o[1].imm==0: last=origin(o[0],r,x)
                elif op=='cmp' and o[0].size==4 and o[1].type==x86.X86_OP_REG and (r.get(R4.get(o[1].reg,-1))==('0',) or r.get(R4.get(o[1].reg,-1)) is None and o[1].reg in(x86.X86_REG_EBX,x86.X86_REG_ESI,x86.X86_REG_EDI)): last=origin(o[0],r,x)
                elif op=='cmp' and o[0].type==x86.X86_OP_REG and r.get(R4.get(o[0].reg,-1))==('0',): last=origin(o[1],r,x)
            elif op=='mov':
                v=origin(o[1],r,x) if o[1].size==4 else None
                if o[0].type==x86.X86_OP_REG:
                    i=R4.get(o[0].reg,SUB.get(o[0].reg)); 
                    if i is not None: r[i]=v
                elif o[0].type==x86.X86_OP_MEM and o[0].mem.index==0:
                    if o[0].mem.base==x86.X86_REG_EBP: r[('s',o[0].mem.disp)]=v
            elif op=='xor' and o[0].type==x86.X86_OP_REG and o[1].type==x86.X86_OP_REG and o[0].reg==o[1].reg:
                if o[0].reg in R4: r[R4[o[0].reg]]=('0',)
            elif op=='call':
                t=None
                if o[0].type==x86.X86_OP_IMM:
                    t=o[0].imm&0xffffffff; C.add(t); v=('R',name[w].get(t,'%X'%t))
                elif o[0].type==x86.X86_OP_MEM and o[0].mem.base: v=('V',o[0].mem.disp)
                else: v=('V',-1)
                if o[0].type==x86.X86_OP_REG:
                    q=r.get(R4.get(o[0].reg,-1)); v=('V',q[1]) if q and q[0]=='F' else ('V',-1)
                r[0]=v; r[1]=r[2]=None
            elif op[0]=='j':
                if o[0].type==x86.X86_OP_IMM:
                    t=o[0].imm&0xffffffff
                    if op in('je','jne') and last and last[0] in 'RVFPGI' : K.setdefault(last,a)
                    if op=='jmp':
                        if not f<=t<f+0x6000: C.add(t); break
                        nx=t
                    else: todo.append((t,r,0))
                elif op=='jmp':
                    if o[0].type==x86.X86_OP_MEM and o[0].mem.scale==4:
                        q=o[0].mem.disp&0xffffffff
                        for k in range(300):
                            d=struct.unpack('<I',im[q-base+4*k:q-base+4*k+4])[0]
                            if not f<=d<f+0x6000: break
                            todo.append((d,r,0))
                    break
            elif op.startswith('ret') or op=='int3': break
            else:
                if op not in('push','nop') and not op.startswith(('f','movs','adds','muls','subs','divs','comi','ucom','cvt')) or op=='movsx':
                    for k in x.regs_access()[1]:
                        i=R4.get(k,SUB.get(k))
                        if i is not None: r[i]=None
                if op not in('push','pop','lea','nop','not') and not op.startswith(('f','mov')): last=None
            a=nx
    memo[w][f]=(K,C,D); return memo[w][f]
def reach(w,f,d):
    S=set(walk(w,f)[0]); todo=set(walk(w,f)[1]); seen={f}
    for _ in range(d):
        nx=set()
        for g in todo:
            if g in seen or len(seen)>120: continue
            seen.add(g); k,c,_=walk(w,g); S|=set(k); nx|=c
        todo=nx
    return S
def key(s):     # names of both sides differ in details: class and function only
    if s[0]!='R': return s
    n=s[1]; m=re.match(r'\?+([\w$?]+@[\w$?]+)',n); return ('R',m[1] if m else n[:30])
def one(L):
    R=[]
    for v,c,s in L:
        A,B=walk(0,v)[0],walk(1,c)[0]
        a={key(x) for x in A}; b={key(x) for x in B}
        x=(a-b)&{key(q) for q in walk(1,c)[2]}; y=(b-a)&{key(q) for q in walk(0,v)[2]}
        if x: z={key(q) for q in reach(1,c,2)}; x={q for q in x if q not in z}
        if y: z={key(q) for q in reach(0,v,2)}; y={q for q in y if q not in z}
        if x or y: R.append((v,sorted(x,key=str),sorted(y,key=str),s))
    return R
if __name__=='__main__':
    live={l.strip().upper() for l in open('build/_livel.txt')}
    L=[(v,at[s],s) for v,s in P if s in at and '%08X'%v in live]
    with concurrent.futures.ProcessPoolExecutor(12) as ex: R=sum(ex.map(one,[L[i::96] for i in range(96)]),[])
    R.sort(); f=lambda q:' '.join(':'.join('%X'%t if isinstance(t,int) else str(t) for t in z) for z in q)
    n=[0,0]
    with open('build/null_checks.txt','w') as o:
        for v,x,y,s in R: o.write('%08X\torig %s\tours %s\t%s\n'%(v,f(x),f(y),s)); n[0]+=bool(x); n[1]+=bool(y)
    print(len(L),len(R),n)
