# limits of integer comparisons: x<T. original has T where ours has T+1 or T-1 (or the reverse), callees DEPTH deep allowed. EXE DLL MAP PAIRS DEPTH
import re,sys,struct,concurrent.futures
import capstone,pefile
from capstone import x86
from sh import sh
EXE,DLL,MAP,PAIRS=sys.argv[1:5]; DEP=int(sys.argv[5]); N=10
G={}
LT={'jl','jge','setl','setge','cmovl','cmovge','jb','jae','setb','setae','cmovb','cmovae','jc','jnc'}
LE={'jle','jg','setle','setg','cmovle','cmovg','jbe','ja','setbe','seta','cmovbe','cmova'}
def load(w):
    pe=pefile.PE(DLL if w else EXE,fast_load=True); im=bytes(pe.get_memory_mapped_image()); base=pe.OPTIONAL_HEADER.ImageBase
    md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); md.detail=True
    return im,base,(base+pe.sections[1].VirtualAddress if w else 0x15DC000),md,{}
def s32(v,n):
    v&=(1<<8*n)-1
    return v-(1<<8*n) if v>>(8*n-1) else v
def walk(w,f):
    if w not in G: G[w]=load(w)
    im,base,hi,md,memo=G[w]
    if f in memo: return memo[f]
    T=set(); E=set(); C=set(); seen=set(); todo=[f]
    while todo:
        a=todo.pop(); last=None
        while a not in seen and base<=a<hi and len(seen)<6000:
            x=next(md.disasm(im[a-base:a-base+16],a,1),None)
            if x is None: break
            seen.add(a); op=x.mnemonic; o=x.operands
            if op.startswith('ret') or op in('int3','hlt'): break
            if last is not None:
                if op in LT: T.add(last)
                elif op in LE: T.add(last+1)
                elif op in('je','jne','sete','setne','cmove','cmovne'): E.add(last)
                elif op in('js','jns','sets','setns','cmovs','cmovns') and last==0: T.add(0)
                elif op=='sbb': T.add(last)
            if op=='cmp':
                last=None
                if o[1].type==x86.X86_OP_IMM:
                    v=o[1].imm&0xffffffff
                    if not base<=v<base+len(im): last=s32(v,o[0].size)
            elif op=='test': last=0 if o[0].type==o[1].type==x86.X86_OP_REG and o[0].reg==o[1].reg else None
            elif op in('dec','inc','sub','add','and','or','xor','neg','shr','shl','sar','imul','mul','div','idiv','ucomiss','comiss','comisd','ucomisd','sahf','adc'): 
                last=0 if op in('dec','sub','and','or','add','inc') and o[0].type==x86.X86_OP_REG else None
            elif op=='call': last=None
            if op[0]=='j' or op=='call':
                t=o[0]
                if t.type==x86.X86_OP_IMM:
                    t=t.imm&0xffffffff
                    if op=='call': C.add(t)
                    elif op=='jmp' and not f-0x2000<t<f+0x4000: C.add(t); break
                    else: todo.append(t)
                elif op=='jmp':
                    if t.type==x86.X86_OP_MEM and t.mem.index and t.mem.scale==4 and not t.mem.base:
                        q=t.mem.disp&0xffffffff
                        for k in range(300):
                            d=struct.unpack('<I',im[q-base+4*k:q-base+4*k+4])[0]
                            if not f<=d<f+0x4000: break
                            todo.append(d)
                    break
                if op=='jmp': break
            a=x.address+x.size
    memo[f]=(T,E,C); return memo[f]
def reach(w,f,d):
    S=set(); Q=set(); todo={f}; seen=set()
    for _ in range(d+1):
        nx=set()
        for g in todo:
            if g in seen or len(seen)>150: continue
            seen.add(g); T,E,C=walk(w,g); S|=T; Q|=E; nx|=C
        todo=nx
    return S,Q
def one(L):
    R=[]
    for v,c,s in L:
        To,Eo,_=walk(0,v); Tn,En,_=walk(1,c)
        a=To-Tn; b=Tn-To
        if not a or not b: continue
        h=[(t,t+k) for t in a for k in(1,-1) if t+k in b]
        if not h: continue
        So,Qo=reach(0,v,DEP); Sn,Qn=reach(1,c,DEP)
        h=[(t,u) for t,u in h if t not in Sn and u not in So]
        if h: R.append((v,sorted(h),s))
    return R
if __name__=='__main__':
    sym={}
    for l in open(MAP,errors='replace'):
        m=re.match(r'\s*[0-9a-f]{4}:[0-9a-f]{8}\s+(\S+)\s+([0-9a-f]{8})',l)
        if m: sym.setdefault(m[1],int(m[2],16))
    L=[]
    for l in open(PAIRS):
        p=l.split()
        if len(p)>=2 and p[1] in sym: L.append((int(p[0],16),sym[p[1]],p[1]))
    with concurrent.futures.ProcessPoolExecutor(N) as ex: R=sorted(sum(ex.map(one,[L[i::N*8] for i in range(N*8)]),[]))
    with open('build/compare_limits.txt','w') as f:
        for v,h,s in R: f.write('%08X\t%s\t%s\n'%(v,' '.join('%d:%d'%x for x in h),sh(s)))
    print(len(L),len(R))
