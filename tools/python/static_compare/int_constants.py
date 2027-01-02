# integers compared, passed, stored or masked by the original that appear nowhere in the other body (callees 3 deep). EXE DLL MAP PAIRS [rev]
import re,sys,struct,concurrent.futures
import capstone,pefile
from capstone import x86
from sh import sh
EXE,DLL,MAP,PAIRS=sys.argv[1:5]; REV=len(sys.argv)>5; N=10
G={}
def load(w):
    pe=pefile.PE(DLL if w else EXE,fast_load=True); im=bytes(pe.get_memory_mapped_image()); base=pe.OPTIONAL_HEADER.ImageBase
    md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); md.detail=True
    return im,base,(base+pe.sections[1].VirtualAddress if w else 0x15DC000),md,{}
def s32(v,n=4):
    v&=(1<<8*n)-1
    return v-(1<<8*n) if v>>(8*n-1) else v
def walk(w,f):
    if w not in G: G[w]=load(w)
    im,base,hi,md,memo=G[w]
    if f in memo: return memo[f]
    I=set(); A=set(); C=set(); seen=set(); todo=[f]; top=base+len(im)
    while todo:
        a=todo.pop()
        while a not in seen and base<=a<hi and len(seen)<6000:
            x=next(md.disasm(im[a-base:a-base+16],a,1),None)
            if x is None: break
            seen.add(a); op=x.mnemonic; o=x.operands
            if op.startswith('ret') or op in('int3','hlt'): break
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
                    A.add(('sw',0)); break
                if op=='jmp': break
                a=x.address+x.size; continue
            for n,k in enumerate(o):
                if k.type==x86.X86_OP_IMM:
                    v=k.imm&0xffffffff
                    if base<=v<top: continue
                    v=s32(v,o[0].size if op!='push' else 4); A.add(v)
                    reg=o[0].reg if o[0].type==x86.X86_OP_REG else 0
                    if reg in(x86.X86_REG_ESP,x86.X86_REG_EBP): continue
                    if op in('cmp','push','test','or','and','xor') or op=='mov' and o[0].type==x86.X86_OP_MEM: I.add((op,v))
                elif k.type==x86.X86_OP_MEM:
                    d=s32(k.mem.disp)
                    if k.mem.base not in(x86.X86_REG_EBP,x86.X86_REG_ESP) and abs(d)<0x100000: A.add(d); A.add(d+4) if k.size>=8 else 0; A.update((d+8,d+12)) if k.size==16 else 0
                    if k.mem.scale>1: A.add(k.mem.scale)
            a=x.address+x.size
    memo[f]=(I,A,C); return memo[f]
def reach(w,f,d):
    S=set(); todo={f}; seen=set()
    for _ in range(d+1):
        nx=set()
        for g in todo:
            if g in seen or len(seen)>200: continue
            seen.add(g); I,A,C=walk(w,g); S|=A; nx|=C
        todo=nx
    return S
def ok(v,S,sw):
    for y in (v,v-1,v+1,-v,~v,v*2,v*4,v-4,v+4): 
        if y in S: return True
    if v&255 in S or v&0xffff in S or sw: return True
    if v>0 and v&(v-1)==0 and v.bit_length()-1 in S: return True
    for a in S:
        if isinstance(a,int) and 1<a<4096 and (v-a in S or v+a in S and v>0): return True
    return False
def one(L):
    R=[]
    for v,c,s in L:
        I=walk(1 if REV else 0,c if REV else v)[0]
        I={(o,x) for o,x in I if not -2<=x<=2}
        if not I: continue
        w,g=(0,v) if REV else (1,c)
        S=walk(w,g)[1]; sw=('sw',0) in S
        b={(o,x) for o,x in I if not ok(x,S,sw)}
        if b: S=reach(w,g,3); b={(o,x) for o,x in b if not ok(x,S,False)}
        if b: R.append((v,sorted(b,key=str),s))
    return R
if __name__=='__main__':
    at={}
    for l in open(MAP,encoding='latin1'):
        m=re.match(r'\s*0001:[0-9a-f]{8}\s+(\S+)\s+([0-9a-f]{8})\s',l)
        if m: at.setdefault(m[1],int(m[2],16))
    live={l.strip().upper() for l in open('build/_livel.txt')}; L=[]
    for l in open(PAIRS):
        v,s=l.split()[:2]
        if v[2:].upper() in live and s in at: L.append((int(v,16),at[s],s))
    with concurrent.futures.ProcessPoolExecutor(N) as ex: R=sum(ex.map(one,[L[i::N*6] for i in range(N*6)]),[])
    R.sort(); print(len(L),len(R))
    for v,b,s in R: print('%08X %s | %s'%(v,' '.join('%s %X'%(o,x) if x>=0 else '%s -%X'%(o,-x) for o,x in b[:8]),sh(s)[:90]))
