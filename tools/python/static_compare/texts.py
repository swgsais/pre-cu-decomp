# exact texts (any length, case kept, narrow and wide) used by one side and nowhere by the other. EXE DLL MAP PAIRS DEPTH
import re,sys,struct,concurrent.futures
import capstone,pefile
from capstone import x86
from sh import sh
EXE,DLL,MAP,PAIRS=sys.argv[1:5]; D=int(sys.argv[5]); N=10
TEXT=re.compile(rb'[\x07-\x0d\x1b\x20-\x7e\x80-\xff]{3,}\0'); WIDE=re.compile(rb'(?:[\x09\x0a\x0d\x20-\x7e]\0){3,}\0\0')
G={}
def load(w):
    pe=pefile.PE(DLL if w else EXE,fast_load=True); im=bytes(pe.get_memory_mapped_image()); base=pe.OPTIONAL_HEADER.ImageBase
    md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); md.detail=True
    return im,base,(base+pe.sections[1].VirtualAddress if w else 0x15DC000),md,{}
def walk(w,f):
    if w not in G: G[w]=load(w)
    im,base,hi,md,memo=G[w]
    if f in memo: return memo[f]
    T=set(); C=set(); seen=set(); todo=[f]; top=base+len(im)
    def add(v):
        v&=0xffffffff
        if hi<=v<top:
            m=TEXT.match(im,v-base)
            if m: T.add(m[0][:-1].decode('latin1'))
            else:
                m=WIDE.match(im,v-base)
                if m: T.add('L:'+m[0][:-2].decode('utf-16le'))
    while todo:
        a=todo.pop()
        while a not in seen and base<=a<hi and len(seen)<8000:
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
                    break
                if op=='jmp': break
            else:
                for k in o:
                    if k.type==x86.X86_OP_IMM: add(k.imm)
                    elif k.type==x86.X86_OP_MEM and not k.mem.base and not k.mem.index:
                        v=k.mem.disp&0xffffffff; add(v)
                        if hi<=v<top-4: add(struct.unpack('<I',im[v-base:v-base+4])[0])
            a=x.address+x.size
    memo[f]=(T,C); return memo[f]
def reach(w,f,d):
    A=set(); todo={f}; seen=set()
    for _ in range(d+1):
        nx=set()
        for g in todo:
            if g in seen or len(seen)>400: continue
            seen.add(g); T,C=walk(w,g); A|=T; nx|=C
        todo=nx
    return A
def one(L):
    R=[]
    for v,c,s in L:
        o=walk(0,v)[0]; n=walk(1,c)[0]
        x=o-n; y=n-o
        if x: x-=reach(1,c,D)
        if y: y-=reach(0,v,D)
        if x or y: R.append((v,sorted(x),sorted(y),s))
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
    K=[L[i::N*8] for i in range(N*8)]
    with concurrent.futures.ProcessPoolExecutor(N) as ex: R=sorted(sum(ex.map(one,K),[]))
    with open('build/texts.txt','w',encoding='utf-8') as f:
        for v,x,y,s in R: f.write('%08X\t%s\t%s\t%s\n'%(v,repr(x),repr(y),sh(s)))
    print(len(L),len(R),sum(bool(x) for _,x,_,_ in R),sum(bool(y) for _,_,y,_ in R))
