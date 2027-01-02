# single-bit tests and single-bit writes of object fields on one side and nowhere on the other (callees DEPTH deep). EXE DLL MAP PAIRS DEPTH
import re,sys,struct,concurrent.futures
import capstone,pefile
from capstone import x86
from sh import sh
EXE,DLL,MAP,PAIRS=sys.argv[1:5]; D=int(sys.argv[5]); N=10
G={}
def load(w):
    pe=pefile.PE(DLL if w else EXE,fast_load=True); im=bytes(pe.get_memory_mapped_image()); base=pe.OPTIONAL_HEADER.ImageBase
    md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); md.detail=True
    return im,base,(base+pe.sections[1].VirtualAddress if w else 0x15DC000),md,{}
FULL={}
for i,g in enumerate(('a','c','d','b')):
    for n in ('e%sx'%g,'%sx'%g,'%sl'%g): FULL[n]=('e%sx'%g,0)
    FULL['%sh'%g]=('e%sx'%g,8)
for n in('esi','edi','ebp','esp'): FULL[n]=(n,0); FULL[n[1:]]=(n,0)
STK=(x86.X86_REG_EBP,x86.X86_REG_ESP)
def bits(off,shift,mask,size):
    mask&=(1<<8*size)-1; r=[]
    if bin(mask).count('1')>3: return r
    k=0
    while mask>>k:
        if mask>>k&1: r.append(off*8+shift+k)
        k+=1
    return r
def walk(w,f):
    if w not in G: G[w]=load(w)
    im,base,hi,md,memo=G[w]
    if f in memo: return memo[f]
    T=set(); W=set(); C=set(); ALL=set(); seen=set(); todo=[(f,{})]; top=base+len(im)
    while todo:
        a,st=todo.pop(); st=dict(st)
        while a not in seen and base<=a<hi and len(seen)<6000:
            x=next(md.disasm(im[a-base:a-base+16],a,1),None)
            if x is None: break
            seen.add(a); op=x.mnemonic; o=x.operands
            if op.startswith('ret') or op in('int3','hlt'): break
            if op[0]=='j' or op=='call':
                t=o[0]
                if t.type==x86.X86_OP_IMM:
                    t=t.imm&0xffffffff
                    if op=='call': C.add(t); [st.pop(r,None) for r in('eax','ecx','edx')]
                    elif op=='jmp' and not f-0x2000<t<f+0x4000: C.add(t); break
                    else: todo.append((t,st))
                elif op=='jmp':
                    if t.type==x86.X86_OP_MEM and t.mem.index and t.mem.scale==4 and not t.mem.base:
                        q=t.mem.disp&0xffffffff
                        for k in range(300):
                            d=struct.unpack('<I',im[q-base+4*k:q-base+4*k+4])[0]
                            if not f<=d<f+0x4000: break
                            todo.append((d,st))
                    break
                else: [st.pop(r,None) for r in('eax','ecx','edx')]
                if op=='jmp': break
                a=x.address+x.size; continue
            def fld(k):
                return k.type==x86.X86_OP_MEM and k.mem.base and k.mem.base not in STK and not k.mem.index
            def rg(k): return FULL.get(x.reg_name(k.reg)) if k.type==x86.X86_OP_REG else None
            if len(o)==2:
                p,q=o
                if op=='test' and q.type==x86.X86_OP_IMM:
                    if fld(p): T.update(bits(p.mem.disp,0,q.imm,p.size))
                    else:
                        r=rg(p)
                        if r and r[0] in st: T.update(bits(st[r[0]][0],st[r[0]][1]+r[1],q.imm,p.size))
                elif op in('and','or','xor') and q.type==x86.X86_OP_IMM:
                    m=q.imm&((1<<8*p.size)-1); inv=~m&((1<<8*p.size)-1)
                    if fld(p): W.update(bits(p.mem.disp,0,inv if op=='and' else m,p.size))
                    else:
                        r=rg(p)
                        if r and r[0] in st:
                            b=st[r[0]]
                            if op=='and': T.update(bits(b[0],b[1]+r[1],m,p.size)); W.update(bits(b[0],b[1]+r[1],inv,p.size))
                            else: W.update(bits(b[0],b[1]+r[1],m,p.size))
                elif op in('shr','sar') and q.type==x86.X86_OP_IMM:
                    r=rg(p)
                    if r and r[0] in st: b=st[r[0]]; st[r[0]]=(b[0],b[1]+r[1]+(q.imm&31)); ALL.add(b[0]*8+b[1]+r[1]+(q.imm&31))
                elif op=='bt' and q.type==x86.X86_OP_IMM:
                    if fld(p): T.add(p.mem.disp*8+q.imm)
                    else:
                        r=rg(p)
                        if r and r[0] in st: T.add(st[r[0]][0]*8+st[r[0]][1]+q.imm)
                elif op in('mov','movzx','movsx'):
                    r=rg(p)
                    if r:
                        if fld(q) and r[1]==0: st[r[0]]=(q.mem.disp,0)
                        elif fld(q): st.pop(r[0],None)
                        elif rg(q) and rg(q)[0] in st: b=st[rg(q)[0]]; st[r[0]]=(b[0],b[1]+rg(q)[1])
                        else: st.pop(r[0],None)
                elif op=='test' and rg(p) and rg(p)==rg(q) and p.size==1 and rg(p)[0] in st:
                    b=st[rg(p)[0]]; ALL.add(('s',b[0]*8+b[1]+7)); 
                elif op=='xor' and rg(p) and rg(q) and rg(p)!=rg(q) and (rg(q)[0] in st or rg(p)[0] in st):
                    if rg(p)[0] not in st: st[rg(p)[0]]=(st[rg(q)[0]][0],st[rg(q)[0]][1]+rg(q)[1])
                elif op=='xor' and rg(p) and fld(q): st[rg(p)[0]]=(q.mem.disp,0)
                elif op not in('cmp','test'):
                    r=rg(p)
                    if r: st.pop(r[0],None)
            elif len(o)==1 and op in('pop','not','neg','inc','dec'):
                r=rg(o[0])
                if r: st.pop(r[0],None)
            if op in('fnstsw','fstsw','lahf'): st.pop('eax',None)
            if op.startswith('rep') or op in('cdq','mul','div','idiv'): [st.pop(r,None) for r in('eax','ecx','edx')]
            a=x.address+x.size
    memo[f]=(T,W,C,ALL); return memo[f]
def reach(w,f,d):
    A=set(); B=set(); todo={f}; seen=set()
    for _ in range(d+1):
        nx=set()
        for g in todo:
            if g in seen or len(seen)>300: continue
            seen.add(g); T,W,C,X=walk(w,g); A|=T|{y for y in X if isinstance(y,int)}|{y[1] for y in X if not isinstance(y,int)}; B|=W; nx|=C
        todo=nx
    return A,B
def one(L):
    R=[]
    for v,c,s in L:
        o=walk(0,v); n=walk(1,c)
        oa=nb=None; r=[]
        if o[0]-n[0] or o[1]-n[1]:
            t,wr=reach(1,c,D)
            x=o[0]-t-wr; y=o[1]-wr-t
            if x: r.append('T-orig '+','.join('%X.%d'%(b>>3,b&7) for b in sorted(x)[:8]))
            if y: r.append('W-orig '+','.join('%X.%d'%(b>>3,b&7) for b in sorted(y)[:8]))
        if n[0]-o[0] or n[1]-o[1]:
            t,wr=reach(0,v,D)
            x=n[0]-t-wr; y=n[1]-wr-t
            if x: r.append('T-ours '+','.join('%X.%d'%(b>>3,b&7) for b in sorted(x)[:8]))
            if y: r.append('W-ours '+','.join('%X.%d'%(b>>3,b&7) for b in sorted(y)[:8]))
        if r: R.append((v,' | '.join(r),s))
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
    print(len(L))
    K=[L[i::N*8] for i in range(N*8)]
    with concurrent.futures.ProcessPoolExecutor(N) as ex: R=sorted(sum(ex.map(one,K),[]))
    with open('build/field_bits.txt','w') as f:
        for v,r,s in R: f.write('%08X\t%s\t%s\n'%(v,r,sh(s)))
    print(len(R))
