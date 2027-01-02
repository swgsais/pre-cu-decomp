# switches: which values go to the same case, original against ours, callees DEPTH deep. EXE DLL MAP PAIRS DEPTH [VA...]
import re,sys,struct,concurrent.futures
import capstone,pefile
from capstone import x86
from sh import sh
EXE,DLL,MAP,PAIRS=sys.argv[1:5]; DEP=int(sys.argv[5]); ONE={int(x,16) for x in sys.argv[6:]}; N=10
G={}; M32=0xffffffff
def load(w):
    pe=pefile.PE(DLL if w else EXE,fast_load=True); im=bytes(pe.get_memory_mapped_image()); base=pe.OPTIONAL_HEADER.ImageBase
    md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); md.detail=True
    return im,base,(base+pe.sections[1].VirtualAddress if w else 0x15DC000),md,{},{}
def dis(w,a):
    im,base,hi,md,memo,D=G[w]
    if a not in D: D[a]=next(md.disasm(im[a-base:a-base+16],a,1),None) if base<=a<hi else None
    return D[a]
def sg(v): return v-(1<<32) if v>>31 else v
def key(x,o):
    if o.type==x86.X86_OP_REG: return o.reg if o.size==4 else None
    if o.type==x86.X86_OP_MEM and o.size==4 and not o.mem.index: return ('m',o.mem.base,o.mem.disp)
CC={'je':lambda a,b:a==b,'jne':lambda a,b:a!=b,'jl':lambda a,b:sg(a)<sg(b),'jge':lambda a,b:sg(a)>=sg(b),'jle':lambda a,b:sg(a)<=sg(b),'jg':lambda a,b:sg(a)>sg(b),
    'jb':lambda a,b:a<b,'jae':lambda a,b:a>=b,'jbe':lambda a,b:a<=b,'ja':lambda a,b:a>b,'js':lambda a,b:(a-b)&M32>>0>=1<<31 if 0 else ((a-b)&M32)>>31==1,'jns':lambda a,b:((a-b)&M32)>>31==0}
def run(w,a,k,v,used):
    im,base,hi,md,memo,D=G[w]; R={k:v}; F=None; leaf=None; T=[]
    for _ in range(120):
        x=dis(w,a)
        if x is None: break
        op=x.mnemonic; o=x.operands; nx=x.address+x.size; T.append(a)
        if op=='call' or op.startswith('ret') or op=='int3': break
        if op in CC:
            if F is None: break
            used.update(T); T=[]; a=(o[0].imm&M32) if CC[op](*F) else nx; leaf=a; continue
        if op=='jmp':
            t=o[0]
            if t.type==x86.X86_OP_IMM: a=t.imm&M32; continue
            if t.type==x86.X86_OP_MEM and t.mem.scale==4 and not t.mem.base and R.get(t.mem.index) is not None:
                q=(t.mem.disp&M32)+4*R[t.mem.index]-base
                if not 0<=q<len(im)-4: break
                used.update(T); T=[]; a=struct.unpack('<I',im[q:q+4])[0]; leaf=a; continue
            break
        if op[0]=='j' or op.startswith('loop'): break
        if op=='cmp':
            p=R.get(key(x,o[0])); F=None
            if p is not None and o[1].type==x86.X86_OP_IMM: F=(p,o[1].imm&M32)
            elif p is not None and o[1].type==x86.X86_OP_REG and R.get(o[1].reg) is not None: F=(p,R[o[1].reg])
        elif op=='test':
            p=R.get(key(x,o[0])); F=(p,0) if p is not None and o[1].type==x86.X86_OP_REG and o[1].reg==o[0].reg else None
        elif op in('sub','add','dec','inc') and o[0].type==x86.X86_OP_REG:
            p=R.get(o[0].reg) if o[0].size==4 else None; c=(o[1].imm if o[1].type==x86.X86_OP_IMM else None) if len(o)>1 else 1
            if p is None or c is None: F=None; R[o[0].reg]=None
            else:
                c&=M32
                if op in('sub','dec'): F=(p,c); R[o[0].reg]=(p-c)&M32
                else: F=None if op=='add' else None; R[o[0].reg]=(p+c)&M32; F=(R[o[0].reg],0)
        elif op=='mov' and o[0].type==x86.X86_OP_REG:
            R[o[0].reg]=R.get(key(x,o[1])) if o[1].type!=x86.X86_OP_IMM else o[1].imm&M32
            if o[0].size!=4: R={q:z for q,z in R.items() if isinstance(q,tuple)} if 0 else R
        elif op=='mov' and o[0].type==x86.X86_OP_MEM:
            q=key(x,o[0])
            if q is not None: R[q]=R.get(key(x,o[1])) if o[1].type==x86.X86_OP_REG else o[1].imm&M32
        elif op=='lea':
            m=o[1].mem; p=R.get(m.base) if m.base else 0; i=R.get(m.index) if m.index else 0
            R[o[0].reg]=None if p is None or i is None or not(m.base or m.index) else (p+i*m.scale+m.disp)&M32
        elif op=='xor' and o[0].type==x86.X86_OP_REG:
            F=None; R[o[0].reg]=0 if o[1].type==x86.X86_OP_REG and o[1].reg==o[0].reg else None
        elif op=='movzx' and o[1].type==x86.X86_OP_MEM and o[1].size==1 and not o[1].mem.base and R.get(o[1].mem.index) is not None or op=='movzx' and o[1].type==x86.X86_OP_MEM and o[1].size==1 and not o[1].mem.index and R.get(o[1].mem.base) is not None and (o[1].mem.disp&M32)>base:
            q=(o[1].mem.disp&M32)+R[o[1].mem.index or o[1].mem.base]-base
            if not 0<=q<len(im): break
            R[o[0].reg]=im[q]
        else:
            rd,wr=x.regs_access()
            for q in wr:
                if q==x86.X86_REG_EFLAGS: F=None
                elif q in R: R[q]=None
                else:
                    P={'al':'eax','ah':'eax','ax':'eax','bl':'ebx','bx':'ebx','cl':'ecx','cx':'ecx','dl':'edx','dx':'edx'}.get(x.reg_name(q))
                    if P:
                        for z in list(R):
                            if not isinstance(z,tuple) and x.reg_name(z)==P: R[z]=None
        a=nx
    if leaf is None: return None
    for _ in range(6):
        x=dis(w,leaf)
        if x is not None and x.mnemonic=='jmp' and x.operands[0].type==x86.X86_OP_IMM: leaf=x.operands[0].imm&M32
        else: break
    return leaf
def walk(w,f):
    """instructions and callees"""
    if w not in G: G[w]=load(w)
    im,base,hi,md,memo,D=G[w]; seen=set(); todo=[f]; C=set()
    while todo:
        a=todo.pop()
        while a not in seen and len(seen)<8000:
            x=dis(w,a)
            if x is None: break
            seen.add(a); op=x.mnemonic; o=x.operands
            if op.startswith('ret') or op in('int3','hlt'): break
            if op[0]=='j' or op=='call':
                t=o[0]
                if t.type==x86.X86_OP_IMM:
                    t=t.imm&M32
                    if op=='call': C.add(t)
                    elif op=='jmp' and not f-0x2000<t<f+0x6000: C.add(t); break
                    else: todo.append(t)
                elif op=='jmp':
                    if t.type==x86.X86_OP_MEM and t.mem.index and t.mem.scale==4 and not t.mem.base:
                        q=t.mem.disp&M32
                        for k in range(600):
                            d=struct.unpack('<I',im[q-base+4*k:q-base+4*k+4])[0]
                            if not f<=d<f+0x8000: break
                            todo.append(d)
                    break
                if op=='jmp': break
            a=x.address+x.size
    return sorted(seen),C
def switches(w,f):
    if w not in G: G[w]=load(w)
    memo=G[w][4]
    if f in memo: return memo[f]
    A,C=walk(w,f); im,base=G[w][:2]; out=[]; used=set()
    imm=set()
    for a in A:
        x=dis(w,a)
        for o in x.operands:
            if o.type==x86.X86_OP_IMM and x.mnemonic in('cmp','sub','add'): imm.add((o.imm if x.mnemonic!='add' else -o.imm)&M32)
            elif o.type==x86.X86_OP_MEM and x.mnemonic=='lea': imm.add(-o.mem.disp&M32)
    for a in A:
        x=dis(w,a)
        if a in used or x.mnemonic not in('cmp','sub','dec','add','lea','test','mov'): continue
        o=x.operands
        if x.mnemonic=='mov':
            if o[0].type!=x86.X86_OP_REG or o[0].size!=4 or o[1].type!=x86.X86_OP_MEM: continue
            k=key(x,o[1])
        elif x.mnemonic=='lea':
            if not o[1].mem.base or o[1].mem.index or o[1].mem.base in(x86.X86_REG_EBP,x86.X86_REG_ESP): continue
            k=o[1].mem.base
        else:
            k=key(x,o[0])
            if x.mnemonic!='dec' and x.mnemonic!='test' and o[1].type!=x86.X86_OP_IMM: continue
        if k is None or k in(x86.X86_REG_ESP,x86.X86_REG_EBP): continue
        u=set(); L={run(w,a,k,v,u) for v in (0,1,2,3,7)}
        if sum(dis(w,z).mnemonic in CC for z in u)<2 and not any(dis(w,z).mnemonic=='jmp' for z in u): continue
        S=set(range(-3,260))
        for z in range(4):        # constants met on the way, and sums of them
            for v in list(S)[:0]: pass
        for c in imm: S|={sg(c)+d for d in range(-2,40)}
        if any(c>1000 and c<1<<31 for c in imm):
            for c in list(imm):
                for e in list(imm)[:40]: S|={sg((c+e)&M32)+d for d in(-1,0,1)}
        u=set(); P={}
        for v in S: P.setdefault(run(w,a,k,v&M32,u),set()).add(v)
        if None in P or len(P)<4: continue
        used|=u; out.append((a,k,P))
    memo[f]=(out,C); return memo[f]
def groups(w,f,a,k,S):
    P={}
    for v in S: P.setdefault(run(w,a,k,v&M32,set()),set()).add(v)
    d=max(P,key=lambda q:len(P[q])); return frozenset(frozenset(g) for q,g in P.items() if q!=d)
def allsw(w,f,d):
    R=[]; todo={f}; seen=set()
    for _ in range(d+1):
        nx=set()
        for g in todo:
            if g in seen or len(seen)>60: continue
            seen.add(g); O,C=switches(w,g); R+=[(g,)+o for o in O]; nx|=C
        todo=nx
    return R
def one(L):
    R=[]
    for v,c,s in L:
        O=switches(0,v)[0]; N_=switches(1,c)[0]
        if not O and not N_: continue
        for w,mine,other in((0,O,lambda:allsw(1,c,DEP)),(1,N_,lambda:allsw(0,v,DEP))):
            X=None
            for a,k,P in mine:
                if X is None: X=other()
                best=None
                for g,b,kk,Q in X:
                    S=set().union(*P.values())|set().union(*Q.values())
                    p=groups(w,0,a,k,S); q=groups(1-w,0,b,kk,S)
                    if p==q: best=(0,[],[]); break
                    dd=len(p^q)
                    if best is None or dd<best[0]: best=(dd,[sorted(z)[:12] for z in p-q],[sorted(z)[:12] for z in q-p])
                if best is None: R.append((v,'OC'[w],a,'none',len(P),'',s))
                elif best[0]: R.append((v,'OC'[w],a,best[0],len(P),'%s <> %s'%(sorted(best[1])[:8],sorted(best[2])[:8]),s))
    return R
if __name__=='__main__':
    sym={}
    for l in open(MAP,errors='replace'):
        m=re.match(r'\s*[0-9a-f]{4}:[0-9a-f]{8}\s+(\S+)\s+([0-9a-f]{8})',l)
        if m: sym.setdefault(m[1],int(m[2],16))
    L=[]
    for l in open(PAIRS):
        p=l.split()
        if len(p)>=2 and p[1] in sym and (not ONE or int(p[0],16) in ONE): L.append((int(p[0],16),sym[p[1]],p[1]))
    if ONE: R=one(L)
    else:
        with concurrent.futures.ProcessPoolExecutor(N) as ex: R=sorted(sum(ex.map(one,[L[i::N*12] for i in range(N*12)]),[]),key=lambda r:r[:3])
        with open('build/switch_cases.txt','w') as f:
            for r in R: f.write('%08X\t%s\t%X\t%s\t%s\t%s\t%s\n'%(r[:6]+(sh(r[6]),)))
    print(len(L),len(R),sum(r[1]=='O' for r in R))
    if ONE:
        for r in R: print('%08X\t%s\t%X\t%s\t%s\t%s\t%s'%(r[:6]+(sh(r[6]),)))
