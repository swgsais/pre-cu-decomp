# object fields that one side compares or tests and the other side reads or not, but never compares (callees DEPTH deep). EXE DLL MAP PAIRS DEPTH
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
for g in 'acdb':
    for n in ('e%sx'%g,'%sx'%g,'%sl'%g,'%sh'%g): FULL[n]='e%sx'%g
for n in('esi','edi','ebp','esp'): FULL[n]=n; FULL[n[1:]]=n
STK=(x86.X86_REG_EBP,x86.X86_REG_ESP)
VOL=('eax','ecx','edx')
def walk(w,f):
    if w not in G: G[w]=load(w)
    im,base,hi,md,memo=G[w]
    if f in memo: return memo[f]
    T=set(); S=set(); C=set(); seen=set(); todo=[(f,{})]; top=base+len(im)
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
                    if op=='call': C.add(t); [st.pop(r,None) for r in VOL]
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
                else: [st.pop(r,None) for r in VOL]
                if op=='jmp': break
                a=x.address+x.size; continue
            def key(k):
                if k.type!=x86.X86_OP_MEM: return None
                m=k.mem
                if m.base in STK and not m.index: return ('s',m.base,m.disp)
                if m.base and m.base not in STK and not m.index: return m.disp
                return None
            def fld(k):
                y=key(k)
                return y if isinstance(y,int) else st.get(y) if y is not None else None
            def rg(k): return FULL.get(x.reg_name(k.reg)) if k.type==x86.X86_OP_REG else None
            def val(k):
                y=fld(k)
                if y is not None: return y
                r=rg(k); return st.get(r) if r else None
            if op in('cmp','test','bt') and len(o)==2:
                for k in o:
                    y=val(k)
                    if y is not None: T.add(y)
            elif op in('comiss','ucomiss','fcomp','fcom','fucomp','fcompp','minss','maxss'):
                for k in o:
                    y=fld(k)
                    if y is not None: S.add(y)
            elif op in('fld','fild','movss','cvtsi2ss','cvtps2pd','cvtdq2ps','movd','movsd','fsub','fsubr','fadd','fmul','subss','addss','mulss'):
                for k in o[-1:]:
                    y=fld(k)
                    if y is not None: S.add(y)
            elif op in('mov','movzx','movsx') and len(o)==2:
                p,q=o; r=rg(p); y=val(q)
                if r:
                    if y is not None: st[r]=y
                    else: st.pop(r,None)
                else:
                    z=key(p)
                    if isinstance(z,tuple):
                        if y is not None: st[z]=y
                        else: st.pop(z,None)
            elif op in('sub','add','and','or','xor','shr','sar','shl','dec','inc','neg','sbb','cmovb','cmovae','cmove','cmovne','cmovg','cmovl','cmovge','cmovle','cmova','cmovbe'):
                r=rg(o[0]); y=val(o[0]); z=val(o[1]) if len(o)>1 else None
                if op=='xor' and len(o)>1 and o[1].type==x86.X86_OP_REG and rg(o[1])==r: st.pop(r,None)
                else:
                    if y is not None: T.add(y)           # the flags of arithmetic may be used
                    if z is not None: T.add(z)
                    if r and y is None and z is not None: st[r]=z
            elif len(o) and op not in('push','lea'):
                r=rg(o[0])
                if r: st.pop(r,None)
            elif op=='lea':
                r=rg(o[0]); m=o[1].mem; b=FULL.get(x.reg_name(m.base)) if m.base else None
                if b and b in st and m.base not in STK: st[r]=st[b]
                else: st.pop(r,None)
            a=x.address+x.size
    memo[f]=(T,S,C); return memo[f]
def reach(w,f,d):
    A=set(); todo={f}; seen=set()
    for _ in range(d+1):
        nx=set()
        for g in todo:
            if g in seen or len(seen)>300: continue
            seen.add(g); T,S,C=walk(w,g); A|=T|S; nx|=C
        todo=nx
    return A
def one(L):
    R=[]
    for v,c,s in L:
        o=walk(0,v)[0]; n=walk(1,c)[0]; r=[]
        for nm,a,b,w,g in(('orig',o,n,1,c),('ours',n,o,0,v)):
            if a-b:
                x=a-reach(w,g,D)
                x={y for y in x if -0x400<y<0x10000}
                if x: r.append(nm+' '+','.join('%X'%y for y in sorted(x)[:10]))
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
    K=[L[i::N*8] for i in range(N*8)]
    with concurrent.futures.ProcessPoolExecutor(N) as ex: R=sorted(sum(ex.map(one,K),[]))
    with open('build/compared_fields.txt','w') as f:
        for v,r,s in R: f.write('%08X\t%s\t%s\n'%(v,r,sh(s)))
    print(len(L),len(R),sum('orig' in r for _,r,_ in R),sum('ours' in r for _,r,_ in R))
