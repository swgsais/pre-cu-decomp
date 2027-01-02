# floats used by a function on one side that the other side's floats cannot explain (folding allowed). EXE DLL MAP PAIRS
import re,sys,struct,bisect,concurrent.futures,itertools
import capstone,pefile
from capstone import x86
from sh import sh
EXE,DLL,MAP,PAIRS=sys.argv[1:5]; N=10
RT={}
for l in open('build/float_globals.tsv'):
    a,v=l.split(); RT[int(a,16)]=float(v)
G={}
def load(w):
    pe=pefile.PE(DLL if w else EXE,fast_load=True); im=bytes(pe.get_memory_mapped_image()); base=pe.OPTIONAL_HEADER.ImageBase
    md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); md.detail=True
    return im,base,(base+pe.sections[1].VirtualAddress if w else 0x15DC000),md,{}
def walk(w,f):
    if w not in G: G[w]=load(w)
    im,base,hi,md,memo=G[w]
    if f in memo: return memo[f]
    F=set(); C=set(); seen=set(); todo=[f]; top=base+len(im)
    def add(x):
        if x==x and 1e-7<abs(x)<1e9: F.add(float('%.5g'%abs(x)))
    def val(p,n):
        try: return RT[p] if not w and p in RT and n==4 else struct.unpack('<d' if n==8 else '<f',im[p-base:p-base+n])[0]
        except struct.error: return float('nan')
    while todo:
        a=todo.pop()
        while a not in seen and base<=a<hi and len(seen)<6000:
            x=next(md.disasm(im[a-base:a-base+16],a,1),None)
            if x is None: break
            seen.add(a); op=x.mnemonic; o=x.operands
            if op.startswith('ret') or op=='int3' or op=='hlt': break
            if op=='fld1': F.add(1.0)
            if op=='fldpi': F.add(3.1416)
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
                a=x.address+x.size; continue
            for k in o:
                if k.type==x86.X86_OP_MEM and not k.mem.index and not k.mem.base:
                    p=k.mem.disp&0xffffffff
                    if hi<=p<top:
                        if op[0]=='f' and op[:3] not in('fis','fil','fni','fid','fim','fia','fic') and op not in('fst','fstp','fldcw','fnstcw') : add(val(p,k.size))
                        elif op.endswith('ss') and op!='movss' or op=='movss' and o[1] is k or op in('cvtss2sd',): add(val(p,4))
                        elif op.endswith('sd') and (op!='movsd' or o[1] is k): add(val(p,8))
                        elif op.endswith(('ps','pd','dqa','dqu')) and o[-1].type==x86.X86_OP_MEM:
                            if op.endswith('pd') or op=='comisd':
                                add(val(p,8)); add(val(p+8,8))
                            else:
                                for j in range(0,16,4): add(val(p+j,4))
                        elif op in('comisd','ucomisd'): add(val(p,8))
                        elif op=='mov' and o[1] is k and k.size==4 and not(w==0 and p>=0x184D000 and p not in RT):
                            y=val(p,4)
                            if y==y and 1e-4<abs(y)<1e5: add(y)
                elif k.type==x86.X86_OP_IMM and k.size==4 and op in('mov','push'):
                    v=k.imm&0xffffffff
                    if 0x38000000<=(v&0x7fffffff)<0x4a000000:
                        y=struct.unpack('<f',struct.pack('<I',v))[0]; add(y)
            a=x.address+x.size
    memo[f]=(F,C); return memo[f]
def reach(w,f,d):
    S=set(); todo={f}; seen=set()
    for _ in range(d+1):
        nx=set()
        for g in todo:
            if g in seen or len(seen)>150: continue
            seen.add(g); F,C=walk(w,g); S|=F; nx|=C
        todo=nx
    return S
K=[1,2,3,4,8,16,.5,.25,.125,3.14159265,6.2831853,1.5707963,.78539816,57.29578,.01745329,60,24,180,360,100,10,1000,255,128,1024]
def expl(x,M):
    M=list(M)[:60]
    for y in M+K:
        for z in M+K:
            for c in (y*z,y/z,y-z,y+z):
                if c and abs(x-abs(c))<=3e-4*x: return True
    for y in M:
        for z in M:
            for q in M+K[:13]:
                for c in (y*z*q,y*z/q,(y-z)*q,(y+z)*q,(y-z)/q,y/z/q,y*q-z,y*q+z):
                    if c and abs(x-abs(c))<=2e-4*x: return True
    return False
def uses(t,x,A):
    M=list(A)[:60]; E=[1,2,.5,4,.25]
    for y in M+E:
        for c in (x*y,x/y,y/x,x-y,x+y):
            if c and abs(t-abs(c))<=3e-4*t: return True
            for z in M+E:
                for d in (c*z,c/z if z else 0,c+z,c-z):
                    if d and abs(t-abs(d))<=1.5e-4*t: return True
    return False
def one(L):
    R=[]
    for v,c,s in L:
        A=walk(0,v)[0]; B=walk(1,c)[0]; a=A-B; b=B-A
        if a: RB=reach(1,c,3); a={x for x in a if not any(abs(x-y)<=3e-4*x for y in RB)}
        if b: RA=reach(0,v,3); b={x for x in b if not any(abs(x-y)<=3e-4*x for y in RA)}
        # an original value is fine when it is a factor of an explained own value; an own value when the originals give it
        b2={x for x in b if not expl(x,A)}
        MAG={0.00010851,0.0029434,829.32,0.26718,849.15}
        a2=set()
        for x in a:
            if any(abs(x-m)<=3e-4*x for m in MAG) or x==1: continue
            near=[x*2,x/2,1/x,x*4,x/4,x*x,x**.5,2/x,.5/x]
            if any(abs(n-y)<=3e-4*n for n in near for y in B): continue
            if any(uses(y,x,A) for y in b): continue
            a2.add(x)
        if a2 or b2: R.append((v,sorted(a2),sorted(b2),s))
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
    R.sort(); f=lambda q:' '.join('%g'%x for x in q[:9])
    print(len(L),len(R))
    for v,a,b,s in R: print('%08X orig %s | ours %s | %s'%(v,f(a),f(b),sh(s)[:90]))
