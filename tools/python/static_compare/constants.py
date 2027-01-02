# numbers, floats and texts that one side uses in its own body and that appear nowhere on the other side, callees included
import re,sys,bisect,struct,concurrent.futures
import capstone,pefile
from capstone import x86
from sh import sh
EXE,DLL,MAP,PAIRS=sys.argv[1:5]; DEEP=int(sys.argv[5]) if len(sys.argv)>5 else 4; N=8
def load(which):
    pe=pefile.PE(EXE if which==0 else DLL,fast_load=True); im=bytes(pe.get_memory_mapped_image()); base=pe.OPTIONAL_HEADER.ImageBase
    hi=0x15DC000 if which==0 else base+pe.sections[1].VirtualAddress
    if which==0: starts=sorted({int(l.split(',')[0],16) for l in open('data/target/functions.csv') if l.startswith('0x')})
    else: starts=sorted({int(m[1],16) for m in (re.match(r'\s*0001:[0-9a-f]{8}\s+\S+\s+([0-9a-f]{8})\s',l) for l in open(MAP,encoding='latin1')) if m})
    md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); md.detail=True
    return im,base,hi,starts,{},md
G={}
TEXT=re.compile(rb'[\x09\x0a\x0d\x20-\x7e]{3,200}\0')
def fl(x):
    return None if x!=x or abs(x)>1e30 or abs(x)<1e-12 else '%.5g'%x
def nums(which,at):
    if which not in G: G[which]=load(which)
    im,base,hi,starts,memo,md=G[which]
    if at in memo: return memo[at]
    i=bisect.bisect_right(starts,at); end=starts[i] if i<len(starts) else at+4000; end=min(end,at+12000)
    V=set(); K=set(); I={}
    top=base+len(im)
    def data(p,op,size):
        if 'f' ==op[0] and op[:3]!='fxc' or op.endswith(('ss','sd','ps','pd','dqa','dqu','q')):
            try: x=struct.unpack('<d',im[p-base:p-base+8])[0] if size==8 else struct.unpack('<f',im[p-base:p-base+4])[0]
            except struct.error: return
            s=fl(x)
            if s: V.add('F'+s); V.add('F'+fl(1/x)) if fl(1/x) else 0
            if size==16:
                for k in range(4):
                    y=struct.unpack('<f',im[p-base+4*k:p-base+4*k+4])[0]; s=fl(y)
                    if s: V.add('F'+s)
                    V.add(struct.unpack('<i',im[p-base+4*k:p-base+4*k+4])[0])
    for x in md.disasm(im[at-base:end-base],at):
        op=x.mnemonic
        if op[0]=='j' or op=='call':
            o=x.operands[0]
            if o.type==x86.X86_OP_IMM:
                t=o.imm&0xFFFFFFFF
                if not at<=t<end and base<=t<hi: K.add(t)
            continue
        for o in x.operands:
            if o.type==x86.X86_OP_IMM:
                v=o.imm&0xFFFFFFFF
                if hi<=v<top:
                    m=TEXT.match(im,v-base)
                    if m: V.add('S'+m[0][:-1].decode('latin1').lower())
                elif base<=v<hi: pass
                else:
                    if o.size==4 and op in('mov','push') and 0x2F800000<=(v&0x7fffffff)<0x60000000:
                        s=fl(struct.unpack('<f',struct.pack('<I',v))[0])
                        if s: V.add('F'+s); continue
                    V.add(v if v<0x80000000 else v-(1<<32))
            elif o.type==x86.X86_OP_MEM:
                d=o.mem.disp&0xFFFFFFFF
                if hi<=d<top:
                    if not o.mem.base and not o.mem.index: data(d,op,o.size)
                    m=TEXT.match(im,d-base)
                    if m: V.add('S'+m[0][:-1].decode('latin1').lower())
                elif base<=d<hi: pass
                elif o.mem.base not in(x86.X86_REG_EBP,x86.X86_REG_ESP):
                    v=d if d<0x80000000 else d-(1<<32); V.add(v)
                    if o.size>=8: V.add(v+4)
                    if o.size==16: V.update((v+8,v+12))
    memo[at]=(V,K); return memo[at]
def reach(which,at,deep):
    out=set(); todo={at}; seen=set()
    for _ in range(deep+1):
        nxt=set()
        for f in todo:
            if f in seen or len(seen)>200: continue
            seen.add(f); V,K=nums(which,f); out|=V; nxt|=K
        todo=nxt-seen
    return out
def near(x,M):
    if isinstance(x,str):
        if x in M: return True
        if x[0]=='F':
            f=float(x[1:]); return any('F%.5g'%y in M for y in (-f,f*2,f/2,1/f,-1/f)) or f==int(f) and int(f) in M
        return any(isinstance(y,str) and y[0]=='S' and (x[1:] in y or y[1:] in x) and len(y)>4 for y in M)
    return x in M or -x in M or ~x in M or x-1 in M or x+1 in M or any(isinstance(y,int) and 0<abs(y)<0x4000 and x-y in M for y in M)
def one(rows):
    R=[]
    for v,c,s in rows:
        A=nums(0,v)[0]; B=nums(1,c)[0]
        a=A-B; b=B-A
        big=lambda q:{x for x in q if isinstance(x,str) or not -0x10<x<0x10 and x not in(255,0xFFFF,0xFF00,0x7FFFFFFF,-0x80000000)}
        a=big(a); b=big(b)
        if a: N_=reach(1,c,DEEP); a={x for x in a if not near(x,N_)}
        if b: N_=reach(0,v,DEEP); b={x for x in b if not near(x,N_)}
        if a or b: R.append((v,a,b,s))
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
    with concurrent.futures.ProcessPoolExecutor(N) as ex: R=sum(ex.map(one,[L[i::N*4] for i in range(N*4)]),[])
    R.sort(); H=lambda q:' '.join(x[:60].replace('\n','/') if isinstance(x,str) else '%X'%x if x>=0 else '-%X'%-x for x in sorted(q,key=str)[:12])
    print(len(L),len(R))
    for v,a,b,s in R: print('%08X orig %s | ours %s | %s'%(v,H(a),H(b),sh(s)[:100]))
