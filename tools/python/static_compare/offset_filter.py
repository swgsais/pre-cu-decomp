# own-field differences whose offset appears nowhere as a number in the other side's code (callees two deep, sums of two)
import re,sys,bisect,collections,concurrent.futures
import capstone,pefile
from sh import sh
EXE,DLL,MAP,PAIRS,TSV=sys.argv[1:6]; DEEP=int(sys.argv[6]) if len(sys.argv)>6 else 2
HEX=re.compile(r'(?<![\w])(-? ?)(0x[0-9a-f]+|\d+)(?![\w])')
def load(which):
    pe=pefile.PE(EXE if which==0 else DLL,fast_load=True); im=bytes(pe.get_memory_mapped_image()); base=pe.OPTIONAL_HEADER.ImageBase
    hi=0x15DC000 if which==0 else base+pe.sections[1].VirtualAddress
    if which==0: starts=sorted({int(l.split(',')[0],16) for l in open('data/target/functions.csv') if l.startswith('0x')})
    else:
        starts=sorted({int(m[1],16) for m in (re.match(r'\s*0001:[0-9a-f]{8}\s+\S+\s+([0-9a-f]{8})\s',l) for l in open(MAP,encoding='latin1')) if m})
    return im,base,hi,starts
G={}
def nums(which,at):
    if which not in G: G[which]=load(which)+({},capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32))
    im,base,hi,starts,memo,md=G[which]
    if at in memo: return memo[at]
    i=bisect.bisect_right(starts,at); end=starts[i] if i<len(starts) else at+4000
    end=min(end,at+12000); N=set(); K=set()
    for a,n,op,arg in md.disasm_lite(im[at-base:end-base],at):
        if op in('call','jmp') and arg.startswith('0x'):
            t=int(arg,16)
            if not at<=t<end and base<=t<hi: K.add(t)
            continue
        if op[0]=='j': continue
        for sg,x in HEX.findall(arg.replace('*4','').replace('*8','').replace('*2','')):
            v=int(x,16) if x.startswith('0x') else int(x)
            if v>0x7fffffff: v-=1<<32
            if '-' in sg: v=-v
            N.add(v)
            if op=='sub': N.add(-v)
            if 'xmmword' in arg: N.update((v+4,v+8,v+12))
            elif 'qword' in arg: N.add(v+4)
        if 'movs' in op or 'stos' in op: N.add('string')
    memo[at]=(N,K); return memo[at]
def reach(which,at,deep):
    out=set(); todo={at}; seen=set()
    for _ in range(deep+1):
        nxt=set()
        for f in todo:
            if f in seen or len(seen)>150: continue
            seen.add(f); N,K=nums(which,f); out|=N; nxt|=K
        todo=nxt-seen
    return out
def one(rows,at):
    R=[]
    for l in rows:
        v,a,b,s=l.rstrip('\n').split('\t'); A={int(x,16) for x in a.split()}; B={int(x,16) for x in b.split()}
        if A==B: continue
        v=int(v,16); out=[]
        for which,miss,addr in((1,A-B,at[s]),(0,B-A,v)):
            if not miss: out.append([]); continue
            N=reach(which,addr,DEEP); M={x for x in N if isinstance(x,int)}
            out.append(sorted(x for x in miss if x not in M and not any(x-y in M for y in M if 0<abs(y)<0x4000)))
        if out[0] or out[1]: R.append((v,out[0],out[1],s))
    return R
if __name__=='__main__':
    at={}
    for l in open(MAP,encoding='latin1'):
        m=re.match(r'\s*0001:[0-9a-f]{8}\s+(\S+)\s+([0-9a-f]{8})\s',l)
        if m: at.setdefault(m[1],int(m[2],16))
    L=[l for l in open(TSV)]
    with concurrent.futures.ProcessPoolExecutor(8) as ex: R=sum(ex.map(one,[L[i::8] for i in range(8)],[at]*8),[])
    R.sort(); H=lambda q:' '.join('%X'%x if x>=0 else '-%X'%-x for x in q[:10])
    for v,a,b,s in R: print('%08X orig %s | ours %s | %s'%(v,H(a),H(b),sh(s)[:100]))
