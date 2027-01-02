# number of float comparisons of each function, original against a rebuilt x87 DLL; functions only one side calls count as part of the caller
#   python tools/python/static_compare/instruction_counts.py EXE DLL MAP PAIRS [fcom|fst|imul...]
import re,sys,os,capstone,pefile,collections,concurrent.futures
EXE,DLL,MAP,PAIRS=sys.argv[1:5]; KIND=sys.argv[5] if len(sys.argv)>5 else 'fcom'
T={'fcom':lambda x:x.mnemonic.startswith(('fcom','fucom','ftst')),
   'fild':lambda x:x.mnemonic.startswith('fild'),
   'fdiv':lambda x:x.mnemonic.startswith(('fdiv','fidiv')),
   'fsqrt':lambda x:x.mnemonic=='fsqrt',
   'idiv':lambda x:x.mnemonic in('idiv','div'),
   'muldiv':lambda x:x.mnemonic.startswith(('fmul','fdiv','fimul','fidiv')),
   'addsub':lambda x:x.mnemonic.startswith(('fadd','fsub','fiadd','fisub')),
   'trig':lambda x:x.mnemonic in('fsin','fcos','fptan','fpatan','fsincos') or (x.mnemonic in('call','jmp') and x.op_str.startswith('0x') and int(x.op_str,16) in TRIG),
   'fneg':lambda x:x.mnemonic in('fchs','fabs')}[KIND]
G={}
TRIG=set()
def load():
    for w,p in ((0,EXE),(1,DLL)):
        pe=pefile.PE(p,fast_load=True); G[w]=(bytes(pe.get_memory_mapped_image()),pe.OPTIONAL_HEADER.ImageBase,{})
    at={}
    for l in open(MAP,encoding='latin1'):
        m=re.match(r'\s*[0-9a-f]{4}:[0-9a-f]{8}\s+(\S+)\s+([0-9a-f]{8})\s',l)
        if m: at.setdefault(m[1],int(m[2],16))
    TRIG.update(at[k] for k in ('__CItan','__CIsin','__CIcos','__CIatan2','__CIacos','__CIasin','_tan','_sin','_cos','_atan2','_acos','_asin','_atan') if k in at); TRIG.update((0x131F54D,0x1321D5D))
    G['o2c']=collections.defaultdict(set); G['c2o']=collections.defaultdict(set)
    for l in open(PAIRS):
        s=l[11:].strip()
        if s in at: G['o2c'][int(l[2:10],16)].add(at[s]); G['c2o'][at[s]].add(int(l[2:10],16))
    G['md']=capstone.Cs(3,4)
def scan(w,f):
    im,base,memo=G[w]
    if f in memo: return memo[f]
    n=0; K=[]; far=f
    for x in G['md'].disasm(im[f-base:f-base+16000],f):
        o=x.mnemonic
        if T(x): n+=1
        if o in('call','jmp') and x.op_str.startswith('0x'):
            t=int(x.op_str,16)
            if o=='call' or not f<=t<f+16000: K.append(t)
        if o[0]=='j' and x.op_str.startswith('0x') and f<=int(x.op_str,16)<f+16000: far=max(far,int(x.op_str,16))
        if o=='int3': break
        if (o.startswith('ret') or o=='jmp') and x.address>=far: break
    # jump to a jump
    memo[f]=(n,K); return memo[f]
def total(w,f,d,seen):
    if f in seen or d<0 or f in TRIG: return 0
    n,K=scan(w,f); return n+sum(total(w,k,d-1,seen|{f}) for k in K)
def one(L):
    if not G: load()
    R=[]
    for v,c,s in L:
        a,A=scan(0,v); b,B=scan(1,c)
        if not a and not b and not A and not B: continue
        cB=set().union(*[G['c2o'].get(t,set()) for t in B]) if B else set(); oA=set(A)
        a0,b0=a,b; a+=sum(total(0,t,2,frozenset()) for t in A if t not in cB)
        b+=sum(total(1,t,2,frozenset()) for t in B if not (G['c2o'].get(t,set())&oA))
        if a!=b: R.append((v,a,b,'%d+%d %d+%d %s'%(a0,a-a0,b0,b-b0,s)))
    return R
if __name__=='__main__':
    load()
    live={l.strip().upper() for l in open('build/_livel.txt')}
    L=[]
    for l in open(PAIRS):
        v=int(l[2:10],16)
        if l[2:10].upper() in live and v in G['o2c']: L.append((v,min(G['o2c'][v]),l[11:].strip()))
    with concurrent.futures.ProcessPoolExecutor(8) as ex: R=sum(ex.map(one,[L[i::48] for i in range(48)]),[])
    nm={}
    print(len(L),len(R),'more in the original',sum(a>b for v,a,b,s in R))
    for v,a,b,s in sorted(R): print('%08X O %d C %d %s'%(v,a,b,s[:110]))
