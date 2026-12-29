# argument bytes that the callers of each cdecl function of the target push, and those that our symbols take -> build/stack_args.pkl
# afterwards: from stack_args import args_ok
import os,re,sys,pickle,collections,struct
VOID=re.compile(r'@@(?:Y[AGI]|[CKS][AGI]|[AEIMQU][A-D][AEGI])X'); BARE=re.compile(rb'\xc3|\xc2..',re.S)
F='build/stack_args.pkl'; _A=None
def strip(b):
    'our bytes without filler and without a frame that is set up and not used'
    b=bytes(b).rstrip(b'\xcc\x90')
    if b.endswith(b'\xc2\0\0'): b=b[:-3]+b'\xc3'
    if b[:3]==b'\x55\x8b\xec':
        b=b[3:]
        if b[:4]==b'\x51\x89\x4d\xfc': b=b[4:]           # keeps `this` and never reads it
        for q in (b'\x8b\xe5\x5d',b'\xc9',b'\x5d'):
            for r in (b'\xc3',b[-3:]):
                if b.endswith(q+r): return b[:-len(q+r)]+r
    return b
def args_ok(t,u):
    '''False when the callers of address t push another number of argument bytes than symbol u takes, or when t is
    shorter than 5 bytes and u is not the same code (a function that gives back nothing is not one that gives back `this`)'''
    global _A
    if _A is None: _A=pickle.load(open(F,'rb')) if os.path.exists(F) else ({},{},{},{})
    if t in _A[2] and u in _A[3] and _A[2][t]!=_A[3][u]: return False
    if BARE.fullmatch(_A[2].get(t,b'')) and not u.startswith('??1') and not VOID.search(u): return False     # a lone `ret` gives back nothing
    e=_A[1].get(u); s=_A[0].get(t)
    if e is None or not s: return True
    c,read=s
    if read>e: return False
    if not c: return True
    lo=min(c)
    if lo<e: return c[lo]<2 and sum(c.values())>1
    return lo==e or sum(c.values())<3        # more than the symbol takes: two clean-ups in one, when there are only a few sites
if __name__=='__main__':
    s=open('tools/python/hook_cdecl_check.py',encoding='utf-8').read(); s=s[s.index('dh=ctypes'):s.index('pe=pefile.PE(EXE')]
    import ctypes,re,csv,pefile,capstone
    from capstone import x86 as X
    exec(s)
    pe=pefile.PE(os.environ['SWG_EXE'],fast_load=True); B=pe.OPTIONAL_HEADER.ImageBase
    R={int(r['va'],16):r for r in csv.DictReader(open('symbols/functions.csv',encoding='utf-8'))}; W={v for v,r in R.items() if '_STL' in r['name'] or r['status']=='named' or r['name'].startswith('pc_')}
    S=collections.defaultdict(collections.Counter)
    for x in pe.sections:
        if not x.Characteristics&0x20: continue
        d=x.get_data(); a=B+x.VirtualAddress; i=0
        while True:
            i=d.find(b'\xE8',i)
            if i<0 or i+8>len(d): break
            t=(a+i+5+struct.unpack_from('<i',d,i+1)[0])&0xffffffff
            if t in W and d[i+5]==0x83 and d[i+6]==0xC4: S[t][d[i+7]]+=1
            i+=1
    sizes={int(r['va'],16):int(r['size']) for r in csv.DictReader(open('data/target/functions.csv',encoding='utf-8'))}; md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); md.detail=True; T={}
    for t in W:
        if t not in sizes: continue
        c=pe.get_data(t-B,min(sizes[t],1500)); m=0
        if c[:3]==b'\x55\x8b\xec' and b'\x83\xe4' not in c[:40]:
            for q in md.disasm(c,t):
                if q.id==X.X86_INS_LEA: continue
                for o in q.operands:
                    if o.type==X.X86_OP_MEM and o.mem.base==X.X86_REG_EBP and not o.mem.index and 8<=o.mem.disp<0x60: m=max(m,(o.mem.disp-8)//4*4+4)
        T[t]=(dict(S.get(t,{})),m)
    G=pickle.load(open('build/ob0.pkl','rb')); G=G if isinstance(G,dict) else G[0]; A={}
    for u in G:
        if '@@Y' in u or '@@S' in u: 
            e=argbytes(u)
            if e is not None: A[u]=e
    H=pickle.load(open('build/ob0code.pkl','rb')); H=H if isinstance(H,dict) else H[0]
    Y={t:bytes(pe.get_data(t-B,sizes[t])) for t in sizes if sizes[t]<5}; Z={u:strip(q[0])[:16] for u,q in H.items() if b"\xe8" not in q[0] and b"\xe9" not in q[0]}
    pickle.dump((T,A,Y,Z),open(F,'wb')); print(len(T),len(A),len(Y),len(Z))
    bad=n=0
    for l in open('build/hooks/pairs.txt'):
        v,u=l.split(); v=int(v,16)
        if u in A and v in T and T[v][0]: n+=1; bad+=not args_ok(v,u)
    print('known pairs',n,'against',bad)
