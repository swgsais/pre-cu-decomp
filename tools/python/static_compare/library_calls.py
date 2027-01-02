# calls of live copies into the C library of our DLL, by function. python tools/python/static_compare/library_calls.py DLLBASE PAIRS
import sys,re,os,bisect,collections,pefile,capstone
from concurrent.futures import ProcessPoolExecutor
DB=sys.argv[1] if len(sys.argv)>1 else os.environ['F_DB']; PF=sys.argv[2] if len(sys.argv)>2 else os.environ['F_PF']; os.environ['F_DB']=DB; os.environ['F_PF']=PF
G={}
def load():
    at={}; lib={}
    for l in open(DB+'.map',encoding='latin1'):
        m=re.match(r'\s*([0-9a-f]{4}):[0-9a-f]{8}\s+(\S+)\s+([0-9a-f]{8})\s(.*)',l)
        if m and m[1]=='0001':
            a=int(m[3],16); at.setdefault(m[2],a)
            if re.search(r'LIBCMT|libucrt|libvcruntime|LIBCPMT',m[4],re.I) and not m[2].startswith('$'): lib.setdefault(a,m[2])
    G['at']=at; G['lib']=lib; G['st']=sorted(set(at.values())); G['im']=pefile.PE(DB+'.dll',fast_load=True).get_memory_mapped_image(); G['md']=capstone.Cs(3,4)
def one(C):
    if not G: load()
    R=[]
    for v,s in C:
        a=G['at'].get(s)
        if a is None: continue
        i=bisect.bisect_right(G['st'],a); e=G['st'][i] if i<len(G['st']) else a+4000
        for x in G['md'].disasm(G['im'][a-0x10000000:e-0x10000000],a):
            if x.mnemonic in('call','jmp') and x.op_str.startswith('0x'):
                n=G['lib'].get(int(x.op_str,16))
                if n: R.append((n,v))
    return R
if __name__=='__main__':
    live={l.strip().upper() for l in open('data/recomp/hook_allow.txt')}
    P=[(l[2:10],l[11:].strip()) for l in open(PF)]; P=[p for p in P if p[0].upper() in live]; C=[P[i:i+500] for i in range(0,len(P),500)]
    T=collections.defaultdict(list)
    with ProcessPoolExecutor(6) as e:
        for r in e.map(one,C):
            for n,v in r: T[n].append(v)
    for n,L in sorted(T.items(),key=lambda t:-len(t[1])): print(len(L),n,len(set(L)),' '.join(sorted(set(L))[:10]))
