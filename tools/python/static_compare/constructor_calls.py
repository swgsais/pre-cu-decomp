# live functions whose body makes the same direct calls but with different nesting under "new": member calls on a freshly created object
# original: calls between operator new's null test and the join; ours: after the join (or the reverse)
import re,sys,pefile,capstone,os,bisect,collections
from concurrent.futures import ProcessPoolExecutor
DB=sys.argv[1] if len(sys.argv)>1 else os.environ['F520_DB']; PF=sys.argv[2] if len(sys.argv)>2 else os.environ['F520_PF']; os.environ['F520_DB']=DB; os.environ['F520_PF']=PF
G={}
def load():
    at={}
    for l in open(DB+'.map',encoding='latin1'):
        m=re.match(r'\s*[0-9a-f]{4}:[0-9a-f]{8}\s+(\S+)\s+([0-9a-f]{8})\s',l)
        if m: at.setdefault(m[1],int(m[2],16))
    G['at']=at; G['E']=[(pefile.PE(os.environ['SWG_EXE'],fast_load=True).get_memory_mapped_image(),0x400000),(pefile.PE(DB+'.dll',fast_load=True).get_memory_mapped_image(),0x10000000)]
    G['nm']=[{int(l.split()[0],16):l.split()[1] for l in open(PF) if len(l.split())>1},{v:k for k,v in at.items()}]
    N={k:n for k,n in G['nm'][0].items()}
    for n in N.values():
        if n in at: G['nm'][1][at[n]]=n
    G['new']=[{0xAC15C0},{at['??2@YAPAXI@Z']}]; G['md']=capstone.Cs(3,4)
    G['st']=[sorted(int(l.split()[0],16) for l in open(PF)),sorted(set(at.values()))]
def blocks(w,a):
    im,b=G['E'][w]; ST=G['st'][w]; i=bisect.bisect_right(ST,a); end=ST[i] if i<len(ST) else a+20000; R=[]; L=list(G['md'].disasm(im[a-b:min(end,a+20000)-b],a))
    for i,x in enumerate(L):
        if x.mnemonic=='call' and x.op_str.startswith('0x') and int(x.op_str,16) in G['new'][w]:
            for y in L[i+1:i+14]:
                if y.mnemonic in('je','jz') and y.op_str.startswith('0x'):
                    t=int(y.op_str,16)
                    if t>y.address: R.append((y.address,t))
                    break
                if y.mnemonic=='call': break
    I=set(); U=set()
    for z in L:
        if z.mnemonic=='call' and z.op_str.startswith('0x'):
            q=int(z.op_str,16); n=G['nm'][w].get(q)
            if n: (I if any(a<z.address<t for a,t in R) else U).add(n)
    return I,U
def one(C):
    if not G: load()
    O=[]
    for v,s in C:
        if s not in G['at']: continue
        try: a,b=blocks(0,v),blocks(1,G['at'][s])
        except Exception: continue
        d=[x for x in a[0]-a[1] if x in b[1] and x not in b[0]]; e=[x for x in b[0]-b[1] if x in a[1] and x not in a[0]]
        if d or e: O.append((v,s,d,e))
    return O
if __name__=='__main__':
    P=[(int(l.split()[0],16),l.split()[1]) for l in open(PF) if len(l.split())>1]; C=[P[i:i+400] for i in range(0,len(P),400)]
    with ProcessPoolExecutor(6) as e:
        for r in e.map(one,C):
            for v,s,a,b in r: print('%08X %s | %s | %s'%(v,s[:70],' '.join(x[:40] for x in a),' '.join(x[:40] for x in b)))
