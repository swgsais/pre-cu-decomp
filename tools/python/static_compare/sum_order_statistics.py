# order of three-term sums in every live function: original (and our DLL with OURS=1), all-N and all-T paths -> build/sum_order_statistics_{o,c}.tsv
import re,sys,collections,concurrent.futures
import os
if len(sys.argv)>3: os.environ["F442"]=" ".join(sys.argv[1:4])
DBASE,PF,SIDE=os.environ["F442"].split(" ")
sys.argv=['x',DBASE,PF]
exec(open(os.path.join(os.path.dirname(os.path.abspath(__file__)),'x87_expressions.py')).read().split("if __name__")[0])
TOK=r'(?:\([^()]*\)|[^\s()*]+)'
T3=re.compile(r'\(\((%s)\*(%s) \+ (%s)\*(%s)\) \+ (%s)\*(%s)\)'%((TOK,)*6))
def comp(s):
    m=re.search(r'\.(-?[0-9A-F]+)( - .*)?\)?$',s.split(' - ')[0].strip('()')) ; return int(m[1],16) if m else None
def loc(s):
    m=re.match(r'\(?loc([0-9A-F]+)',s); return -int(m[1],16) if m else None
def key(t):
    # three products; find the operand side whose offsets step by 4 -> component of the last product, by rank
    best=None
    P=[(t[0],t[1]),(t[2],t[3]),(t[4],t[5])]
    import itertools
    for c in itertools.product((0,1),repeat=3):
        o=[ (comp(P[i][c[i]]) if comp(P[i][c[i]]) is not None else loc(P[i][c[i]])) for i in range(3)]
        if None in o: continue
        r=sorted(o)
        if r[1]-r[0]==4 and r[2]-r[1]==4:
            q=[ (comp(P[i][1-c[i]]) if comp(P[i][1-c[i]]) is not None else loc(P[i][1-c[i]])) for i in range(3)]
            last='xyz'[r.index(o[2])]
            sq=all(a==b for a,b in P); df=' - ' in P[0][0]
            if sq: k='distsq' if df else 'magsq'
            elif None in q: k='dot?'
            else:
                z=sorted(q); d=(z[1]-z[0],z[2]-z[1])
                if d==(4,4): k='dot'
                elif d==(16,16): k='p2l'
                else: k='dot%s'%(d,)
            # a dot of a matrix row with a vector: both step by 4; row given by offset/16 of a base that is not a stack cell
            if k=='dot':
                R=[x for x in (r,z) if x[0]%16==0 and False]
            v=(k,last,str(r[0]),str(sorted(q)[0]) if None not in q else '')
            if best is None or k in('p2l','magsq','distsq'): best=v
    return best
def one(L):
    out=[]
    for v,f in L:
        C=collections.Counter()
        for p in ('','T'*60):
            try: E=set(run(W,f,p))
            except Exception: E=set()
            for e in E:
                for t in T3.findall(e):
                    k=key(t)
                    if k: C[(k,' | '.join('*'.join(t[i:i+2]) for i in (0,2,4)))]+=1
        for (k,s) in C: out.append('%08X\t%s\t%s'%(v,'\t'.join(k),s))
    return out
W=0 if SIDE=='o' else 1
if __name__=='__main__':
    live=[l.strip().upper() for l in open('build/_livel.txt')]
    im=I[W][0]; base=I[W][1]; L=[]
    for v in live:
        s=P.get(v)
        if W and s not in at: continue
        L.append((int(v,16),at[s] if W else int(v,16)))
    b=im
    def few(f):
        x=b[f-base:f-base+3000]; k=x.find(b'\xc3\x90\x90')
        return sum(x.count(c) for c in (b'\xde\xc1',b'\xd8\xc1',b'\xde\xc2',b'\xde\xc3',b'\xde\xc4',b'\xde\xc5',b'\xdc\xc1',b'\xdc\xc2'))
    L=[q for q in L if few(q[1])]; print(len(L),flush=True)
    with concurrent.futures.ProcessPoolExecutor(8) as ex: R=sum(ex.map(one,[L[i::64] for i in range(64)]),[])
    open('build/sum_order_statistics_%s.tsv'%SIDE,'w').write('\n'.join(sorted(R))+'\n')
    C=collections.Counter(tuple(r.split('\t')[1:3]) for r in R); print(len(L),len(R)); print(sorted(C.items(),key=lambda t:(t[0][0],-t[1])))
