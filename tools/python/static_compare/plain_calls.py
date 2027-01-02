# plain functions of other source files that are reached without passing another plain function: original against our build without inlining
import sys,os,pickle,csv,collections
args=sys.argv[1:]; sys.argv=['x']; s=open(os.path.join(os.path.dirname(os.path.abspath(__file__)),'cross_file_calls.py')).read(); exec(s[:s.index("if __name__")])
if __name__=='__main__':
    D='build/ob0'; F=[e.path for e in os.scandir(D) if e.name.endswith('.obj')]
    PF=args[0] if args else 'build/hooks/pairs.txt'
    P={int(l.split()[0],16):l.split()[1] for l in open(PF)}
    sz={int(l.split(',')[0],16):int(l.split(',')[1]) for l in open('data/target/functions.csv').read().split('\n')[1:] if l}
    hs={int(l.split(',')[0],16):l.split(',')[6] for l in open('data/target/functions.csv').read().split('\n')[1:] if l}
    with cf.ProcessPoolExecutor(6) as ex:
        R=sum(ex.map(work,[F[i::48] for i in range(48)]),[])
        W=[(a,sz[a]) for a in sz if a<0x131d240 or a in P]
        O={}
        for r in ex.map(calls,[W[i::96] for i in range(96)]): O.update(r)
    unit={}; many=set(); home=collections.defaultdict(set)
    for p,L in R:
        for n,sel,c in L:
            home[n].add(p)
            if sel in(0,1) and c==2:
                if n in unit and unit[n]!=p: many.add(n)
                unit[n]=p
    C={k:set(v) for k,v in pickle.load(open('build/calls_noinline.pkl','rb')).items()}
    A=collections.defaultdict(list)
    for a,s in P.items(): A[s].append(a)
    U={int(r[0],16):r[1] for r in csv.reader(open('symbols/functions.csv',encoding='utf-8')) if r[0].startswith('0x')}
    plain=lambda n: n in unit and n not in many
    def ours(s):
        hm=home[s]; seen={s}; todo=[s]; out=set()
        while todo:
            x=todo.pop()
            for c in C.get(x,()):
                if c in seen: continue
                seen.add(c)
                if plain(c) and unit[c] not in hm: out.add(c)
                else: todo.append(c)
            if len(seen)>3000: break
        return out
    def orig(a):
        hm=home[P[a]]; seen={a}; todo=[a]; out=set(); unk=set()
        while todo:
            x=todo.pop()
            for c in O.get(x,()):
                if c in seen or c not in sz: continue
                seen.add(c); n=P.get(c)
                if n is None:
                    unk.add(c)
                    if U.get(c,'').startswith('_STL') : todo.append(c)
                elif plain(n) and unit[n] not in hm: out.add(n)
                else: todo.append(c)
            if len(seen)>3000: break
        return out,unk
    live={int(l.split()[0],16) for l in open('build/_livel.txt') if l.strip()}
    skip=lambda n: n.startswith(('??_U@','??_V@','??2@','??3@'))
    tw=collections.defaultdict(set)          # same code = same function for this purpose
    for a,s in P.items(): tw[s].add(hs.get(a))
    f1=open('build/plain_calls_ours.txt','w'); f2=open('build/plain_calls_orig.txt','w'); n1=n2=k=0
    for a in sorted(P):
        s=P[a]
        if s not in C or not home[s]: continue
        k+=1; x=ours(s); y,unk=orig(a)
        hx=set().union(*[tw[n] for n in x]) if x else set(); hy=set().union(*[tw[n] for n in y]) if y else set()
        hu={hs.get(c) for c in unk}
        d1=[n for n in x-y if A.get(n) and not skip(n) and not (tw[n]&(hy|hu))]; d2=[n for n in y-x if not skip(n) and not (tw[n]&hx)]
        for n in d1: n1+=1; print('%08X %s %s | only ours: %08X %s'%(a,'L' if a in live else '-',U.get(a,'?')[:80],A[n][0],U.get(A[n][0],n)[:80]),file=f1)
        for n in d2: n2+=1; print('%08X %s %s | only original: %08X %s'%(a,'L' if a in live else '-',U.get(a,'?')[:80],A[n][0],U.get(A[n][0],n)[:80]),file=f2)
    print('functions',k,'only ours',n1,'only original',n2)
