# usage: weigh_candidates.py   -> build/weighed.pkl and build/weighed_one.pkl (one clear candidate left; read the body before accepting it)
# candidates that the side-by-side run could not decide: weigh callers and callees
import pickle,sys,re,csv
exec(open('tools/python/effectmatch/position.py').read())
s_=open('tools/python/effectmatch/match.py').read(); exec(s_[s_.index('def closure('):s_.index('NEW={}; HOW={}')])
sys.path.insert(0,'tools/python/effectmatch'); sys.path.insert(0,'tools/python'); from judge_pairs import verdict; from gen_hooks import undecorate as U
RR=pickle.load(open('build/trial.pkl','rb'))
F=[r for r in csv.DictReader(open('symbols/functions.csv',encoding='utf-8')) if r['status']=='named']
UN={}
for l in open('data/recomp/uninlined_pairs.tsv').read().split('\n')[1:]:
    if l: a_,b_=l.split('\t')[:2]; UN[b_]=int(a_,16)
A=dict(K); A.update(UN)
BY=collections.defaultdict(set)
for n,v in A.items(): BY[v].add(n)
CL={}
def reach(n):
    if n not in CL: CL[n]=set(closure(n,(),{}))
    return CL[n]
OPEN={int(r['va'],16) for r in F}
callers=collections.defaultdict(set)
for n,v in A.items():
    if n not in G: continue
    try: cs=set(oc(v))
    except Exception: continue
    for x in cs:
        if x in OPEN: callers[x].add(n)
RJ=set()
for l in open('build/efreject.txt'):
    p=l.split()
    if len(p)>1: RJ.add((int(p[0],16),p[1]))
nf=lambda s:re.sub(r'class |struct |enum |_STL::|\s|`anonymousnamespace\'::|A0x[0-9a-f]+::','',s)
res={}
for r in F:
    t=int(r['va'],16); L=[]
    for u,x in (RR.get(t) or {}).items():
        w=verdict(x,u)
        if w=='differs' or u not in G or (t,u) in RJ: continue
        cy=sum(u in reach(n) for n in callers[t]); cn=len(callers[t])-cy
        try: oc_=set(oc(t))
        except Exception: oc_=set()
        ru=reach(u); known=[y for y in oc_ if BY.get(y)]
        fy=sum(bool(BY[y]&ru) for y in known); fn=len(known)-fy
        dp=set(oc_); 
        for y in list(oc_):
            try: dp|=set(oc(y))
            except Exception: pass
        dc=[c for c in G[u][0] if c in A]; bn=sum(A[c] not in dp for c in dc)
        L.append((w,cy,cn,fy,fn,len(dc)-bn,bn,A.get(u),u))
    if L: res[t]=(r['name'],L)
pickle.dump(res,open('build/weighed.pkl','wb'))
good=[]
for t,(nm,L) in sorted(res.items()):
    ok=[l for l in L if l[2]==0 and l[4]==0 and l[6]==0 and l[7] is None and (l[1] or l[3])]
    ok2=[l for l in ok if l[1]] or ok
    tag='ONE' if len(ok2)==1 else 'many%d'%len(ok2) if ok2 else 'no'
    if tag=='ONE': good.append((t,ok2[0]))
    b=(ok2 or sorted(L,key=lambda l:(l[2]+l[4]+l[6],-l[1])))[0]
    print('%X %s %s | %s callers %d/%d callees %d/%d back %d/%d taken %s | %s'%(t,tag,nm[:45],b[0],b[1],b[2],b[3],b[4],b[5],b[6],'%X'%b[7] if b[7] else '-',(U(b[8]) or b[8]).replace('_STL::','')[:110]))
print('one',len(good),'of',len(res)); pickle.dump(good,open('build/weighed_one.pkl','wb'))
