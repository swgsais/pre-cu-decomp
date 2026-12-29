# candidates for the side-by-side run: functions of the same source file that all matched callers reach
exec(open('tools/python/effectmatch/position.py').read())
s_=open('tools/python/effectmatch/match.py').read(); exec(s_[s_.index('def closure('):s_.index('NEW={}; HOW={}')])
for v_,n_ in pickle.load(open('build/possum.pkl','rb')).items():
    if n_ not in K: K[n_]=v_
own=set(K.values()); FM={}
def fs(n):
    if n not in FM: FM[n]=fam(undd(n)) if '_STL' in n else None
    return FM[n]
def rets(v): return tuple(sorted(feat(obytes(v),v)[0]))
RS={}
def rch(n):
    if n not in RS: RS[n]=set(closure(n,(),{}))
    return RS[n]
OPEN=[v for v in sorted(sizes) if v in R and R[v]['status']=='named' and v not in own]; OS=set(OPEN); cl=collections.defaultdict(list)
for n,v in K.items():
    if n in G:
        for t in oc(v):
            if t in OS: cl[t].append(n)
C={}; st=collections.Counter()
for v in OPEN:
    r=R[v]; e=E_.get(v); rd=e is not None and not isinstance(e,str); f=file_of(v); S=OBK.get(key(f)) if f else None
    B=None; k=0
    for n in cl[v]:
        x={u for u in rch(n) if u not in K and u in G}
        if S: x&=set(S)
        y=x if B is None else B&x
        if y: B=y; k+=1
    if B is None:
        if not S: st['no file, no caller']+=1; continue
        B={u for u in S if u not in K and u in G}
    if rd and e[3]=="(('end', 0),)": st['empty']+=1; continue
    q=rets(v); B={u for u in B if G[u][1]==q and (v,u) not in REJ}
    x=fam(r['name']) if r['name'].startswith(('_STL','pc_')) else None
    if x:
        y={u for u in B if fs(u)==x}
        if not y: st['role not there']+=1; continue
        B=y
    elif not k: st['no role, no caller']+=1; continue
    elif r['name'].startswith('_STL'): B={u for u in B if '_STL@@' in u}
    B={u for u in B if not (u.startswith('?deallocate@') and not dealloc_ok(v,u))}
    a={u for u in B if rd and E_.get(u) and not isinstance(E_[u],str) and E_[u][0]==e[0]}
    b={u for u in B if not rd or not E_.get(u) or isinstance(E_[u],str)}
    if a: B=a
    elif b: B=b; h='unreadable'
    else: st['only other effects']+=bool(B)
    if not B: st['none']+=1; continue
    if len(B)>8 and '<' in r['name']:
        l=loose(r['name']); y={u for u in B if loose(undd(u))==l}
        if y: B=y
    if len(B)>8: st['over 8']+=1; continue
    st['ok']+=1; C[v]=(set(B),k)
print(len(OPEN),st); print(sorted(collections.Counter(len(c) for c,_ in C.values()).items()))
tr=pickle.load(open('build/eftrial.pkl','rb')); n=0
for u,(t,_,_) in tr.items():
    if t not in C and t not in own and u not in K and u in G: C[t]=({u},0); n+=1
print('by name',n,len(C)); pickle.dump(C,open('build/efloop.pkl','wb'))
