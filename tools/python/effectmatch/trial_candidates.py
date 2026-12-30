import os
# candidates for the side-by-side run: functions of the same source file that all matched callers reach
exec(open('tools/python/effectmatch/position.py').read())
s_=open('tools/python/effectmatch/match.py').read(); exec(s_[s_.index('def closure('):s_.index('NEW={}; HOW={}')])
for v_,n_ in pickle.load(open('build/possum.pkl','rb')).items():
    if n_ not in K: K[n_]=v_
import sys; sys.path.insert(0,'tools/python/effectmatch'); from stack_args import args_ok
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
# with WIDE set, functions left over so far get the candidates that are reached by the fewest other matched callers
WIDE=os.environ.get('WIDE'); reach=collections.Counter()
if WIDE:
    for n in {n for l in cl.values() for n in l}: reach.update(rch(n))
MAX=int(os.environ.get('TRIAL_MAX','16'))
def few(v,B,m=MAX): return set(sorted(B,key=lambda u:(reach[u],u))[:m])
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
    q=rets(v); B={u for u in B if G[u][1]==q and (v,u) not in REJ and args_ok(v,u)}
    x=fam(r['name']) if r['name'].startswith(('_STL','pc_')) else None
    if x:
        y={u for u in B if fs(u)==x}
        if x=='clear' and 'rbtree' in r['name']: y|={u for u in B if u.startswith(('??1?$_Rb_tree@','??1?$set@','??1?$map@','??1?$multimap@','??1?$multiset@'))}     # frees the head node as well
        if WIDE and k and y and r['name'].startswith('pc_') and len(y)<MAX: y|=few(v,B-y,MAX-len(y))      # a provisional name may tell the wrong role
        if not y:
            st['role not there']+=1
            if not WIDE or not k: continue
            y=few(v,B)
        B=y
    elif not k: st['no role, no caller']+=1; continue
    elif r['name'].startswith('_STL'): B={u for u in B if '_STL@@' in u}
    B={u for u in B if not (u.startswith('?deallocate@') and not dealloc_ok(v,u))}
    a={u for u in B if rd and E_.get(u) and not isinstance(E_[u],str) and E_[u][0]==e[0]}
    b={u for u in B if not rd or not E_.get(u) or isinstance(E_[u],str)}
    if a: B=a if not WIDE or not k else a|few(v,B-a,MAX-len(a)) if len(a)<MAX else a
    elif b: B=b; h='unreadable'
    else: st['only other effects']+=bool(B); B=few(v,B) if WIDE else B
    if not B: st['none']+=1; continue
    if len(B)>8 and '<' in r['name']:
        l=loose(r['name']); y={u for u in B if loose(undd(u))==l}
        if y: B=y
    if len(B)>(MAX if WIDE else 8):
        st['over 8']+=1
        if not WIDE or not k: continue
        B=few(v,B)
    st['ok']+=1; C[v]=(set(B),k)
print(len(OPEN),st); print(sorted(collections.Counter(len(c) for c,_ in C.values()).items()))
# functions that align_calls.py put in the same place of a matched caller
n=0
for t,d in (pickle.load(open('build/align.pkl','rb')) if os.path.exists('build/align.pkl') else {}).items():
    u={x for x in d if x not in K and x in G and (t,x) not in REJ and args_ok(t,x)}
    if t in own or not u or R[t]['status']!='named': continue
    if t in C: C[t]=(set(sorted(C[t][0]-u)[:max(0,8-len(u))])|u,C[t][1])
    elif len(u)<=8: C[t]=(u,1); n+=1
print('by place',n)
tr=pickle.load(open('build/eftrial.pkl','rb')); n=0
for u,(t,_,_) in tr.items():
    if t not in C and t not in own and u not in K and u in G: C[t]=({u},0); n+=1
print('by name',n,len(C))
# a partner calls the partners of the matched functions that the original calls. Candidates that miss one are dropped when another
# candidate misses none: this tells lower_bound from upper_bound, and trees of the same shape from each other
BY=collections.defaultdict(set)
for u,t in K.items(): BY[t].add(u)
GENERIC=('??2@','??3@','??_U@','??_V@','??$iterator_category@','??$_Destroy@','??$__destroy','??$checked_delete@','?deallocate@','?_M_deallocate@')
n=0
for t,(c,k) in C.items():
    if len(c)<2: continue
    w=[BY[x] for x in set(oc(t)) if BY.get(x) and not any(u.startswith(GENERIC) for u in BY[x])]
    if not w: continue
    m={u:sum(not (x&rch(u)) for x in w) for u in c}; lo=min(m.values()); y={u for u in c if m[u]==lo}
    if len(y)<len(c): C[t]=(y,k); n+=1
print('fewer by callees',n,'trials',sum(len(c) for c,_ in C.values())); pickle.dump(C,open('build/efloop.pkl','wb'))
