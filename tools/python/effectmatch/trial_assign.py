# last step after trial_ties.py: functions left whose candidates all behave the same get one of them each
# (the code is right, the template type may not be). Updates build/possum.pkl and build/possum_tag.pkl.
import pickle,sys,collections,csv
s=open('tools/python/effectmatch/trial_ties.py',encoding='utf-8').read(); exec(s)
SZ={int(r['va'],16):int(r['size']) for r in csv.DictReader(open('data/target/functions.csv',encoding='utf-8'))}
P=pickle.load(open('build/possum.pkl','rb')); TG=pickle.load(open('build/possum_tag.pkl','rb')); used=set(P.values())
E={}
for t in left:
    if t in P or SZ.get(t,0)<12: continue
    a={u for u in CA[t] if u not in used and int(R0[t][u][1])>=5}
    if a: E[t]=a
for t in list(E):                                   # the same words in the name first
    l=loose(R[t]['name']) if '<' in R[t]['name'] else None
    E[t]=sorted(E[t],key=lambda u:(l is None or loose(undd(u))!=l,sum(u in rch(n) for n in cl[t])*-1,u))
own={}
def go(t,seen):
    for u in E[t]:
        if u in seen: continue
        seen.add(u)
        if u not in own or go(own[u],seen): own[u]=t; return True
    return False
sys.setrecursionlimit(5000)
n=sum(go(t,set()) for t in sorted(E,key=lambda t:len(E[t])))
for u,t in own.items(): P[t]=u; TG[t]='difftest;instance-uncertain:one-of-%d'%len(E[t]) if len(E[t])>1 else 'difftest;only-candidate-that-agrees'
print('left',len(left),'with candidates',len(E),'given',n,len(P)); pickle.dump(P,open('build/possum.pkl','wb')); pickle.dump(TG,open('build/possum_tag.pkl','wb'))
