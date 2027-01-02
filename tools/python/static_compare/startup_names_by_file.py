# per source file: globals with a start-up function only in ours / only in the original
import pickle,re,csv,collections,os
_,C=pickle.load(open('build/startup_names.pkl','rb')); u=[l.strip().replace('\\','/') for l in open('build/_u.txt') if l.strip()]
O=collections.defaultdict(lambda: collections.defaultdict(set))
for r in csv.reader(open('symbols/functions.csv',encoding='utf-8')):
    m=re.match(r'(.*)::(static_init_body|static_init|static_dtor|static_atexit|static_init_\w+)$',r[1])
    if m: O[r[4].lower()][m[1].split('::')[-1]].add(r[0])
tot=[0,0]; f=open('build/startup_names_by_file.txt','w')
for b,S in sorted(C.items()):
    i=int(b); p=u[i]; k=next((x for x in O if p.lower().endswith(x) or x.endswith(p.lower())),None)
    if k is None: k2=None
    o=set(O[k]) if k else set(); c={n for n,_ in S if n!='?'}
    for n in sorted(c-o): tot[0]+=1; print('ours',p,n,[x for x in S if x[0]==n][0][1][:90],file=f)
    for n in sorted(o-c): tot[1]+=1; print('orig',p,n,sorted(O[k][n])[0],file=f)
print(tot,len(C))
