# match by source file and effect -> build/pos1.pkl
exec(open('tools/python/effectmatch/position.py').read())
own=set(K.values()); st=collections.Counter()
by=collections.defaultdict(list)          # file -> originals with effect
for v in E_:
    if isinstance(v,int) and v in sizes and not isinstance(E_[v],str):
        f=file_of(v)
        if f: by[f].append(v)
cal=collections.Counter(); ex=[]
NEW={}
for f,vs in by.items():
    S=OBK.get(key(f))
    if not S: st['no object']+=len(vs); continue
    S=[s for s in S if s in E_ and not isinstance(E_[s],str)]
    cu=collections.defaultdict(list); cv=collections.defaultdict(list)
    for s in S: cu[E_[s][0]].append(s)
    for v in vs: cv[E_[v][0]].append(v)
    for e,l in cv.items():
        c=cu.get(e,[])
        kn=[(v,[n for n in INV[v] if n in c]) for v in l if v in own]
        # calibration: the known function of a file whose effect is unique on both sides
        if len(l)==1 and kn and '_STL' in ''.join(INV[l[0]]):
            fr=[n for n in c if n not in K or K[n]==l[0]]
            z='tiny' if E_[l[0]][2]<40 else 'small' if E_[l[0]][2]<160 else 'big'
            cal[z,'one' if len(fr)==1 else 'none' if not fr else 'many','right' if fr and fr[0] in INV[l[0]] and len(fr)==1 else 'wrong' if len(fr)==1 else '']+=1
            if len(fr)==1 and fr[0] not in INV[l[0]] and len(ex)<12: ex.append(('%X'%l[0],und(fr[0])[:110],'TRUE',und(next(iter(INV[l[0]])))[:110]))
        op=[v for v in l if v in TODO and v not in own and R[v]['status']=='named']
        if not op: continue
        fr=[n for n in c if n not in K]
        st['open']+=len(op); 
        ok=[(v,n) for v in op for n in fr if named(v,n)]
        if len(op)==1 and len({n for _,n in ok})==1: st['one to one']+=1; NEW[op[0]]=ok[0][1]
        elif len(op)==len(fr)>1 and len(ok)>=len(op): st['same count, several']+=len(op)
        elif not fr: st['no candidate']+=len(op)
        else: st['other']+=len(op)
print(cal); print(st); print(len(NEW))
for e in ex: print(*e,sep='\n    ')
random.seed(2)
for v in random.sample(sorted(NEW),min(14,len(NEW))): print('%X'%v,R[v]['name'][:90],'|',file_of(v).split('/')[-1],'|',und(NEW[v])[:150],E_[v][2])
pickle.dump(NEW,open('build/pos1.pkl','wb'))
