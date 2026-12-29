# extra anchors for family_match.py from matched start-up routines: pseudo functions I:n (constructor side) and F:n (destructor side)
import os,pickle
def anchors(G):
    if not all(os.path.exists('build/%s.pkl'%x) for x in ('orginit','ourinit','initmatch2')): return {}   # optional
    T,h=pickle.load(open('build/orginit.pkl','rb')); O=pickle.load(open('build/ourinit.pkl','rb')); M=pickle.load(open('build/initmatch2.pkl','rb')); K={}
    for i,(u,j) in M.items():
        t,body,at,dt,f=T[i]; x=O[u][j]
        G['I:%d'%i]=(x[4],(),(),99); K['I:%d'%i]=body
        if dt and x[5]: G['F:%d'%i]=(x[7],(),(),99); K['F:%d'%i]=dt
    return K
