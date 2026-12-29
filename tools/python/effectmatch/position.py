# shared by match_position.py and trial_candidates.py: source file of each function, known pairs, effects
import os,sys,pickle,collections,re,bisect,random
sys.argv=['x']; _s=open('tools/python/effectmatch/match.py').read(); _s=_s[_s.index('src=open('):_s.index('def closure(')].replace('SEED is not None','False').replace('SEED is None','True')
_s=''.join(l for l in _s.splitlines(True) if not l.startswith(('_eh=','EHO='))); SEED=None; import time; _t=time.time(); exec(_s); print('loaded',round(time.time()-_t))
OB=pickle.load(open('build/obsy.pkl','rb'))
def key(u): return u.replace('\\','/').split('/src/',1)[-1] if '/src/' in u and not u.startswith('src/') else u.replace('src/','',1) if u.startswith('src/') else u
OBK={key(k[k.index('/src/')+1:] if '/src/' in k and not k.startswith('src/') else k):v for k,v in OB.items()}
runs,main,isl,sand=pickle.load(open('build/y34.pkl','rb'))
reg=sorted((a,b,u) for u,(n,a,b) in main.items()); ra=[x[0] for x in reg]
def file_of(v):
    k=bisect.bisect_right(ra,v)-1; return reg[k][2] if k>=0 else None
INV=collections.defaultdict(set)
for n,v in K.items(): INV[v].add(n)
print('files',len(reg),'known',sum(key(u) in OBK for _,_,u in reg))
