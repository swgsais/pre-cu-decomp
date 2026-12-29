# repeats match_position.py and match.py until neither finds more -> build/possum.pkl {address: symbol}
import pickle,subprocess,sys,collections
def run(f):
    o=subprocess.run([sys.executable,'-u',f],capture_output=True,text=True,encoding='utf-8',errors='replace'); 
    if o.returncode: print(o.stderr[-600:]); sys.exit(1)
    return o.stdout
import os
S={}; TG=pickle.load(open('build/possum_tag.pkl','rb')) if os.path.exists('build/possum_tag.pkl') else {}
if os.path.exists('build/possum.pkl'): S=pickle.load(open('build/possum.pkl','rb'))
for r in range(12):
    n0=len(S)
    run('tools/python/effectmatch/match_position.py'); a=pickle.load(open('build/pos1.pkl','rb'))
    used=set(S.values())
    for v,n in a.items():
        if v not in S and n not in used: S[v]=n; used.add(n); TG[v]='same-effect-and-file'
    pickle.dump(S,open('build/possum.pkl','wb')); n1=len(S)
    run('tools/python/effectmatch/match.py'); b=pickle.load(open('build/efnew.pkl','rb')); how=collections.Counter()
    for n,(v,k,h) in b.items():
        if v not in S and n not in used: S[v]=n; used.add(n); how[h]+=1; TG[v]='matched-callers-and-effect:'+str(h).replace(' ','-').replace(',','-')
    pickle.dump(S,open('build/possum.pkl','wb'))
    pickle.dump(TG,open('build/possum_tag.pkl','wb'))
    print('pass',r,'position',n1-n0,'callers',len(S)-n1,dict(how),flush=True)
    if len(S)==n0: break
