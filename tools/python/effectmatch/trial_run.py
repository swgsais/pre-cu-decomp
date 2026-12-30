# every open function against each of its candidates: "prep" writes the symbols for the trial DLL, "run" compares.
# a second argument after run uses the hidden pairs of loop_candidates.py SEED
import os,sys,pickle,collections,shutil
sys.path.insert(0,'tools/python'); import difftest as D
SD=len(sys.argv)>2; MAX=int(os.environ.get('TRIAL_MAX','8'))     # candidates for one function
C=pickle.load(open('build/efloop_s.pkl','rb'))[0] if SD else pickle.load(open('build/efloop.pkl','rb')); C={t:sorted(c) for t,(c,k) in C.items() if 0<len(c)<=MAX}
if sys.argv[1]=='prep':
    # symbols of the normal build (one per line) plus all candidates, for ../coff_subset.py
    w=set(open('build/_want.txt').read().split()); w|={u for c in C.values() for u in c}
    open('build/_want_trial.txt','w',newline='\n').write('\n'.join(sorted(w))+'\n'); print(len(w)); sys.exit()
D.DLL='build/trial/swgrecomp'; X=os.environ['SWG_EXE']; res=collections.defaultdict(dict)
if sys.argv[1]=='run':
    for k in range(MAX):
        L=[(t,c[k]) for t,c in C.items() if len(c)>k]
        if not L: break
        open('build/_trp.txt','w').writelines('0x%08X %s\n'%x for x in L); open('build/_trv.txt','w').writelines('%08X\n'%t for t,_ in L)
        D.PAIRS='build/_trp.txt'; D.run(X,'build/_trv.txt','trial')
        d={l.split('\t')[0]:l.rstrip('\n').split('\t') for l in open('build/dt/trial.tsv')}
        for t,u in L: res[t][u]=d.get('%08X'%t)
    pickle.dump(dict(res),open('build/trial_s.pkl' if SD else 'build/trial.pkl','wb'))
