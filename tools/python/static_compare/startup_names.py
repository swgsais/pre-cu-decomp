# start-up functions: names of the original's globals with a start-up or clean-up function against ours (??__E / ??__F in build/ob0), by last name within a source file
import os,re,csv,collections,sys,concurrent.futures as cf,subprocess
sys.argv=['x']; s=open(os.path.join(os.path.dirname(os.path.abspath(__file__)),'cross_file_calls.py')).read(); exec(s[:s.index("if __name__")])
def w2(ps):
    out=[]
    for p in ps:
        for n,sel,c in defs(p):
            if n.startswith(('??__E','??__F')): out.append((p,n))
    return out
if __name__=='__main__':
    F=[e.path for e in os.scandir('build/ob0') if e.name.endswith('.obj')]
    with cf.ProcessPoolExecutor(6) as ex: R=sum(ex.map(w2,[F[i::48] for i in range(48)]),[])
    print(len(R)); print(R[:6])
    O=collections.defaultdict(set)
    for r in csv.reader(open('symbols/functions.csv',encoding='utf-8')):
        m=re.match(r'(.*)::(static_init_body|static_init|static_dtor|static_atexit)$',r[1])
        if m: O[os.path.basename(r[4]).lower()].add(m[1].split('::')[-1])
    C=collections.defaultdict(set)
    for p,n in R:
        b=os.path.basename(p)[:-4].lower()
        m=re.match(r'\?\?__[EF]\?*(\w+)@',n)
        C[b].add((m[1],n) if m else ('?',n))
    import pickle; pickle.dump((dict(O),dict(C)),open('build/startup_names.pkl','wb'))
    print(list(O)[:5],list(C)[:5])
