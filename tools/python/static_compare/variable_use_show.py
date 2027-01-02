# uses of data addresses in first-use order, original next to copy: python tools/python/static_compare/variable_use_show.py VA...
import pickle,sys,csv,collections
size={int(r['va'],16):int(r['size']) for r in csv.DictReader(open('data/target/functions.csv'))}
D={v:(a,b) for v,a,b in pickle.load(open('build/variable_use.pkl','rb'))}
def S(R):
    o=collections.OrderedDict()
    for a,k,t,v in R: o.setdefault(a,[]).append(k+t+(('=%X'%v) if v!='' else ''))
    return o
for x in sys.argv[1:]:
    v=int(x,16); a,b=map(S,D[v]); print('==',x,size.get(v))
    for n,A,B in(('O',a,b),('C',b,a)): print(' ',n,' '.join(('' if k in B else '*')+'%X:%s'%(k,','.join(z[:5])) for k,z in A.items())[:900])
