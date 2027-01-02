# reads f496.pkl: variables used in another way by the copies (kinds, stored constants, order)
import pickle,collections,re
R=pickle.load(open('build/variable_use.pkl','rb')); live={l.strip().upper() for l in open('build/_livel.txt')}
N={}
for p in ('data/recomp/global_map.tsv','data/recomp/global_manual.tsv'):
    for l in open(p):
        q=l.rstrip('\n').split('\t')
        if len(q)>2 and q[1].startswith('0x'): N[int(q[1],16)]=(q[0],q[-1],p[17:24])
K=collections.defaultdict(lambda:[collections.Counter(),collections.Counter(),collections.Counter(),collections.Counter(),set()])
inv=collections.Counter(); same=collections.Counter(); where={}
for v,o,c in R:
    if '%08X'%v not in live: continue
    so={r[0] for r in o}; sc={r[0] for r in c}; both=so&sc
    for r in o:
        if r[0] in both: K[r[0]][0][r[1]+r[2]]+=1; K[r[0]][4].add(v); (r[3]!='') and K[r[0]][2].update([r[3]&0xffffffff])
    for r in c:
        if r[0] in both: K[r[0]][1][r[1]+r[2]]+=1; (r[3]!='') and K[r[0]][3].update([r[3]&0xffffffff])
    a=list(dict.fromkeys(r[0] for r in o if r[0] in both)); b={x:i for i,x in enumerate(dict.fromkeys(r[0] for r in c if r[0] in both))}
    if len(a)<=40:
        for i,x in enumerate(a):
            for y in a[i+1:]:
                k=(min(x,y),max(x,y))
                if b[x]>b[y]: inv[k]+=1; where.setdefault(k,v)
                else: same[k]+=1
def nm(a): return '%s [%s]'%(re.sub(r'@\?A0x\w+','@?A',N[a][0])[:60],N[a][1][:60]) if a in N else '?'
out=[]
cls=lambda C:{k.replace('[]','')[0] for k in C}
for a,(o,c,so,sc,V) in sorted(K.items()):
    x,y=cls(o),cls(c); why=[]
    if ('F' in x and not y&set('FDQP')) or ('F' in y and not x&set('FDQP')) : why.append('float')
    if x=={'F'} and 'D' in y and 'F' not in y and any(k=='Dl' for k in c): why.append('float>int')
    if y=={'F'} and 'D' in x and 'F' not in x : why.append('int>float')
    if x<=set('B') and not y<=set('B') or y<=set('B') and not x<=set('B'): why.append('byte')
    if so and sc and not set(so)&set(sc): why.append('const')
    if why: out.append('%08X %s | O %s %s | C %s %s | %s %s'%(a,' '.join(why),dict(o),['%X'%q for q in list(so)[:4]],dict(c),['%X'%q for q in list(sc)[:4]],' '.join('%X'%q for q in sorted(V)[:3]),nm(a)))
open('build/variable_use_rows.txt','w').write('\n'.join(out)+'\n'); print(len(K),len(out))
out=[]
for k,n in inv.items():
    if same[k]==0: out.append('%08X %08X %d %X %s / %s'%(k[0],k[1],n,where[k],nm(k[0]),nm(k[1])))
open('build/variable_use_order.txt','w').write('\n'.join(sorted(out))+'\n'); print(len(out))
