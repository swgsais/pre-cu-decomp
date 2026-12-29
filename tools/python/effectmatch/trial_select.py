# choose the partner of each open function from the trial run; an argument uses the hidden pairs and counts mistakes.
# writes build/trnew.pkl {symbol: (address, rule)}
import os,sys,pickle,collections
sys.path.insert(0,'tools/python'); from gen_hooks import undecorate as U
R=pickle.load(open('build/trial.pkl','rb')); C=pickle.load(open('build/efloop.pkl','rb'))
def verdict(r):
    if not r or int(r[1])==0: return 'open'
    if int(r[2])==0: return 'open'
    if any(int(x) for x in r[3:6]) or 'takes' in r[7] or 'gives' in r[7]: return 'differs'
    return 'agrees'
SD=len(sys.argv)>1; TR={}
if SD: R=pickle.load(open('build/trial_s.pkl','rb')); C,TR=pickle.load(open('build/efloop_s.pkl','rb'))
import csv,re,struct,bisect,pefile,capstone
RR={int(r['va'],16):r for r in csv.DictReader(open('symbols/functions.csv',encoding='utf-8'))}; S=sorted(RR)
im=pefile.PE(os.environ['SWG_EXE'],fast_load=True).get_memory_mapped_image(); B=0x400000; md=capstone.Cs(3,4)
V={int(l.split()[0],16):l.split()[1] for l in open('build/hooks/pairs.txt')}
V={v:u for v,u in V.items() if v not in TR}
want=set(R); sites=collections.defaultdict(list)
for a in range(0x401000,0x15DBC98):
    if im[a-B]==0xE8:
        t=(a+5+struct.unpack_from('<i',im,a+1-B)[0])&0xffffffff
        if t in want: sites[t].append(a)
def dis(f,to):
    return list(md.disasm(bytes(im[f-B:to+8-B]),f))
def info(t):
    # (arguments, called on the global receiver list) for every direct call
    o=[]
    for a in sites[t]:
        f=S[bisect.bisect_right(S,a)-1]; L=dis(f,a+16); i=next((i for i,x in enumerate(L) if x.address==a),None)
        if i is None: o.append((None,None)); continue
        n=next((int(x.op_str.split(',')[1],16)//4 for x in L[i+1:i+4] if x.mnemonic=='add' and x.op_str.startswith('esp,')),None)
        p=next((x for x in reversed(L[:i]) if x.mnemonic=='call'),None)
        o.append((n,bool(p) and p.op_str=='0xac3ac0'))
    return o
TX=re.compile(r'Transceiver<(.*)')
def typ(u):
    s=U(u); m=re.search(r'\w+::Messages::\w+',s); return m[0] if m else None
used=set(V.values()); pick={}; left=collections.Counter(); rule=collections.Counter()
for t,d in R.items():
    v={u:verdict(r) for u,r in d.items()}; a=[u for u in v if v[u]=='agrees']; h='trial'
    if not a: left['none agrees']+=1; continue
    nopen=sum(x=='open' for x in v.values())
    if len(a)>1:
        I=info(t)
        if any(u.startswith('??$__find@') for u in a) and any(u.startswith('??$find@') for u in a):
            k={x[0] for x in I}
            if k=={4}: a=[u for u in a if u.startswith('??$__find@')]; h='call-sites'
            elif k=={3}: a=[u for u in a if u.startswith('??$find@')]; h='call-sites'
        if len(a)==2 and a[0].startswith('??$') and sum('TransceiverBase@' in u.split('Transceiver@V')[0][:60] for u in a)==1:
            g={x[1] for x in I}
            if len(g)==1:
                b=g=={True}; a=[u for u in a if ('PAPAVTransceiverBase' in u)==b]; h='call-sites'
        if len(a)>1 and all('ransceiver' in u for u in a):
            tt={typ(V[f]) for f in {S[bisect.bisect_right(S,x)-1] for x in sites[t]} if f in V}
            if len(tt)==1 and None not in tt and sites[t]:
                x=[u for u in a if typ(u) in tt]
                if len(x)==1: a=x; h='callers-one-type'
    if len(a)==1 and nopen and h=='trial': left['one agrees, others not testable']+=1; continue
    if len(a)>1: left['tie']+=1; continue
    pick[t]=(a[0],h)
cn=collections.Counter(u for u,_ in pick.values()); out={}
for t,(u,h) in pick.items():
    if cn[u]>1: left['same partner twice']+=1; continue
    if u in used: left['taken']+=1; continue
    out[u]=(t,h); rule[h]+=1
print(len(out),rule,left)
if SD:
    ok=collections.Counter((h,TR[t]==u) for u,(t,h) in out.items()); print('RIGHT/WRONG',ok)
    for u,(t,h) in out.items():
        if TR[t]!=u: print(h,'%X'%t,U(u)[:160],'| TRUE',U(TR[t])[:160])
    sys.exit()
pickle.dump(out,open('build/trnew.pkl','wb'))
import random; random.seed(1)
for h in rule:
    for u,(t,_) in random.sample([x for x in out.items() if x[1][1]==h],min(3,rule[h])): print(h,'%X'%t,RR[t]['name'][:60],'|',U(u)[:150])
