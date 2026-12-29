# calls made by the exception clean-up blocks of each original function -> build/ehcalls.pkl {function: [targets in state order]}
import sys,struct,csv,pickle,bisect,re,collections
sys.path.insert(0,'tools/python/effectmatch'); import effect_code as F
V=sorted(int(r['va'],16) for r in csv.DictReader(open('symbols/functions.csv',encoding='utf-8')))
vs,a,rs,o=F.SEC[0]; t=F.d[o:o+rs]; base=0x400000+a
def u(v): b=F.rb(v,4); return struct.unpack('<I',b)[0] if len(b)==4 else 0
SV=set(V); H=collections.defaultdict(set)
for m in re.finditer(rb'(?=\x68(....))',t,re.S):
    h=struct.unpack('<I',m[1])[0]
    if base<=h<base+rs and t[h-base]==0xB8 and t[h-base+5]==0xE9:
        i=u(h+1)
        if u(i)==0x19930520: H[V[bisect.bisect(V,base+m.start())-1]].add(i)
out={}
for f,I in H.items():
    L=[]
    for i in I:
        n,mp=u(i+4),u(i+8)
        for k in range(min(n,4000)):
            act=u(mp+8*k+4); 
            if not act: continue
            pc=act
            for _ in range(24):
                ins,_r=F.ORG.fetch(pc)
                if ins.mnemonic in('call','jmp') and ins.operands[0].type==F.X.X86_OP_IMM:
                    q=F.ORG.target(pc,ins)
                    if q not in L and not(ins.mnemonic=='jmp' and abs(q-pc)<128 and q not in SV): L.append(q)
                if ins.mnemonic in('ret','jmp'): break
                pc+=ins.size
    out[f]=L
pickle.dump(out,open('build/ehcalls.pkl','wb')); print('functions',len(out),'calls',sum(map(len,out.values())),'targets',len({x for l in out.values() for x in l}))
